//! `AppState::with_key_resolver`: keys issued at runtime act as a configured caller.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use keyveil::auth::{generate_virtual_key, KeyResolver, ResolvedKey};
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

struct Runs {
    peers: Mutex<Vec<SocketAddr>>,
}

impl KeyResolver for Runs {
    fn resolve(&self, key: &str, peer: SocketAddr) -> Option<ResolvedKey> {
        self.peers.lock().unwrap().push(peer);
        match key {
            "kvr_run_7" => Some(ResolvedKey {
                caller: "app".into(),
                principal: "run 7".into(),
            }),
            "kvr_ghost" => Some(ResolvedKey {
                caller: "removed-app".into(),
                principal: "run 8".into(),
            }),
            _ => None,
        }
    }
}

/// Answers with the Authorization header it received.
async fn echo_upstream() -> String {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn runtime_keys_act_as_their_caller() {
    ensure_crypto_provider();
    let upstream = echo_upstream().await;
    let (key, hash) = generate_virtual_key("kvk");
    let cfg = Config::from_yaml_str(&format!(
        r#"
services:
  api:
    path_prefix: "/api"
    strip_prefix: true
    upstream: "{upstream}"
    secret: "static://REAL"
    inject: {{ type: bearer }}
callers:
  - name: "app"
    virtual_key_hash: "{hash}"
    services:
      - service: api
"#
    ))
    .unwrap();
    let runs = Arc::new(Runs {
        peers: Mutex::new(Vec::new()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(
        listener,
        AppState::new(cfg)
            .unwrap()
            .with_key_resolver(Arc::clone(&runs) as Arc<dyn KeyResolver>),
        std::future::pending(),
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));
    let call = |k: String| {
        let client = client.clone();
        async move {
            let req = Request::get(format!("http://{addr}/api/x"))
                .header("authorization", format!("Bearer {k}"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };

    // The configured key still works, without asking the resolver.
    let (status, body) = call(key).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "Bearer REAL"));
    assert!(runs.peers.lock().unwrap().is_empty());

    // A runtime key gets the caller's access, with the real key injected.
    let (status, body) = call("kvr_run_7".into()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "Bearer REAL"));
    assert!(runs.peers.lock().unwrap()[0].ip().is_loopback());

    // Unknown keys, and keys naming a caller that no longer exists, are refused.
    assert_eq!(call("kvr_unknown".into()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call("kvr_ghost".into()).await.0, StatusCode::UNAUTHORIZED);
}
