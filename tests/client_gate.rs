//! `AppState::with_client_gate`: the embedder decides which clients may use a caller's key.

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
use keyveil::gate::{Client, ClientGate};
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

/// Refuses principal "blocked"; records what it was asked.
struct Gate {
    seen: Mutex<Vec<(String, String, SocketAddr)>>,
}

impl ClientGate for Gate {
    fn check(&self, caller: &str, principal: &str, client: &Client) -> Result<(), String> {
        self.seen
            .lock()
            .unwrap()
            .push((caller.into(), principal.into(), client.addr));
        if principal == "run 9" {
            return Err("not the run's program".into());
        }
        Ok(())
    }
}

struct Runs;

impl KeyResolver for Runs {
    fn resolve(&self, key: &str, _peer: SocketAddr) -> Option<ResolvedKey> {
        (key == "kvr_run_9").then(|| ResolvedKey {
            caller: "app".into(),
            principal: "run 9".into(),
        })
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
async fn the_gate_sees_every_authenticated_request_and_can_refuse_it() {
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
    let gate = Arc::new(Gate {
        seen: Mutex::new(Vec::new()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(
        listener,
        AppState::new(cfg)
            .unwrap()
            .with_key_resolver(Arc::new(Runs))
            .with_client_gate(Arc::clone(&gate) as Arc<dyn ClientGate>),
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

    // Allowed: forwarded with the real key; the gate saw the caller, principal and client.
    let (status, body) = call(key).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "Bearer REAL"));
    {
        let seen = gate.seen.lock().unwrap();
        assert_eq!((seen[0].0.as_str(), seen[0].1.as_str()), ("app", "app"));
        assert!(seen[0].2.ip().is_loopback());
    }

    // Refused: 403, and the real key never reaches the upstream.
    let (status, body) = call("kvr_run_9".into()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body.contains("client_not_allowed") && !body.contains("REAL"),
        "{body}"
    );
    assert_eq!(gate.seen.lock().unwrap()[1].1, "run 9");

    // Unauthenticated requests never reach the gate.
    assert_eq!(call("kvk_nope".into()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(gate.seen.lock().unwrap().len(), 2);
}
