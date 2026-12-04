//! `AppState::with_meter`: usage is read from streamed responses and a meter can refuse requests.

use std::convert::Infallible;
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

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::meter::{Meter, Metered, Usage};
use keyveil::proxy::{serve_listener, AppState};

type Seen = (String, String, String, Option<Usage>, Option<String>);

#[derive(Default)]
struct Budget {
    limit: u64,
    /// Services left unmetered.
    skip: Vec<&'static str>,
    used: Mutex<u64>,
    in_flight: Mutex<i64>,
    sizes: Mutex<Vec<(u64, u64, bool)>>,
    seen: Mutex<Vec<Seen>>,
}

impl Meter for Budget {
    fn meters(&self, _caller: &str, service: &str) -> bool {
        !self.skip.contains(&service)
    }
    fn admit(&self, _caller: &str, _service: &str) -> Result<(), String> {
        if *self.used.lock().unwrap() >= self.limit {
            Err("daily tokens spent".into())
        } else {
            *self.in_flight.lock().unwrap() += 1;
            Ok(())
        }
    }
    fn release(&self, _caller: &str, _service: &str) {
        *self.in_flight.lock().unwrap() -= 1;
    }
    fn record(&self, r: Metered<'_>) {
        if let Some(u) = r.usage {
            *self.used.lock().unwrap() += u.total();
        }
        self.sizes
            .lock()
            .unwrap()
            .push((r.request_bytes, r.response_bytes, r.complete));
        self.seen.lock().unwrap().push((
            r.caller.into(),
            r.service.into(),
            r.path.into(),
            r.usage,
            r.model.map(Into::into),
        ));
    }
}

/// Streams an SSE answer in several chunks, with usage in the last one, and reports the
/// Accept-Encoding it was sent in a header.
async fn llm_upstream() -> String {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let enc = req
                        .headers()
                        .get("accept-encoding")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let chunks: Vec<Result<hyper::body::Frame<Bytes>, Infallible>> = vec![
                        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n",
                        "data: {\"choices\":[{\"delta\":{\"content\":\" there\"}}],\"usage\":null}\n\n",
                        "data: {\"model\":\"gpt-test\",\"choices\":[],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":12}}\n\n",
                        "data: [DONE]\n\n",
                    ]
                    .into_iter()
                    .map(|c| Ok(hyper::body::Frame::data(Bytes::from(c))))
                    .collect();
                    let body = http_body_util::StreamBody::new(futures_util::stream::iter(chunks));
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", "text/event-stream")
                            .header("x-seen-accept-encoding", enc)
                            .body(body)
                            .unwrap(),
                    )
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
async fn usage_is_counted_and_budget_enforced() {
    ensure_crypto_provider();
    let upstream = llm_upstream().await;
    let (key, hash) = generate_virtual_key("kvk");
    let cfg = Config::from_yaml_str(&format!(
        r#"
services:
  llm:
    path_prefix: "/llm"
    strip_prefix: true
    upstream: "{upstream}"
    secret: "static://REAL"
    inject: {{ type: bearer }}
  other:
    path_prefix: "/other"
    strip_prefix: true
    upstream: "{upstream}"
    secret: "static://REAL"
    inject: {{ type: bearer }}
callers:
  - name: "app"
    virtual_key_hash: "{hash}"
    services:
      - service: llm
      - service: other
"#
    ))
    .unwrap();
    let budget = Arc::new(Budget {
        limit: 50,
        skip: vec!["other"],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(
        listener,
        AppState::new(cfg)
            .unwrap()
            .with_meter(Arc::clone(&budget) as Arc<dyn Meter>),
        std::future::pending(),
    ));
    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));
    let send = || {
        let req = Request::builder()
            .method("POST")
            .uri(format!("http://{addr}/llm/v1/chat/completions"))
            .header("authorization", format!("Bearer {key}"))
            .header("accept-encoding", "gzip, br")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        client.request(req)
    };

    // First request: streamed through untouched, 42 tokens counted.
    let resp = send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-seen-accept-encoding"], "identity");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(body.ends_with(b"data: [DONE]\n\n"));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*budget.used.lock().unwrap(), 42);
    assert_eq!(
        *budget.in_flight.lock().unwrap(),
        0,
        "released after the body ended"
    );
    {
        let sizes = budget.sizes.lock().unwrap();
        assert_eq!(sizes[0].0, 2, "request body was {{}}");
        assert!(sizes[0].1 > 100 && sizes[0].2, "{:?}", sizes[0]);
    }
    {
        let seen = budget.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "app");
        assert_eq!(seen[0].1, "llm");
        assert_eq!(seen[0].2, "/v1/chat/completions");
        assert_eq!(seen[0].4.as_deref(), Some("gpt-test"));
    }

    // Second: still under 50, allowed; brings the total to 84.
    let resp = send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*budget.used.lock().unwrap(), 84);

    // Third: over budget, refused before reaching the API.
    let resp = send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("budget_exceeded"));
    assert_eq!(budget.seen.lock().unwrap().len(), 2);

    // An unmetered service: still allowed, its encoding untouched, nothing recorded.
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/other/v1/chat/completions"))
        .header("authorization", format!("Bearer {key}"))
        .header("accept-encoding", "gzip, br")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-seen-accept-encoding"], "gzip, br");
    let _ = resp.into_body().collect().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(budget.seen.lock().unwrap().len(), 2);
}
