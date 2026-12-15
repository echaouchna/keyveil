//! `inject: match_caller`: the real secret goes in the same credential header (and scheme) the
//! caller used for its virtual key, never anywhere else, and the virtual key is never forwarded.

use std::convert::Infallible;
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
use keyveil::proxy::{serve_listener, AppState};

const CRED_HEADERS: [&str; 5] = [
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "x-keyveil-key",
    "private-token",
];

/// Upstream that answers with every credential header it received, one `name=value` per line.
async fn echo_upstream() -> String {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let mut seen = Vec::new();
                    for h in CRED_HEADERS {
                        if let Some(v) = req.headers().get(h).and_then(|v| v.to_str().ok()) {
                            seen.push(format!("{h}={v}"));
                        }
                    }
                    if let Some(q) = req.uri().query() {
                        seen.push(format!("query={q}"));
                    }
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(seen.join("\n")))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

fn config(
    upstream: &str,
    hash: &str,
    inject: &str,
) -> Result<Config, keyveil::error::KeyveilError> {
    Config::from_yaml_str(&format!(
        r#"
security:
  virtual_key_headers: ["x-goog-api-key"]
services:
  gemini:
    upstream: "{upstream}"
    secret: "static://REAL"
    inject: {inject}
callers:
  - name: "app"
    virtual_key_hash: "{hash}"
    services:
      - service: gemini
"#
    ))
}

#[tokio::test]
async fn real_key_follows_the_callers_header() {
    ensure_crypto_provider();
    let upstream = echo_upstream().await;
    let (key, hash) = generate_virtual_key("kvk");
    let cfg = config(
        &upstream,
        &hash,
        r#"{ type: match_caller, fallback: { type: header, name: x-goog-api-key } }"#,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(
        listener,
        AppState::new(cfg).unwrap(),
        std::future::pending(),
    ));
    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));

    use base64::Engine;
    let b64 = |s: String| base64::engine::general_purpose::STANDARD.encode(s);
    let basic_real = format!("authorization=Basic {}", b64("oauth2:REAL".into()));
    let cases: [(&str, String, &str); 7] = [
        // git's `https://oauth2:<key>@host/` URLs: the same user name, the real key.
        (
            "authorization",
            format!("Basic {}", b64(format!("oauth2:{key}"))),
            basic_real.as_str(),
        ),
        (
            "authorization",
            format!("Bearer {key}"),
            "authorization=Bearer REAL",
        ),
        (
            "authorization",
            format!("bearer {key}"),
            "authorization=Bearer REAL",
        ),
        (
            "authorization",
            format!("Token {key}"),
            "authorization=Token REAL",
        ),
        ("x-goog-api-key", key.clone(), "x-goog-api-key=REAL"),
        ("x-api-key", key.clone(), "x-api-key=REAL"),
        // Keyveil-only header: uses the fallback.
        ("x-keyveil-key", key.clone(), "x-goog-api-key=REAL"),
    ];
    for (header, value, expected) in cases {
        let req = Request::builder()
            .uri(format!("http://{addr}/v1beta/models?alt=sse"))
            .header(header, value.as_str())
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{header}");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body);
        // Exactly the expected credential, the query untouched, and never the virtual key.
        assert_eq!(
            body,
            format!("{expected}\nquery=alt=sse"),
            "{header}: {value}"
        );
        assert!(!body.contains(&key));
    }
}

#[tokio::test]
async fn default_fallback_is_bearer() {
    ensure_crypto_provider();
    let upstream = echo_upstream().await;
    let (key, hash) = generate_virtual_key("kvk");
    let cfg = config(&upstream, &hash, "{ type: match_caller }").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(
        listener,
        AppState::new(cfg).unwrap(),
        std::future::pending(),
    ));
    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));
    let req = Request::builder()
        .uri(format!("http://{addr}/x"))
        .header("x-keyveil-key", key.as_str())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let body = client
        .request(req)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&body[..], b"authorization=Bearer REAL");
}

#[test]
fn fallback_is_limited_to_headers() {
    let (_, hash) = generate_virtual_key("kvk");
    for bad in [
        "{ type: match_caller, fallback: { type: query, param: key } }",
        "{ type: match_caller, fallback: { type: basic } }",
        "{ type: match_caller, fallback: { type: match_caller } }",
        "{ type: match_caller, fallback: { type: header, name: host } }",
    ] {
        assert!(config("http://127.0.0.1:9", &hash, bad).is_err(), "{bad}");
    }
    assert!(config("http://127.0.0.1:9", &hash, "{ type: match_caller }").is_ok());
}
