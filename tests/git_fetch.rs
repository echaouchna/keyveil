//! git through a read-only binding: fetching (`POST …/git-upload-pack`) is allowed with
//! `allow_git_fetch`, pushing never is, and git is challenged for the key in its URL.

use std::convert::Infallible;
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

async fn ok_upstream() -> String {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

async fn start(git_fetch: bool) -> (String, String) {
    ensure_crypto_provider();
    let upstream = ok_upstream().await;
    let (key, hash) = generate_virtual_key("kvk");
    let cfg = Config::from_yaml_str(&format!(
        r#"
services:
  gitlab:
    upstream: "{upstream}"
    secret: "static://REAL"
    inject: {{ type: match_caller }}
callers:
  - name: "app"
    virtual_key_hash: "{hash}"
    services:
      - service: gitlab
        allow_methods: ["GET", "HEAD"]
        deny_paths: ["/secret/**"]
        allow_git_fetch: {git_fetch}
"#
    ))
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(
        listener,
        AppState::new(cfg).unwrap(),
        std::future::pending(),
    ));
    (format!("http://{addr}"), key)
}

async fn status(
    base: &str,
    method: &str,
    path: &str,
    auth: Option<String>,
    ua: &str,
) -> Response<Incoming> {
    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));
    let mut req = Request::builder()
        .method(method)
        .uri(format!("{base}{path}"))
        .header("user-agent", ua);
    if let Some(a) = auth {
        req = req.header("authorization", a);
    }
    client
        .request(req.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap()
}

fn basic(key: &str) -> Option<String> {
    Some(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("oauth2:{key}"))
    ))
}

#[tokio::test]
async fn read_only_binding_can_fetch_but_not_push() {
    let (base, key) = start(true).await;
    let cases = [
        ("GET", "/g/r.git/info/refs", StatusCode::OK),
        ("POST", "/g/r.git/git-upload-pack", StatusCode::OK),
        ("POST", "/g/r.git/git-receive-pack", StatusCode::FORBIDDEN),
        ("POST", "/api/v4/projects", StatusCode::FORBIDDEN),
        ("POST", "/g/git-upload-pack/x", StatusCode::FORBIDDEN),
        ("PUT", "/g/r.git/git-upload-pack", StatusCode::FORBIDDEN),
        // deny_paths still applies.
        (
            "POST",
            "/secret/r.git/git-upload-pack",
            StatusCode::FORBIDDEN,
        ),
    ];
    for (method, path, want) in cases {
        let resp = status(&base, method, path, basic(&key), "git/2.45.0").await;
        assert_eq!(resp.status(), want, "{method} {path}");
    }
}

#[tokio::test]
async fn without_the_flag_read_only_means_get_and_head() {
    let (base, key) = start(false).await;
    let resp = status(
        &base,
        "POST",
        "/g/r.git/git-upload-pack",
        basic(&key),
        "git/2.45.0",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn git_is_challenged_for_its_credentials() {
    let (base, key) = start(true).await;
    let resp = status(&base, "GET", "/g/r.git/info/refs", None, "git/2.45.0").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers().get("www-authenticate").unwrap(),
        "Basic realm=\"Keyveil\""
    );
    // Other clients aren't: a browser would show a password prompt.
    let resp = status(&base, "GET", "/g/r.git/info/refs", None, "Mozilla/5.0").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().get("www-authenticate").is_none());
    // A wrong password is refused like any wrong key.
    let resp = status(
        &base,
        "GET",
        "/g/r.git/info/refs",
        basic("kvk_wrong"),
        "git/2.45.0",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = status(
        &base,
        "GET",
        "/g/r.git/info/refs",
        basic(&key),
        "git/2.45.0",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}
