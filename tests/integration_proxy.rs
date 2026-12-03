use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

/// Spin up a tiny mock HTTP server on an ephemeral port.
async fn start_mock_server<F, Fut>(handler: F) -> (SocketAddr, oneshot::Sender<()>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let h = Arc::clone(&h);
                            async move { Ok::<_, Infallible>(h(req).await) }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

/// Start a real Keyveil instance on an ephemeral port.
async fn start_keyveil(yaml: &str) -> (SocketAddr, oneshot::Sender<()>) {
    ensure_crypto_provider();
    let cfg = Config::from_yaml_str(yaml).expect("valid test config");
    let state = AppState::new(cfg).expect("app state");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = serve_listener(listener, state, async move {
            let _ = rx.await;
        })
        .await;
    });

    (addr, tx)
}

async fn send_req(req: Request<Full<Bytes>>) -> (StatusCode, http::HeaderMap, Bytes) {
    ensure_crypto_provider();
    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));
    let resp = client.request(req).await.expect("HTTP request succeeded");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

/// Echo upstream returning JSON with received method, path, query, headers, and body.
async fn start_echo_upstream() -> (SocketAddr, oneshot::Sender<()>) {
    start_mock_server(|req: Request<Incoming>| async move {
        let method = req.method().to_string();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("").to_string();
        let mut hdrs = serde_json::Map::new();
        for (k, v) in req.headers() {
            hdrs.insert(
                k.as_str().to_string(),
                Value::String(v.to_str().unwrap_or("").to_string()),
            );
        }
        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes).to_string();

        // Special test endpoints on the echo upstream
        if path == "/echo-secret-error" {
            let auth = hdrs
                .get("authorization")
                .and_then(Value::as_str)
                .unwrap_or("");
            let msg = format!("upstream auth failed for header: {auth}");
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header("content-type", "text/plain")
                .body(Full::new(Bytes::from(msg)))
                .unwrap();
        }
        if path == "/redirect-trap" {
            return Response::builder()
                .status(StatusCode::FOUND)
                .header("location", "https://attacker.invalid/steal")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        if path == "/sse" {
            let sse = "data: {\"chunk\":1}\n\ndata: {\"chunk\":2}\n\n";
            return Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Full::new(Bytes::from(sse)))
                .unwrap();
        }

        let payload = json!({
            "method": method,
            "path": path,
            "query": query,
            "headers": hdrs,
            "body": body_str,
        });
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(payload.to_string())))
            .unwrap()
    })
    .await
}

#[tokio::test]
async fn pure_magic_per_caller_secrets_and_header_hygiene() {
    let (up_addr, _up_stop) = start_echo_upstream().await;
    let (alice_key, alice_hash) = generate_virtual_key("kvk");
    let (bob_key, bob_hash) = generate_virtual_key("kvk");

    let yaml = format!(
        r#"
version: "1"
services:
  llm:
    upstream: "http://{up_addr}"
    secret: "static://REAL-DEFAULT-SECRET"
    inject: {{ type: bearer }}
    static_headers:
      x-static-flag: "enabled"
callers:
  - name: "alice"
    virtual_key_hash: "{alice_hash}"
    services:
      - service: "llm"
        secret: "static://REAL-ALICE-SECRET-999"
        allow_methods: ["GET", "POST"]
        allow_paths: ["/v1/**"]
        deny_paths: ["/v1/admin/**"]
  - name: "bob"
    virtual_key_hash: "{bob_hash}"
    services:
      - service: "llm"
        secret: "static://REAL-BOB-SECRET-888"
"#
    );

    let (kv_addr, _kv_stop) = start_keyveil(&yaml).await;

    // 1. Alice hits /v1/chat directly (Pure Magic: no prefix, no host, no service header!)
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{kv_addr}/v1/chat?stream=false"))
        .header("authorization", format!("Bearer {alice_key}"))
        .header("cookie", "session=should-be-stripped")
        .header("x-api-key", "extra-caller-key-stripped")
        .body(Full::new(Bytes::from(r#"{"msg":"hi"}"#)))
        .unwrap();
    let (status, _, body) = send_req(req).await;
    assert_eq!(status, StatusCode::OK);
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["path"], "/v1/chat");
    assert_eq!(json["query"], "stream=false");
    assert_eq!(
        json["headers"]["authorization"],
        "Bearer REAL-ALICE-SECRET-999"
    );
    assert_eq!(json["headers"]["x-static-flag"], "enabled");
    assert!(json["headers"].get("cookie").is_none());
    assert!(json["headers"].get("x-api-key").is_none());
    assert!(!body
        .windows(alice_key.len())
        .any(|w| w == alice_key.as_bytes()));

    // 2. Bob hits the exact same URL -> gets BOB's secret automatically!
    let req_bob = Request::builder()
        .method("GET")
        .uri(format!("http://{kv_addr}/v1/models"))
        .header("x-api-key", &bob_key)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, body) = send_req(req_bob).await;
    assert_eq!(status, StatusCode::OK);
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json["headers"]["authorization"],
        "Bearer REAL-BOB-SECRET-888"
    );

    // 3. Policy enforcement: Alice denied on /v1/admin/keys, DELETE method, and traversal
    let deny_req = Request::builder()
        .method("GET")
        .uri(format!("http://{kv_addr}/v1/admin/keys"))
        .header("authorization", format!("Bearer {alice_key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_req(deny_req).await.0, StatusCode::FORBIDDEN);

    let del_req = Request::builder()
        .method("DELETE")
        .uri(format!("http://{kv_addr}/v1/chat"))
        .header("authorization", format!("Bearer {alice_key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_req(del_req).await.0, StatusCode::FORBIDDEN);

    let trav_req = Request::builder()
        .method("GET")
        .uri(format!("http://{kv_addr}/v1/chat/../../admin"))
        .header("authorization", format!("Bearer {alice_key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_req(trav_req).await.0, StatusCode::BAD_REQUEST);

    // 4. Secret scrubbing when upstream echoes the secret in an error body
    let scrub_req = Request::builder()
        .method("GET")
        .uri(format!("http://{kv_addr}/echo-secret-error"))
        .header("authorization", format!("Bearer {bob_key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, body) = send_req(scrub_req).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(!text.contains("REAL-BOB-SECRET-888"));
    assert!(text.contains("[REDACTED]"));

    // 5. Never follow 302 redirects (no credential leak to attacker host)
    let redir_req = Request::builder()
        .method("GET")
        .uri(format!("http://{kv_addr}/redirect-trap"))
        .header("authorization", format!("Bearer {bob_key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, hdrs, _) = send_req(redir_req).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        hdrs.get("location").unwrap().to_str().unwrap(),
        "https://attacker.invalid/steal"
    );

    // 6. SSE streaming passthrough
    let sse_req = Request::builder()
        .method("GET")
        .uri(format!("http://{kv_addr}/sse"))
        .header("authorization", format!("Bearer {bob_key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, hdrs, body) = send_req(sse_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hdrs.get("content-type").unwrap().to_str().unwrap(),
        "text/event-stream"
    );
    assert!(String::from_utf8_lossy(&body).contains("{\"chunk\":2}"));
}

#[tokio::test]
async fn multi_service_routing_and_all_injection_modes() {
    let (up_addr, _up_stop) = start_echo_upstream().await;
    let (key, hash) = generate_virtual_key("kvk");

    let yaml = format!(
        r#"
version: "1"
services:
  gitlab:
    upstream: "http://{up_addr}"
    secret: "static://glpat-real-123"
    path_prefix: "/gitlab"
    inject:
      type: header
      name: "PRIVATE-TOKEN"
  basicapi:
    upstream: "http://{up_addr}"
    secret: "static://top-pass"
    hosts: ["basic.proxy.local"]
    inject:
      type: basic
      username: "svc-user"
  queryapi:
    upstream: "http://{up_addr}"
    secret: "static://qkey-777"
    inject:
      type: query
      param: "api_key"
callers:
  - name: "multi"
    virtual_key_hash: "{hash}"
    services:
      - service: "gitlab"
      - service: "basicapi"
      - service: "queryapi"
"#
    );

    let (kv_addr, _kv_stop) = start_keyveil(&yaml).await;

    // Path prefix routing + custom header injection
    let r1 = Request::builder()
        .uri(format!("http://{kv_addr}/gitlab/api/v4/projects"))
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (s1, _, b1) = send_req(r1).await;
    assert_eq!(s1, StatusCode::OK);
    let j1: Value = serde_json::from_slice(&b1).unwrap();
    assert_eq!(j1["path"], "/api/v4/projects");
    assert_eq!(j1["headers"]["private-token"], "glpat-real-123");

    // Host routing + Basic Auth injection
    let r2 = Request::builder()
        .uri(format!("http://{kv_addr}/items"))
        .header("host", "basic.proxy.local")
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (s2, _, b2) = send_req(r2).await;
    assert_eq!(s2, StatusCode::OK);
    let j2: Value = serde_json::from_slice(&b2).unwrap();
    let expected_basic = format!("Basic {}", STANDARD.encode("svc-user:top-pass"));
    assert_eq!(j2["headers"]["authorization"], expected_basic);

    // Built-in /s/<service>/ routing + Query injection stripping smuggled param & spoofed Forwarded headers
    let r3 = Request::builder()
        .uri(format!(
            "http://{kv_addr}/s/queryapi/search?api_key=attacker_evil&q=rust"
        ))
        .header("authorization", format!("Bearer {key}"))
        .header("x-forwarded-host", "evil.attacker.com")
        .header("forwarded", "for=1.2.3.4;host=evil.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (s3, _, b3) = send_req(r3).await;
    assert_eq!(s3, StatusCode::OK);
    let j3: Value = serde_json::from_slice(&b3).unwrap();
    assert_eq!(j3["path"], "/search");
    assert_eq!(j3["query"], "q=rust&api_key=qkey-777");
    assert!(j3["headers"].get("x-forwarded-host").is_none());
    assert!(j3["headers"].get("forwarded").is_none());

    // Explicit X-Keyveil-Service header routing
    let r4 = Request::builder()
        .uri(format!("http://{kv_addr}/direct"))
        .header("x-keyveil-service", "gitlab")
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (s4, _, b4) = send_req(r4).await;
    assert_eq!(s4, StatusCode::OK);
    let j4: Value = serde_json::from_slice(&b4).unwrap();
    assert_eq!(j4["headers"]["private-token"], "glpat-real-123");
}

#[tokio::test]
async fn zero_downtime_rotation_on_401_rate_limit_expiry_and_body_cap() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), "old-rotated-secret\n").unwrap();

    // Mock upstream that accepts only "new-rotated-secret"
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);
    let tmp_path_for_up = tmp.path().to_path_buf();
    let (up_addr, _up_stop) = start_mock_server(move |req: Request<Incoming>| {
        let attempts = Arc::clone(&attempts_clone);
        let secret_file = tmp_path_for_up.clone();
        async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            let auth = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "Bearer new-rotated-secret" {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from("rotated-ok")))
                    .unwrap()
            } else {
                // Simulate secret having been rotated right before this 401
                let _ = std::fs::write(&secret_file, "new-rotated-secret\n");
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from("expired")))
                    .unwrap()
            }
        }
    })
    .await;

    let (k_ok, h_ok) = generate_virtual_key("kvk");
    let (k_exp, h_exp) = generate_virtual_key("kvk");
    let (k_dis, h_dis) = generate_virtual_key("kvk");

    let yaml = format!(
        r#"
version: "1"
security:
  max_request_body_bytes: 32
secrets:
  cache_ttl_secs: 300
  refresh_cooldown_secs: 0
  retry_on_401: true
services:
  rot:
    upstream: "http://{up_addr}"
    secret: "file://{}"
    inject: {{ type: bearer }}
callers:
  - name: "ok-caller"
    virtual_key_hash: "{h_ok}"
    services: [{{ service: "rot" }}]
    rate_limit:
      requests_per_minute: 60
      burst: 2
  - name: "expired-caller"
    virtual_key_hash: "{h_exp}"
    expires_at: "2020-01-01T00:00:00Z"
    services: [{{ service: "rot" }}]
  - name: "disabled-caller"
    enabled: false
    virtual_key_hash: "{h_dis}"
    services: [{{ service: "rot" }}]
"#,
        tmp.path().display()
    );

    let (kv_addr, _kv_stop) = start_keyveil(&yaml).await;

    // 1. First request hits old secret -> upstream 401 -> Keyveil refreshes & retries -> 200!
    let r1 = Request::builder()
        .uri(format!("http://{kv_addr}/check"))
        .header("authorization", format!("Bearer {k_ok}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (s1, _, b1) = send_req(r1).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(b1.as_ref(), b"rotated-ok");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    // 2. Oversized body (>32 bytes) -> 413 Payload Too Large
    let r_big = Request::builder()
        .method("POST")
        .uri(format!("http://{kv_addr}/check"))
        .header("authorization", format!("Bearer {k_ok}"))
        .body(Full::new(Bytes::from(vec![b'x'; 64])))
        .unwrap();
    assert_eq!(send_req(r_big).await.0, StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Burst = 2 already consumed -> 3rd call hits 429 with Retry-After!
    let r_rl = Request::builder()
        .uri(format!("http://{kv_addr}/check"))
        .header("authorization", format!("Bearer {k_ok}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (s_rl, h_rl, _) = send_req(r_rl).await;
    assert_eq!(s_rl, StatusCode::TOO_MANY_REQUESTS);
    assert!(h_rl.get("retry-after").is_some());

    // 4. Expired caller -> 401; Disabled caller -> 403
    let r_exp = Request::builder()
        .uri(format!("http://{kv_addr}/check"))
        .header("authorization", format!("Bearer {k_exp}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_req(r_exp).await.0, StatusCode::UNAUTHORIZED);

    let r_dis = Request::builder()
        .uri(format!("http://{kv_addr}/check"))
        .header("authorization", format!("Bearer {k_dis}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_req(r_dis).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn gcp_service_account_oidc_jwks_and_gcp_secret_manager_e2e() {
    let (up_addr, _up_stop) = start_echo_upstream().await;

    // 1. Generate a real 2048-bit RSA keypair to act as Google OIDC issuer
    let priv_key = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let n_b64 = URL_SAFE_NO_PAD.encode(pub_key.n().to_be_bytes_trimmed_vartime());
    let e_b64 = URL_SAFE_NO_PAD.encode(pub_key.e().to_be_bytes_trimmed_vartime());
    let pem = priv_key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();

    // 2. Local mock Google JWKS server
    let jwks_payload = json!({
        "keys": [{
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": "test-kid-1",
            "n": n_b64,
            "e": e_b64,
        }]
    })
    .to_string();
    let (jwks_addr, _jwks_stop) = start_mock_server(move |_| {
        let body = jwks_payload.clone();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .header("cache-control", "public, max-age=300")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    // 3. Local mock GCP Metadata server + GCP Secret Manager v1 API
    let sm_hits = Arc::new(AtomicUsize::new(0));
    let sm_hits_clone = Arc::clone(&sm_hits);
    let (gcp_addr, _gcp_stop) = start_mock_server(move |req: Request<Incoming>| {
        let sm_hits = Arc::clone(&sm_hits_clone);
        async move {
            let path = req.uri().path().to_string();
            if path == "/computeMetadata/v1/instance/service-accounts/default/token" {
                assert_eq!(
                    req.headers()
                        .get("metadata-flavor")
                        .and_then(|v| v.to_str().ok()),
                    Some("Google")
                );
                let tok = json!({"access_token": "ya29.mock-gcp-token", "expires_in": 3600});
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(tok.to_string())))
                    .unwrap();
            }
            if path == "/v1/projects/demo-proj/secrets/my-api-secret/versions/latest:access" {
                assert_eq!(
                    req.headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer ya29.mock-gcp-token")
                );
                sm_hits.fetch_add(1, Ordering::SeqCst);
                let resp = json!({
                    "name": "projects/demo-proj/secrets/my-api-secret/versions/1",
                    "payload": { "data": STANDARD.encode("gcp-real-secret-42\n") }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(resp.to_string())))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    // Point GCP credentials_file to a non-existent path? No — ensure metadata path is hit by NOT setting GOOGLE_APPLICATION_CREDENTIALS
    // Wait: if the developer machine has ~/.config/gcloud/application_default_credentials.json, override CLOUDSDK_CONFIG temporarily?
    // Even cleaner: use a temporary Service Account JSON key pointing at our local mock token_endpoint!
    let sa_json = json!({
        "type": "service_account",
        "client_email": "keyveil-runtime@demo-proj.iam.gserviceaccount.com",
        "private_key": pem.as_str(),
        "token_uri": format!("http://{gcp_addr}/token")
    });
    let sa_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(sa_file.path(), sa_json.to_string()).unwrap();

    // Update mock GCP server to also accept /token? Better: spawn dedicated mock GCP server with /token + /v1/...:access!
    let sm_hits2 = Arc::new(AtomicUsize::new(0));
    let sm_hits2_clone = Arc::clone(&sm_hits2);
    let (gcp2_addr, _gcp2_stop) = start_mock_server(move |req: Request<Incoming>| {
        let sm_hits = Arc::clone(&sm_hits2_clone);
        async move {
            let path = req.uri().path().to_string();
            if path == "/token" {
                let tok = json!({"access_token": "ya29.sa-jwt-token", "expires_in": 3600});
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(tok.to_string())))
                    .unwrap();
            }
            if path == "/v1/projects/demo-proj/secrets/my-api-secret/versions/latest:access" {
                assert_eq!(
                    req.headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer ya29.sa-jwt-token")
                );
                sm_hits.fetch_add(1, Ordering::SeqCst);
                let resp = json!({
                    "payload": { "data": STANDARD.encode("gcp-real-secret-42\n") }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(resp.to_string())))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: "1"
oidc:
  audience: "https://keyveil.test"
  jwks_url: "http://{jwks_addr}/certs"
secrets:
  cache_ttl_secs: 300
  gcp:
    default_project: "demo-proj"
    credentials_file: "{}"
    api_endpoint: "http://{gcp2_addr}"
    token_endpoint: "http://{gcp2_addr}/token"
services:
  backend:
    upstream: "http://{up_addr}"
    secret: "gcp://my-api-secret"
    inject: {{ type: bearer }}
callers:
  - name: "agent-sa"
    gcp_service_account: "*@demo-proj.iam.gserviceaccount.com"
    services:
      - service: "backend"
"#,
        sa_file.path().display()
    );

    let (kv_addr, _kv_stop) = start_keyveil(&yaml).await;

    // Mint a valid RS256 OIDC JWT for agent-1@demo-proj.iam.gserviceaccount.com
    let now = chrono::Utc::now().timestamp();
    let enc_key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some("test-kid-1".to_string());

    let valid_jwt = jsonwebtoken::encode(
        &hdr,
        &json!({
            "iss": "https://accounts.google.com",
            "aud": "https://keyveil.test",
            "email": "agent-1@demo-proj.iam.gserviceaccount.com",
            "email_verified": true,
            "iat": now,
            "exp": now + 300,
        }),
        &enc_key,
    )
    .unwrap();

    // Call twice -> Secret Manager must only be hit ONCE (cached!)
    for _ in 0..2 {
        let req = Request::builder()
            .uri(format!("http://{kv_addr}/v1/hello"))
            .header("authorization", format!("Bearer {valid_jwt}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, _, body) = send_req(req).await;
        assert_eq!(status, StatusCode::OK);
        let j: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(j["headers"]["authorization"], "Bearer gcp-real-secret-42");
    }
    assert_eq!(sm_hits2.load(Ordering::SeqCst), 1);

    // Wrong audience -> 401
    let bad_aud_jwt = jsonwebtoken::encode(
        &hdr,
        &json!({
            "iss": "https://accounts.google.com",
            "aud": "https://wrong.test",
            "email": "agent-1@demo-proj.iam.gserviceaccount.com",
            "email_verified": true,
            "iat": now,
            "exp": now + 300,
        }),
        &enc_key,
    )
    .unwrap();
    let req_bad_aud = Request::builder()
        .uri(format!("http://{kv_addr}/v1/hello"))
        .header("authorization", format!("Bearer {bad_aud_jwt}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_req(req_bad_aud).await.0, StatusCode::UNAUTHORIZED);

    // Valid signature but unauthorized SA email -> 403
    let other_sa_jwt = jsonwebtoken::encode(
        &hdr,
        &json!({
            "iss": "https://accounts.google.com",
            "aud": "https://keyveil.test",
            "email": "evil@other-proj.iam.gserviceaccount.com",
            "email_verified": true,
            "iat": now,
            "exp": now + 300,
        }),
        &enc_key,
    )
    .unwrap();
    let req_other = Request::builder()
        .uri(format!("http://{kv_addr}/v1/hello"))
        .header("authorization", format!("Bearer {other_sa_jwt}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_req(req_other).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn oauth2_client_credentials_for_msgraph_salesforce_sap() {
    let (up_addr, _up_stop) = start_echo_upstream().await;
    let token_hits = Arc::new(AtomicUsize::new(0));
    let token_hits_clone = Arc::clone(&token_hits);

    let (oauth_addr, _oauth_stop) = start_mock_server(move |req: Request<Incoming>| {
        let hits = Arc::clone(&token_hits_clone);
        async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let body_str = String::from_utf8_lossy(&body);
            assert!(body_str.contains("grant_type=client_credentials"));
            assert!(body_str.contains("client_id=entra-app-123"));
            assert!(body_str.contains("client_secret=super-entra-secret"));
            assert!(body_str.contains("scope=https%3A%2F%2Fgraph.microsoft.com%2F.default"));
            hits.fetch_add(1, Ordering::SeqCst);
            let resp = json!({
                "token_type": "Bearer",
                "expires_in": 3600,
                "access_token": "eyJ-minted-graph-token-999"
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(resp.to_string())))
                .unwrap()
        }
    })
    .await;

    let (key, hash) = generate_virtual_key("kvk");
    let yaml = format!(
        r#"
version: "1"
services:
  msgraph:
    upstream: "http://{up_addr}"
    secret: "static://super-entra-secret"
    inject:
      type: oauth2_client_credentials
      token_url: "http://{oauth_addr}/oauth2/v2.0/token"
      client_id: "entra-app-123"
      scope: "https://graph.microsoft.com/.default"
callers:
  - name: "sharepoint-reader"
    virtual_key_hash: "{hash}"
    services:
      - service: "msgraph"
        allow_methods: ["GET"]
"#
    );

    let (kv_addr, _kv_stop) = start_keyveil(&yaml).await;

    // 2 calls -> token endpoint hit only ONCE (cached), upstream gets minted Bearer token
    for _ in 0..2 {
        let req = Request::builder()
            .uri(format!("http://{kv_addr}/v1.0/sites"))
            .header("authorization", format!("Bearer {key}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, _, body) = send_req(req).await;
        assert_eq!(status, StatusCode::OK);
        let j: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            j["headers"]["authorization"],
            "Bearer eyJ-minted-graph-token-999"
        );
    }
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);

    // Upstream echoing the minted OAuth2 access_token gets scrubbed too!
    let err_req = Request::builder()
        .uri(format!("http://{kv_addr}/echo-secret-error"))
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, body) = send_req(err_req).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(!text.contains("eyJ-minted-graph-token-999"));
    assert!(text.contains("[REDACTED]"));
}

#[tokio::test]
async fn home_page_and_control_endpoints_never_expose_secrets() {
    let (up_addr, _up_stop) = start_echo_upstream().await;
    let (key, hash) = generate_virtual_key("kvk");

    let yaml = format!(
        r#"
version: "1"
ui:
  enabled: true
  expose_topology: true
  expose_metrics: true
  expose_schema: true
services:
  secret-svc:
    description: "Demo service"
    upstream: "http://{up_addr}"
    secret: "static://NEVER-SHOW-THIS-SECRET"
    inject: {{ type: bearer }}
callers:
  - name: "public-caller"
    virtual_key_hash: "{hash}"
    services: [{{ service: "secret-svc" }}]
"#
    );

    let (kv_addr, _kv_stop) = start_keyveil(&yaml).await;

    // Unauthenticated GET / serves Home Page HTML with strict CSP
    let (s_home, h_home, b_home) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_home, StatusCode::OK);
    assert!(h_home
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    assert!(h_home.get("content-security-policy").is_some());
    assert!(String::from_utf8_lossy(&b_home).contains("Keyveil"));

    // /_keyveil/healthz & /_keyveil/readyz
    assert_eq!(
        send_req(
            Request::builder()
                .uri(format!("http://{kv_addr}/_keyveil/healthz"))
                .body(Full::new(Bytes::new()))
                .unwrap()
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send_req(
            Request::builder()
                .uri(format!("http://{kv_addr}/_keyveil/readyz"))
                .body(Full::new(Bytes::new()))
                .unwrap()
        )
        .await
        .0,
        StatusCode::OK
    );

    // /_keyveil/info never leaks secrets or key hashes
    let (s_info, _, b_info) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/_keyveil/info"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_info, StatusCode::OK);
    let info_str = String::from_utf8(b_info.to_vec()).unwrap();
    assert!(info_str.contains("secret-svc"));
    assert!(!info_str.contains("NEVER-SHOW-THIS-SECRET"));
    assert!(!info_str.contains(&hash));
    assert!(!info_str.contains(&key));

    // /_keyveil/metrics & /_keyveil/schema.json
    let (s_met, _, b_met) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/_keyveil/metrics"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_met, StatusCode::OK);
    assert!(String::from_utf8_lossy(&b_met).contains("keyveil_uptime_seconds"));

    let (s_sch, _, b_sch) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/_keyveil/schema.json"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_sch, StatusCode::OK);
    let schema_json: Value = serde_json::from_slice(&b_sch).unwrap();
    assert_eq!(schema_json["title"], "Config");
}

#[tokio::test]
async fn compressed_error_and_header_secret_scrubbing() {
    let real_secret = "sk-live-super-sensitive-998877";
    let (up_addr, _up_stop) = start_mock_server(move |req| async move {
        if req.uri().path() == "/gzip-err" {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-encoding", "gzip")
                .body(Full::new(Bytes::from_static(b"\x1f\x8bcompressed-payload")))
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(
                "www-authenticate",
                format!("Bearer error=\"bad\", leaked={real_secret}"),
            )
            .body(Full::new(Bytes::from(format!(
                "echoed secret: {real_secret}"
            ))))
            .unwrap()
    })
    .await;

    let (key, hash) = generate_virtual_key("kvk");
    let yaml = format!(
        r#"
version: "1"
services:
  api:
    upstream: "http://{up_addr}"
    secret: "static://{real_secret}"
    inject: {{ type: bearer }}
callers:
  - name: bot
    virtual_key_hash: "{hash}"
    services:
      - service: api
"#
    );
    let (kv_addr, _stop) = start_keyveil(&yaml).await;

    // F6: Compressed 500 error body replaced with sanitized JSON
    let (s1, _, b1) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/gzip-err"))
            .header("authorization", format!("Bearer {key}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s1, StatusCode::INTERNAL_SERVER_ERROR);
    let body1 = String::from_utf8_lossy(&b1);
    assert!(body1.contains("upstream_error"));
    assert!(!body1.contains("compressed-payload"));

    // F6: Error response header + body both scrubbed
    let (s2, h2, b2) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/hdr-err"))
            .header("authorization", format!("Bearer {key}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s2, StatusCode::BAD_REQUEST);
    let body2 = String::from_utf8_lossy(&b2);
    assert!(body2.contains("[REDACTED]"));
    assert!(!body2.contains(real_secret));
    let www = h2
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(www.contains("[REDACTED]"));
    assert!(!www.contains(real_secret));
}
