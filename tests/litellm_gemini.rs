use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

async fn start_keyveil(yaml: &str) -> (SocketAddr, oneshot::Sender<()>) {
    ensure_crypto_provider();
    let cfg = Config::from_yaml_str(yaml).expect("valid config");
    let state = AppState::new(cfg).expect("state");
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

#[tokio::test]
async fn litellm_gemini_e2e_non_streaming_sse_policies_errors_and_credential_isolation() {
    ensure_crypto_provider();
    let real_gemini_key = "AIzaSySyntheticGeminiProdKey_DO_NOT_LEAK_42";
    let (litellm_vk, litellm_vk_hash) = generate_virtual_key("kvk_litellm");
    let litellm_vk_for_assert = litellm_vk.clone();

    // Track every raw HTTP request header seen by the mock Gemini upstream
    let seen_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);

    // Raw TCP mock Gemini server supporting both JSON and genuine incremental chunked SSE
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let (up_tx, mut up_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_rx => break,
                accepted = up_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let seen_inner = Arc::clone(&seen_clone);
                    let real_key = real_gemini_key.to_string();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                        seen_inner.lock().await.push(req_text.clone());

                        let first_line = req_text.lines().next().unwrap_or("");
                        let mut parts = first_line.split_whitespace();
                        let _method = parts.next().unwrap_or("");
                        let target = parts.next().unwrap_or("/");

                        // Verify upstream received ONLY the real key in x-goog-api-key
                        let has_real_key = req_text
                            .lines()
                            .any(|l| l.to_ascii_lowercase() == format!("x-goog-api-key: {}", real_key.to_ascii_lowercase()));

                        if !has_real_key {
                            let body = r#"{"error":{"code":401,"message":"missing real gemini key"}}"#;
                            let resp = format!(
                                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }

                        if target.starts_with("/v1beta/models/gemini-2.5-flash:streamGenerateContent") {
                            // Genuine incremental SSE: 3 chunks spaced 350ms apart (total ~700ms+)
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(hdr.as_bytes()).await;
                            let _ = stream.flush().await;
                            for idx in 1..=3 {
                                let payload = format!(
                                    "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":\"chunk-{idx}\"}}]}}}}]}}\n\n"
                                );
                                let chunk = format!("{:x}\r\n{}\r\n", payload.len(), payload);
                                let _ = stream.write_all(chunk.as_bytes()).await;
                                let _ = stream.flush().await;
                                if idx < 3 {
                                    tokio::time::sleep(Duration::from_millis(350)).await;
                                }
                            }
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                            let _ = stream.flush().await;
                        } else if target == "/v1beta/models/gemini-2.5-flash:generateContent" {
                            let body = json!({
                                "candidates": [{"content": {"parts": [{"text": "Hello from Gemini"}]}}]
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else if target == "/v1beta/models/error-model:generateContent" {
                            // Upstream 400 echoing the injected key in both header and JSON body
                            let body = format!(
                                r#"{{"error":{{"code":400,"message":"Bad request with key {real_key}"}}}}"#
                            );
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nX-Upstream-Debug: key={real_key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else if target == "/v1beta/models/redirect-model:generateContent" {
                            let resp = format!(
                                "HTTP/1.1 302 Found\r\nLocation: https://evil.example/?key={real_key}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else {
                            let body = r#"{"models":[{"name":"models/gemini-2.5-flash"}]}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    });
                }
            }
        }
    });

    let yaml = format!(
        r#"
version: "1"
server:
  request_timeout_secs: 5
  response_body_idle_timeout_secs: 1
security:
  virtual_key_headers: ["x-goog-api-key"]
  scrub_error_responses: true
  scrub_response_headers: true
  reject_upstream_redirects: true
services:
  gemini:
    upstream: "http://{up_addr}"
    secret: "static://{real_gemini_key}"
    inject:
      type: header
      name: "x-goog-api-key"
      prefix: ""
callers:
  - name: litellm-gateway
    virtual_key_hash: "{litellm_vk_hash}"
    services:
      - service: gemini
        allow_methods: ["GET", "POST"]
        allow_paths:
          - "/v1beta/models"
          - "/v1beta/models/*"
          - "/v1beta/models/*:generateContent"
          - "/v1beta/models/*:streamGenerateContent"
          - "/v1beta/models/*:embedContent"
        deny_paths:
          - "/v1beta/tunedModels**"
          - "/v1beta/files**"
          - "/v1beta/cachedContents**"
"#
    );
    let (kv_addr, kv_stop) = start_keyveil(&yaml).await;
    let client = build_http_client(Duration::from_secs(10));

    // 1. Non-streaming generateContent succeeds
    let req1 = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{kv_addr}/v1beta/models/gemini-2.5-flash:generateContent"
        ))
        .header("x-goog-api-key", &litellm_vk)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"contents":[{"parts":[{"text":"hi"}]}]}"#,
        )))
        .unwrap();
    let resp1 = client.request(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let j1: Value =
        serde_json::from_slice(&resp1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        j1["candidates"][0]["content"]["parts"][0]["text"],
        "Hello from Gemini"
    );

    // 2. Genuine incremental SSE streamGenerateContent?alt=sse
    //    Verifies first frame arrives BEFORE final chunk (not buffered) AND active chunks survive
    //    past idle timeout without aborting.
    let sse_started = Instant::now();
    let req2 = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{kv_addr}/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        ))
        .header("x-goog-api-key", &litellm_vk)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"contents":[{"parts":[{"text":"stream"}]}]}"#,
        )))
        .unwrap();
    let resp2 = client.request(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let mut body2 = resp2.into_body();
    let mut arrival_times = Vec::new();
    let mut full_sse = String::new();
    while let Some(frame_res) = body2.frame().await {
        let frame = frame_res.expect("active SSE stream must not time out");
        if let Some(data) = frame.data_ref() {
            if !data.is_empty() {
                arrival_times.push(sse_started.elapsed());
                full_sse.push_str(&String::from_utf8_lossy(data));
            }
        }
    }
    assert!(
        full_sse.contains("chunk-1")
            && full_sse.contains("chunk-2")
            && full_sse.contains("chunk-3")
    );
    assert!(
        arrival_times.len() >= 2,
        "expected incremental SSE chunks, got {:?}",
        arrival_times
    );
    assert!(
        arrival_times[0] < Duration::from_millis(300),
        "first SSE chunk should arrive promptly (not buffered until end): {:?}",
        arrival_times
    );

    // 3. Denied endpoints blocked with 403 Forbidden (never forwarded to upstream)
    for (method, path) in [
        ("POST", "/v1beta/tunedModels"),
        ("DELETE", "/v1beta/files/abc123"),
        ("GET", "/v1beta/cachedContents"),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(format!("http://{kv_addr}{path}"))
            .header("x-goog-api-key", &litellm_vk)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for {method} {path}"
        );
    }

    // 4. Invalid x-goog-api-key rejected with 401 Unauthorized
    let req_bad = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{kv_addr}/v1beta/models/gemini-2.5-flash:generateContent"
        ))
        .header("x-goog-api-key", "kvk_wrong_key_12345")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp_bad = client.request(req_bad).await.unwrap();
    assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);

    // 5. Upstream 400 error echoing real Gemini key in body & header is scrubbed
    let req_err = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{kv_addr}/v1beta/models/error-model:generateContent"
        ))
        .header("x-goog-api-key", &litellm_vk)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp_err = client.request(req_err).await.unwrap();
    assert_eq!(resp_err.status(), StatusCode::BAD_REQUEST);
    let dbg_hdr = resp_err
        .headers()
        .get("x-upstream-debug")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let err_body =
        String::from_utf8_lossy(&resp_err.into_body().collect().await.unwrap().to_bytes())
            .to_string();
    assert!(!dbg_hdr.contains(real_gemini_key));
    assert!(dbg_hdr.contains("[REDACTED]"));
    assert!(!err_body.contains(real_gemini_key));
    assert!(err_body.contains("[REDACTED]"));

    // 6. Upstream 302 redirect rejected with 502 Bad Gateway (no Location forwarded)
    let req_redir = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{kv_addr}/v1beta/models/redirect-model:generateContent"
        ))
        .header("x-goog-api-key", &litellm_vk)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp_redir = client.request(req_redir).await.unwrap();
    assert_eq!(resp_redir.status(), StatusCode::BAD_GATEWAY);
    assert!(resp_redir.headers().get("location").is_none());

    // 7. Credential non-forwarding: mock Gemini upstream NEVER saw LiteLLM's virtual key
    let recorded = seen_headers.lock().await;
    assert!(!recorded.is_empty());
    for raw in recorded.iter() {
        assert!(
            !raw.contains(&litellm_vk_for_assert),
            "virtual key must NEVER be forwarded upstream! Saw: {raw}"
        );
    }

    let _ = kv_stop.send(());
    let _ = up_tx.send(());
}

#[tokio::test]
async fn example_litellm_gemini_yaml_validates_cleanly() {
    let raw = std::fs::read_to_string("examples/keyveil.litellm-gemini.yaml")
        .expect("example file must exist");
    let cfg = Config::from_yaml_str(&raw).expect("example config must validate cleanly");
    assert!(cfg.security.reject_upstream_redirects);
    assert!(cfg
        .security
        .virtual_key_headers
        .iter()
        .any(|h| h.eq_ignore_ascii_case("x-goog-api-key")));
    assert!(cfg.services.contains_key("gemini"));
}
