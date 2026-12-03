use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, build_http_client_with_tls, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

/// Generate an ephemeral self-signed TLS certificate valid for `localhost` and `127.0.0.1`,
/// returning `(server_tls_config_h2_only, client_tls_config_trusting_cert)`.
fn build_ephemeral_h2_tls_configs() -> (Arc<rustls::ServerConfig>, rustls::ClientConfig) {
    ensure_crypto_provider();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate ephemeral test cert");
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server tls config");
    // Enforce HTTP/2 over ALPN (matching Google Front End / generativelanguage.googleapis.com)
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server_cfg), client_cfg)
}

/// Start a strict offline HTTP/2 (TLS + ALPN h2) upstream server that mimics Google Front End:
/// - Rejects any HTTP/2 request containing an explicit `Host` header with `RST_STREAM(PROTOCOL_ERROR)`
/// - Validates `:authority` matches the configured upstream `<host>:<port>`
/// - Supports ordinary JSON POST and genuine incremental streaming responses
async fn start_strict_h2_upstream(
    server_cfg: Arc<rustls::ServerConfig>,
    expected_secret: String,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_authority = format!("localhost:{}", addr.port());
    let acceptor = TlsAcceptor::from(server_cfg);
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let acceptor = acceptor.clone();
                    let expected_auth = expected_authority.clone();
                    let expected_sec = expected_secret.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return };
                        let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let expected_auth = expected_auth.clone();
                            let expected_sec = expected_sec.clone();
                            tokio::spawn(async move {
                                // STRICT GOOGLE FRONT END CHECK:
                                // Reset HTTP/2 stream with PROTOCOL_ERROR if explicit Host header is present!
                                if req.headers().contains_key(http::header::HOST) {
                                    respond.send_reset(h2::Reason::PROTOCOL_ERROR);
                                    return;
                                }

                                let got_authority = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_string())
                                    .unwrap_or_default();
                                let got_key = req
                                    .headers()
                                    .get("x-goog-api-key")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let path = req.uri().path().to_string();

                                // Collect POST body if any
                                let mut body_stream = req.into_body();
                                let mut req_body = Vec::new();
                                while let Some(Ok(chunk)) = body_stream.data().await {
                                    req_body.extend_from_slice(&chunk);
                                    let _ = body_stream.flow_control().release_capacity(chunk.len());
                                }

                                if got_authority != expected_auth || got_key != expected_sec {
                                    let err_resp = Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(err_resp, false) {
                                        let msg = format!(
                                            "authority={got_authority} expected={expected_auth}"
                                        );
                                        let _ = send.send_data(Bytes::from(msg), true);
                                    }
                                    return;
                                }

                                if path.ends_with(":streamGenerateContent") {
                                    let ok_resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "text/event-stream")
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(ok_resp, false) {
                                        for i in 1..=3 {
                                            let frame = format!("data: h2-chunk-{i}\n\n");
                                            let _ = send.send_data(Bytes::from(frame), i == 3);
                                            if i < 3 {
                                                tokio::time::sleep(Duration::from_millis(120)).await;
                                            }
                                        }
                                    }
                                } else {
                                    let ok_resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(ok_resp, false) {
                                        let payload = json!({
                                            "protocol": "h2",
                                            "authority": got_authority,
                                            "path": path,
                                            "echo_body": String::from_utf8_lossy(&req_body),
                                        })
                                        .to_string();
                                        let _ = send.send_data(Bytes::from(payload), true);
                                    }
                                }
                            });
                        }
                    });
                }
            }
        }
    });

    (addr, tx)
}

#[tokio::test]
async fn strict_http2_upstream_rejects_explicit_host_and_succeeds_with_authority_post_and_streaming(
) {
    let real_secret = "AIzaSySyntheticH2Key_999";
    let (server_tls, client_tls) = build_ephemeral_h2_tls_configs();
    let (h2_addr, h2_stop) = start_strict_h2_upstream(server_tls, real_secret.to_string()).await;

    let (vk, vk_hash) = generate_virtual_key("kvk_h2");
    // Use `https://localhost:<non-default-port>` so authority carries host:port over TLS+ALPN h2
    let yaml = format!(
        r#"
version: "1"
security:
  virtual_key_headers: ["x-goog-api-key"]
  reject_upstream_redirects: true
services:
  gemini:
    upstream: "https://localhost:{port}"
    secret: "static://{real_secret}"
    inject:
      type: header
      name: "x-goog-api-key"
      prefix: ""
callers:
  - name: litellm
    virtual_key_hash: "{vk_hash}"
    services:
      - service: gemini
"#,
        port = h2_addr.port(),
    );

    let cfg = Config::from_yaml_str(&yaml).expect("valid config");
    let custom_client = build_http_client_with_tls(Duration::from_secs(5), client_tls);
    let state = AppState::with_http_client(cfg, custom_client).expect("state");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kv_addr = listener.local_addr().unwrap();
    let (kv_stop, kv_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_listener(listener, state, async move {
            let _ = kv_rx.await;
        })
        .await;
    });

    let client = build_http_client(Duration::from_secs(5));

    // 1. Ordinary POST with spoofed inbound Host header
    let req_post = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{kv_addr}/v1beta/models/gemini-2.5-flash:generateContent"
        ))
        .header("host", "spoofed-inbound-caller.example:9999")
        .header("x-goog-api-key", &vk)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(r#"{"prompt":"hello-h2"}"#)))
        .unwrap();
    let resp = client.request(req_post).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "HTTP/2 upstream rejected request (likely explicit Host header PROTOCOL_ERROR)"
    );
    let j: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j["protocol"], "h2");
    assert_eq!(j["authority"], format!("localhost:{}", h2_addr.port()));
    assert_eq!(j["echo_body"], r#"{"prompt":"hello-h2"}"#);

    // 2. Streaming SSE over HTTP/2
    let started = Instant::now();
    let req_sse = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{kv_addr}/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        ))
        .header("x-goog-api-key", &vk)
        .body(Full::new(Bytes::from(r#"{"stream":true}"#)))
        .unwrap();
    let resp_sse = client.request(req_sse).await.unwrap();
    assert_eq!(resp_sse.status(), StatusCode::OK);
    let mut body = resp_sse.into_body();
    let mut first_chunk_elapsed = None;
    let mut collected = String::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("h2 sse frame");
        if let Some(data) = frame.data_ref() {
            if !data.is_empty() {
                if first_chunk_elapsed.is_none() {
                    first_chunk_elapsed = Some(started.elapsed());
                }
                collected.push_str(&String::from_utf8_lossy(data));
            }
        }
    }
    assert!(collected.contains("h2-chunk-1") && collected.contains("h2-chunk-3"));
    assert!(
        first_chunk_elapsed.unwrap() < Duration::from_millis(200),
        "expected incremental HTTP/2 SSE delivery, first chunk took {:?}",
        first_chunk_elapsed
    );

    let _ = kv_stop.send(());
    let _ = h2_stop.send(());
}

#[tokio::test]
async fn http11_upstream_receives_canonical_host_with_non_default_port_post_and_streaming() {
    ensure_crypto_provider();
    let real_secret = "synthetic-h1-secret";

    // Raw HTTP/1.1 TCP upstream that inspects exact wire `Host:` header (including non-default port)
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let expected_host = format!("127.0.0.1:{}", up_addr.port());
    let (up_stop, mut up_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_rx => break,
                accepted = up_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let expected_host = expected_host.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                        let first = raw.lines().next().unwrap_or("");
                        let path = first.split_whitespace().nth(1).unwrap_or("/");
                        let host_headers: Vec<String> = raw
                            .lines()
                            .filter_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.eq_ignore_ascii_case("host") {
                                    Some(v.trim().to_string())
                                } else {
                                    None
                                }
                            })
                            .collect();

                        if host_headers != vec![expected_host.clone()] {
                            let body = format!("bad host headers: {:?}", host_headers);
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }

                        if path == "/stream" {
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                                .await;
                            for i in 1..=2 {
                                let msg = format!("data: h1-chunk-{i}\n\n");
                                let chunk = format!("{:x}\r\n{}\r\n", msg.len(), msg);
                                let _ = stream.write_all(chunk.as_bytes()).await;
                                let _ = stream.flush().await;
                                if i == 1 {
                                    tokio::time::sleep(Duration::from_millis(80)).await;
                                }
                            }
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                        } else {
                            let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                            let payload = json!({
                                "protocol": "http11",
                                "host": host_headers[0],
                                "body": body_part,
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                payload.len(),
                                payload
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    });
                }
            }
        }
    });

    let (vk, vk_hash) = generate_virtual_key("kvk_h1");
    let yaml = format!(
        r#"
version: "1"
services:
  api:
    upstream: "http://127.0.0.1:{port}"
    secret: "static://{real_secret}"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{vk_hash}"
    services:
      - service: api
"#,
        port = up_addr.port(),
    );
    let cfg = Config::from_yaml_str(&yaml).unwrap();
    let state = AppState::new(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kv_addr = listener.local_addr().unwrap();
    let (kv_stop, kv_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_listener(listener, state, async move {
            let _ = kv_rx.await;
        })
        .await;
    });

    let client = build_http_client(Duration::from_secs(5));

    // 1. Ordinary POST with spoofed inbound Host header -> Hyper must send single canonical Host: 127.0.0.1:<port>
    let r1 = client
        .request(
            Request::builder()
                .method("POST")
                .uri(format!("http://{kv_addr}/submit"))
                .header("host", "attacker-spoof.example:1234")
                .header("authorization", format!("Bearer {vk}"))
                .body(Full::new(Bytes::from("hello-h1")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let j1: Value =
        serde_json::from_slice(&r1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j1["host"], format!("127.0.0.1:{}", up_addr.port()));
    assert_eq!(j1["body"], "hello-h1");

    // 2. Streaming SSE over HTTP/1.1
    let r2 = client
        .request(
            Request::builder()
                .uri(format!("http://{kv_addr}/stream"))
                .header("authorization", format!("Bearer {vk}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let b2 =
        String::from_utf8(r2.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(b2.contains("h1-chunk-1") && b2.contains("h1-chunk-2"));

    let _ = kv_stop.send(());
    let _ = up_stop.send(());
}

#[test]
fn static_headers_cannot_reintroduce_conflicting_host_header() {
    let (_, hash) = generate_virtual_key("kvk");
    for bad_key in ["Host", "host", "HOST"] {
        let yaml = format!(
            r#"
version: "1"
services:
  gemini:
    upstream: "https://generativelanguage.googleapis.com"
    secret: "env://GEMINI_API_KEY"
    inject:
      type: header
      name: "x-goog-api-key"
      prefix: ""
    static_headers:
      "{bad_key}": "spoofed.example.com"
callers:
  - name: litellm
    virtual_key_hash: "{hash}"
    services:
      - service: gemini
"#
        );
        let err = Config::from_yaml_str(&yaml).expect_err("Host in static_headers must fail");
        assert!(
            err.to_string()
                .contains("static_headers must not set 'Host'"),
            "unexpected error: {err}"
        );
    }
}

#[test]
fn inject_header_rejects_host_case_insensitively_at_service_and_caller_override_levels() {
    let (_, hash) = generate_virtual_key("kvk");

    for bad_name in ["Host", "host", "HOST", "hOsT", " Host "] {
        // 1. Service-level inject.type: header with name: Host
        let svc_yaml = format!(
            r#"
version: "1"
services:
  gemini:
    upstream: "https://generativelanguage.googleapis.com"
    secret: "env://GEMINI_API_KEY"
    inject:
      type: header
      name: "{bad_name}"
      prefix: ""
callers:
  - name: litellm
    virtual_key_hash: "{hash}"
    services:
      - service: gemini
"#
        );
        let svc_err = Config::from_yaml_str(&svc_yaml)
            .expect_err("service-level Host inject header must be rejected");
        assert!(
            svc_err
                .to_string()
                .contains("inject.name must not be 'Host'"),
            "unexpected service-level error for '{bad_name}': {svc_err}"
        );

        // 2. Caller-binding inject override with name: Host
        let caller_yaml = format!(
            r#"
version: "1"
services:
  gemini:
    upstream: "https://generativelanguage.googleapis.com"
    secret: "env://GEMINI_API_KEY"
    inject:
      type: header
      name: "x-goog-api-key"
      prefix: ""
callers:
  - name: litellm
    virtual_key_hash: "{hash}"
    services:
      - service: gemini
        inject:
          type: header
          name: "{bad_name}"
          prefix: ""
"#
        );
        let caller_err = Config::from_yaml_str(&caller_yaml)
            .expect_err("caller-override Host inject header must be rejected");
        assert!(
            caller_err
                .to_string()
                .contains("inject.name must not be 'Host'"),
            "unexpected caller-override error for '{bad_name}': {caller_err}"
        );
    }
}
