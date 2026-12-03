use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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
async fn finding1_redirect_location_header_must_not_leak_secret() {
    ensure_crypto_provider();
    let real_secret = "AIzaSySyntheticGeminiSecret999";

    // Local mock upstream that echoes the injected secret into a 302 Location header
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let (up_tx, mut up_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_rx => break,
                accepted = up_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| async move {
                            let echoed = req
                                .headers()
                                .get("x-goog-api-key")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header("location", format!("https://redirect.local/next?key={echoed}"))
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    let (vk, vk_hash) = generate_virtual_key("kvk");
    let yaml = format!(
        r#"
version: "1"
security:
  virtual_key_headers: ["x-goog-api-key"]
services:
  gemini:
    upstream: "http://{up_addr}"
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
"#
    );
    let (kv_addr, kv_stop) = start_keyveil(&yaml).await;

    let client = build_http_client(Duration::from_secs(5));
    let req = Request::builder()
        .uri(format!("http://{kv_addr}/v1beta/models"))
        .header("x-goog-api-key", &vk)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let loc = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    assert!(
        !loc.contains(real_secret),
        "REPRODUCED FINDING #1: 302 Location leaked real secret: {loc}"
    );
    let _ = kv_stop.send(());
    let _ = up_tx.send(());
}

#[tokio::test]
async fn finding2_stalled_upstream_response_body_must_time_out() {
    ensure_crypto_provider();

    // Raw TCP mock upstream: sends 200 OK headers immediately, then stalls 3s before sending body
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let (up_tx, mut up_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_rx => break,
                accepted = up_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        let _ = stream.write_all(b"4\r\nlate\r\n0\r\n\r\n").await;
                    });
                }
            }
        }
    });

    let (vk, vk_hash) = generate_virtual_key("kvk");
    let yaml = format!(
        r#"
version: "1"
server:
  request_timeout_secs: 1
services:
  slow:
    upstream: "http://{up_addr}"
    secret: "static://synthetic-secret"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{vk_hash}"
    services:
      - service: slow
"#
    );
    let (kv_addr, kv_stop) = start_keyveil(&yaml).await;

    let started = Instant::now();
    let client = build_http_client(Duration::from_secs(5));
    let req = Request::builder()
        .uri(format!("http://{kv_addr}/delayed"))
        .header("authorization", format!("Bearer {vk}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let collected = resp.into_body().collect().await;
    let elapsed = started.elapsed();

    assert!(
        collected.is_err(),
        "REPRODUCED FINDING #2: stalled response body succeeded after {:?} instead of timing out",
        elapsed
    );
    let _ = kv_stop.send(());
    let _ = up_tx.send(());
}

#[tokio::test]
async fn finding1_200_header_scrubbing_and_redirect_rejection_policy() {
    ensure_crypto_provider();
    let real_secret = "AIzaSySyntheticHeaderSecret777";

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let (up_tx, mut up_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_rx => break,
                accepted = up_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| async move {
                            let secret = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            if req.uri().path() == "/redir" {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::TEMPORARY_REDIRECT)
                                        .header("location", format!("https://other.local/?tok={secret}"))
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("x-debug-echo", secret)
                                    .body(Full::new(Bytes::from("ok")))
                                    .unwrap(),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    let (vk, vk_hash) = generate_virtual_key("kvk");
    let yaml = format!(
        r#"
version: "1"
security:
  scrub_response_headers: true
  reject_upstream_redirects: true
services:
  api:
    upstream: "http://{up_addr}"
    secret: "static://{real_secret}"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{vk_hash}"
    services:
      - service: api
"#
    );
    let (kv_addr, kv_stop) = start_keyveil(&yaml).await;
    let client = build_http_client(Duration::from_secs(5));

    // 200 OK header echoing secret must be scrubbed
    let r_ok = client
        .request(
            Request::builder()
                .uri(format!("http://{kv_addr}/ok"))
                .header("authorization", format!("Bearer {vk}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    let echo = r_ok
        .headers()
        .get("x-debug-echo")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(!echo.contains(real_secret));
    assert!(echo.contains("[REDACTED]"));

    // 307 redirect must be rejected with 502 Bad Gateway
    let r_redir = client
        .request(
            Request::builder()
                .uri(format!("http://{kv_addr}/redir"))
                .header("authorization", format!("Bearer {vk}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_redir.status(), StatusCode::BAD_GATEWAY);
    assert!(r_redir.headers().get("location").is_none());

    let _ = kv_stop.send(());
    let _ = up_tx.send(());
}

#[tokio::test]
async fn finding2_slow_post_request_body_timeout_sse_heartbeat_and_disconnect_cancel() {
    ensure_crypto_provider();
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;

    let upstream_observed_close = Arc::new(AtomicBool::new(false));
    let observed_clone = Arc::clone(&upstream_observed_close);

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let (up_tx, mut up_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_rx => break,
                accepted = up_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let closed_flag = Arc::clone(&observed_clone);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("GET /heartbeat") {
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                                .await;
                            // 4 chunks spaced 450ms apart = ~1.35s total (> 1s idle timeout, each gap < 1s)
                            for i in 1..=4 {
                                let msg = format!("data: beat-{i}\n\n");
                                let chunk = format!("{:x}\r\n{}\r\n", msg.len(), msg);
                                if stream.write_all(chunk.as_bytes()).await.is_err() {
                                    return;
                                }
                                let _ = stream.flush().await;
                                if i < 4 {
                                    tokio::time::sleep(Duration::from_millis(450)).await;
                                }
                            }
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                        } else if req.starts_with("GET /infinite") {
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                                .await;
                            for i in 0..100 {
                                let msg = format!("data: tick-{i}\n\n");
                                let chunk = format!("{:x}\r\n{}\r\n", msg.len(), msg);
                                if stream.write_all(chunk.as_bytes()).await.is_err() {
                                    closed_flag.store(true, Ordering::SeqCst);
                                    return;
                                }
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    });
                }
            }
        }
    });

    let (vk, vk_hash) = generate_virtual_key("kvk");
    let yaml = format!(
        r#"
version: "1"
server:
  request_body_timeout_secs: 1
  request_timeout_secs: 5
  response_body_idle_timeout_secs: 1
services:
  api:
    upstream: "http://{up_addr}"
    secret: "static://synthetic"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{vk_hash}"
    services:
      - service: api
"#
    );
    let (kv_addr, kv_stop) = start_keyveil(&yaml).await;

    // 1. Slow-POST incoming request body times out with 408 Request Timeout
    let mut raw = tokio::net::TcpStream::connect(kv_addr).await.unwrap();
    let req_head = format!(
        "POST /slowpost HTTP/1.1\r\nHost: {kv_addr}\r\nAuthorization: Bearer {vk}\r\nContent-Length: 1024\r\n\r\nhello"
    );
    raw.write_all(req_head.as_bytes()).await.unwrap();
    raw.flush().await.unwrap();
    let mut resp_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(4), raw.read(&mut resp_buf))
        .await
        .expect("Keyveil must return 408 promptly")
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_str.starts_with("HTTP/1.1 408"),
        "expected 408 Request Timeout for slow POST body, got: {resp_str}"
    );

    // 2. Active SSE stream with heartbeats every 450ms survives past 1s idle timeout
    let client = build_http_client(Duration::from_secs(10));
    let r_hb = client
        .request(
            Request::builder()
                .uri(format!("http://{kv_addr}/heartbeat"))
                .header("authorization", format!("Bearer {vk}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_hb.status(), StatusCode::OK);
    let hb_body = String::from_utf8(
        r_hb.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(hb_body.contains("beat-1") && hb_body.contains("beat-4"));

    // 3. Downstream client disconnect promptly cancels upstream stream
    {
        let r_inf = client
            .request(
                Request::builder()
                    .uri(format!("http://{kv_addr}/infinite"))
                    .header("authorization", format!("Bearer {vk}"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_inf.status(), StatusCode::OK);
        let mut b = r_inf.into_body();
        let _first = b.frame().await;
        // Drop response body here -> closes downstream stream
    }
    // Give upstream loop up to 1.5s to notice socket close on next write
    for _ in 0..15 {
        if upstream_observed_close.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        upstream_observed_close.load(Ordering::SeqCst),
        "upstream stream should observe disconnect promptly after client drops"
    );

    let _ = kv_stop.send(());
    let _ = up_tx.send(());
}
