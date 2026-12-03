use std::convert::Infallible;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing_subscriber::fmt::MakeWriter;

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

#[derive(Clone, Default)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedLogBuffer {
    type Writer = BufferWriter;
    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

#[tokio::test]
async fn virtual_key_rotation_revokes_old_key_immediately_and_logs_neither_key() {
    ensure_crypto_provider();
    let log_buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_ansi(false)
        .json()
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let real_secret = "AIzaSySyntheticRotationUpstreamSecret_999";
    let (old_vk, old_hash) = generate_virtual_key("kvk_old");
    let (new_vk, new_hash) = generate_virtual_key("kvk_new");

    // Local mock upstream
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let (up_stop, mut up_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_rx => break,
                accepted = up_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let ok = req
                                .headers()
                                .get("x-goog-api-key")
                                .and_then(|v| v.to_str().ok())
                                == Some(real_secret);
                            let status = if ok { StatusCode::OK } else { StatusCode::UNAUTHORIZED };
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
                                    .unwrap(),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    let make_yaml = |hash: &str| {
        format!(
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
  - name: litellm-gateway
    virtual_key_hash: "{hash}"
    expires_at: "2029-01-01T00:00:00Z"
    rate_limit:
      requests_per_minute: 600
      burst: 100
    services:
      - service: gemini
        allow_methods: ["POST"]
        allow_paths: ["/v1beta/models/*:generateContent"]
"#
        )
    };

    let state = AppState::new(Config::from_yaml_str(&make_yaml(&old_hash)).unwrap()).unwrap();
    let state_for_reload = state.clone();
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
    let url = format!("http://{kv_addr}/v1beta/models/gemini-2.5-flash:generateContent");

    // 1. Old virtual key works before rotation
    let r1 = client
        .request(
            Request::builder()
                .method("POST")
                .uri(&url)
                .header("x-goog-api-key", &old_vk)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // 2. Rotate: atomically reload config with new virtual key hash (same path as SIGHUP / Admin UI)
    state_for_reload
        .reload(Config::from_yaml_str(&make_yaml(&new_hash)).unwrap())
        .await
        .unwrap();

    // 3. New virtual key works immediately
    let r2 = client
        .request(
            Request::builder()
                .method("POST")
                .uri(&url)
                .header("x-goog-api-key", &new_vk)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // 4. Old virtual key is revoked immediately (401)
    let r3 = client
        .request(
            Request::builder()
                .method("POST")
                .uri(&url)
                .header("x-goog-api-key", &old_vk)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::UNAUTHORIZED);

    // 5. Build identity endpoint exposes revision without config or secrets
    let r_ver = client
        .request(
            Request::builder()
                .uri(format!("http://{kv_addr}/_keyveil/version"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ver.status(), StatusCode::OK);
    let ver_bytes = r_ver.into_body().collect().await.unwrap().to_bytes();
    let ver_str = String::from_utf8_lossy(&ver_bytes);
    let ver_json: Value = serde_json::from_slice(&ver_bytes).unwrap();
    assert_eq!(ver_json["name"], "keyveil");
    assert_eq!(ver_json["version"], env!("CARGO_PKG_VERSION"));
    assert!(!ver_json["git_sha"].as_str().unwrap_or("").is_empty());
    assert!(!ver_str.contains(real_secret));
    assert!(!ver_str.contains(&old_vk));
    assert!(!ver_str.contains(&new_vk));
    assert!(!ver_str.contains("litellm-gateway"));
    assert!(!ver_str.contains("gemini"));

    // 6. Neither old virtual key, new virtual key, nor real upstream secret appeared in logs
    let logs = String::from_utf8_lossy(&log_buf.0.lock().unwrap()).to_string();
    assert!(!logs.contains(&old_vk), "old virtual key leaked into logs!");
    assert!(!logs.contains(&new_vk), "new virtual key leaked into logs!");
    assert!(
        !logs.contains(real_secret),
        "real upstream secret leaked into logs!"
    );

    let _ = kv_stop.send(());
    let _ = up_stop.send(());
}

#[test]
fn strict_policy_audit_flags_permissive_configs_and_passes_hardened_gemini_recipe() {
    let (_, hash) = generate_virtual_key("kvk");

    // Permissive config: still valid for backward compatibility, but strict audit flags all risks
    let permissive = format!(
        r#"
version: "1"
services:
  weak:
    upstream: "http://internal-api:8080"
    secret: "static://dev-only"
    inject: {{ type: bearer }}
callers:
  - name: overly-broad
    virtual_key_hash: "{hash}"
    services:
      - service: weak
"#
    );
    let cfg = Config::from_yaml_str(&permissive).expect("permissive config remains compatible");
    let warnings = cfg.strict_policy_warnings();
    let codes: Vec<&str> = warnings.iter().map(|w| w.code).collect();
    assert!(codes.contains(&"insecure_http_upstream"));
    assert!(codes.contains(&"static_secret"));
    assert!(codes.contains(&"redirects_allowed"));
    assert!(codes.contains(&"non_expiring_virtual_key"));
    assert!(codes.contains(&"missing_rate_limit"));
    assert!(codes.contains(&"unrestricted_methods"));
    assert!(codes.contains(&"unrestricted_paths"));
    for w in &warnings {
        assert!(
            !w.fix.is_empty(),
            "warning {} must include remediation fix",
            w.code
        );
    }

    // Broad wildcard path also flagged
    let broad_path = format!(
        r#"
version: "1"
security:
  reject_upstream_redirects: true
services:
  gemini:
    upstream: "https://generativelanguage.googleapis.com"
    secret: "env://GEMINI_API_KEY"
    inject: {{ type: header, name: "x-goog-api-key", prefix: "" }}
callers:
  - name: broad
    virtual_key_hash: "{hash}"
    expires_at: "2028-01-01T00:00:00Z"
    rate_limit: {{ requests_per_minute: 300, burst: 50 }}
    services:
      - service: gemini
        allow_methods: ["POST"]
        allow_paths: ["/v1beta/**"]
"#
    );
    let broad_cfg = Config::from_yaml_str(&broad_path).unwrap();
    let broad_codes: Vec<&str> = broad_cfg
        .strict_policy_warnings()
        .iter()
        .map(|w| w.code)
        .collect();
    assert_eq!(broad_codes, vec!["broad_allow_paths"]);

    // Hardened LiteLLM-Gemini examples pass strict audit with ZERO warnings
    for path in [
        "examples/keyveil.litellm-gemini.yaml",
        "examples/litellm-gemini-demo/keyveil.yaml",
    ] {
        let gemini_yaml = std::fs::read_to_string(path).unwrap();
        let gemini_cfg = Config::from_yaml_str(&gemini_yaml).unwrap();
        assert!(
            gemini_cfg.strict_policy_warnings().is_empty(),
            "{path} should pass --strict with 0 warnings, got: {:?}",
            gemini_cfg.strict_policy_warnings()
        );
    }
}
