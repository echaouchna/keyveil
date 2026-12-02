use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use ciborium::Value as CborValue;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use keyveil::admin::AdminController;
use keyveil::config::Config;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::proxy::{serve_listener, AppState};

async fn send_req(req: Request<Full<Bytes>>) -> (StatusCode, http::HeaderMap, Bytes) {
    ensure_crypto_provider();
    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));
    let resp = client.request(req).await.expect("HTTP request succeeded");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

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

/// Build a real W3C WebAuthn CBOR attestationObject for an ES256 (P-256) keypair.
fn build_es256_attestation(
    rp_id: &str,
    cred_id: &[u8],
    pub_uncompressed: &[u8],
    sign_count: u32,
) -> String {
    assert_eq!(pub_uncompressed.len(), 65);
    assert_eq!(pub_uncompressed[0], 0x04);
    let x = pub_uncompressed[1..33].to_vec();
    let y = pub_uncompressed[33..65].to_vec();

    // COSE_Key map: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    let cose = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer((-7).into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(1.into()),
        ),
        (CborValue::Integer((-2).into()), CborValue::Bytes(x)),
        (CborValue::Integer((-3).into()), CborValue::Bytes(y)),
    ]);
    let mut cose_bytes = Vec::new();
    ciborium::into_writer(&cose, &mut cose_bytes).unwrap();

    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x45); // UP (0x01) | UV (0x04) | AT (0x40)
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose_bytes);

    let att = CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_string()),
            CborValue::Text("none".to_string()),
        ),
        (
            CborValue::Text("attStmt".to_string()),
            CborValue::Map(vec![]),
        ),
        (
            CborValue::Text("authData".to_string()),
            CborValue::Bytes(auth_data),
        ),
    ]);
    let mut att_bytes = Vec::new();
    ciborium::into_writer(&att, &mut att_bytes).unwrap();
    URL_SAFE_NO_PAD.encode(att_bytes)
}

fn sign_es256_assertion(
    keypair: &EcdsaKeyPair,
    rp_id: &str,
    client_data_json: &[u8],
    sign_count: u32,
) -> (String, String) {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let client_hash = Sha256::digest(client_data_json);
    let mut msg = Vec::with_capacity(auth_data.len() + 32);
    msg.extend_from_slice(&auth_data);
    msg.extend_from_slice(&client_hash);

    let rng = SystemRandom::new();
    let sig = keypair.sign(&rng, &msg).unwrap();
    (
        URL_SAFE_NO_PAD.encode(&auth_data),
        URL_SAFE_NO_PAD.encode(sig.as_ref()),
    )
}

fn extract_cookie_pair(headers: &http::HeaderMap) -> String {
    let raw = headers
        .get("set-cookie")
        .expect("set-cookie header present")
        .to_str()
        .unwrap();
    raw.split(';').next().unwrap().to_string()
}

#[test]
fn empty_and_minimal_config_is_valid_with_ui_admin_and_db_opt_in() {
    let cfg = Config::from_yaml_str("{}").expect("empty config must be valid");
    assert!(!cfg.ui.enabled, "UI must be opt-in (false by default)");
    assert!(
        !cfg.admin.enabled,
        "Admin UI must be opt-in (false by default)"
    );
    assert!(
        !cfg.admin.allow_secret_writes,
        "Secret writes must be opt-in (false by default)"
    );
    assert!(cfg.services.is_empty());
    assert!(cfg.callers.is_empty());
}

#[tokio::test]
async fn passkey_admin_full_lifecycle_crud_write_only_secrets_and_persistence() {
    ensure_crypto_provider();

    // 1. Echo upstream to verify live hot-reloaded services & rotated secrets
    let (up_addr, _up_stop) = start_mock_server(|req: Request<Incoming>| async move {
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = json!({ "path": req.uri().path(), "authorization": auth }).to_string();
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;

    // 2. Temp directory for atomic FileStateStore & write-only file:// secrets
    let tmp_dir = tempfile::tempdir().unwrap();
    let state_file = tmp_dir.path().join("keyveil-state.json");
    let secrets_dir = tmp_dir.path().join("secrets");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kv_addr = listener.local_addr().unwrap();
    let origin = format!("http://localhost:{}", kv_addr.port());

    let yaml = format!(
        r#"
version: "1"
admin:
  enabled: true
  rp_id: "localhost"
  origin: "{origin}"
  allow_secret_writes: true
  writable_secrets_dir: "{}"
  store:
    type: file
    path: "{}"
"#,
        secrets_dir.display(),
        state_file.display()
    );

    let cfg = Config::from_yaml_str(&yaml).unwrap();
    let (admin_ctrl, merged_cfg, bootstrap_opt) =
        AdminController::init(cfg, kv_addr.port()).await.unwrap();
    let bootstrap_token = bootstrap_opt.expect("first-run bootstrap token generated");

    let app_state = AppState::with_admin(merged_cfg, Some(admin_ctrl)).unwrap();
    let (tx_stop, rx_stop) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_listener(listener, app_state, async move {
            let _ = rx_stop.await;
        })
        .await;
    });

    // 3. Unauthenticated UI is opt-in (disabled here), Admin HTML is served
    assert_eq!(
        send_req(
            Request::builder()
                .uri(format!("http://{kv_addr}/"))
                .body(Full::new(Bytes::new()))
                .unwrap()
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (s_admin_page, _, b_admin_page) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/_keyveil/admin"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_admin_page, StatusCode::OK);
    assert!(String::from_utf8_lossy(&b_admin_page).contains("Keyveil Admin"));

    // 3b. F9: Unauthenticated /api/status hides operational internals
    let (s_status_unauth, _, b_status_unauth) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/_keyveil/admin/api/status"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_status_unauth, StatusCode::OK);
    let unauth_st: Value = serde_json::from_slice(&b_status_unauth).unwrap();
    assert_eq!(unauth_st["authenticated"], false);
    assert!(unauth_st.get("store_type").is_none());
    assert!(unauth_st.get("allow_secret_writes").is_none());
    assert!(unauth_st.get("passkey_count").is_none());

    // 3c. F3: Missing Origin header on mutating endpoint rejected with 403
    let (s_no_origin, _, _) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/login/start"
            ))
            .body(Full::new(Bytes::from("{}")))
            .unwrap(),
    )
    .await;
    assert_eq!(s_no_origin, StatusCode::FORBIDDEN);

    // 3d. F3: Logout without CSRF rejected with 401
    let (s_logout_nocsrf, _, _) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!("http://{kv_addr}/_keyveil/admin/api/logout"))
            .header("origin", &origin)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_logout_nocsrf, StatusCode::UNAUTHORIZED);

    // 4. Wrong bootstrap token rejected (403)
    let (s_bad_bs, _, _) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/register/start"
            ))
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({"label": "Evil", "bootstrap_token": "wrong-token"}).to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_bad_bs, StatusCode::FORBIDDEN);

    // 5. Register real ES256 P-256 Passkey using one-time bootstrap token
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let keypair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let cred_id = b"test-passkey-cred-001";

    let (s_reg1, _, b_reg1) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/register/start"
            ))
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({"label": "MacBook Touch ID", "bootstrap_token": bootstrap_token})
                    .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_reg1, StatusCode::OK);
    let reg_start: Value = serde_json::from_slice(&b_reg1).unwrap();
    let reg_ch_id = reg_start["challenge_id"].as_str().unwrap();
    let reg_ch = reg_start["challenge"].as_str().unwrap();

    let reg_cd = json!({
        "type": "webauthn.create",
        "challenge": reg_ch,
        "origin": origin,
    })
    .to_string();
    let att_b64 = build_es256_attestation("localhost", cred_id, keypair.public_key().as_ref(), 1);

    let (s_reg2, h_reg2, b_reg2) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/register/finish"
            ))
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({
                    "challenge_id": reg_ch_id,
                    "client_data_json_b64": URL_SAFE_NO_PAD.encode(reg_cd.as_bytes()),
                    "attestation_object_b64": att_b64,
                    "label": "MacBook Touch ID",
                    "bootstrap_token": bootstrap_token,
                })
                .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_reg2, StatusCode::OK);
    let reg_done: Value = serde_json::from_slice(&b_reg2).unwrap();
    let pk_id = reg_done["passkey"]["id"].as_str().unwrap().to_string();
    let reg_cookie = extract_cookie_pair(&h_reg2);
    let reg_csrf = reg_done["csrf_token"].as_str().unwrap();
    assert!(!reg_cookie.is_empty() && !reg_csrf.is_empty());

    // 6. Test full Passkey login (webauthn.get) + clone detection (sign_count)
    let (s_log1, _, b_log1) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/login/start"
            ))
            .header("origin", &origin)
            .body(Full::new(Bytes::from("{}")))
            .unwrap(),
    )
    .await;
    assert_eq!(s_log1, StatusCode::OK);
    let log_start: Value = serde_json::from_slice(&b_log1).unwrap();
    let log_cd = json!({
        "type": "webauthn.get",
        "challenge": log_start["challenge"].as_str().unwrap(),
        "origin": origin,
    })
    .to_string();
    let (auth_data_b64, sig_b64) =
        sign_es256_assertion(&keypair, "localhost", log_cd.as_bytes(), 2);

    let (s_log2, h_log2, b_log2) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/login/finish"
            ))
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({
                    "challenge_id": log_start["challenge_id"].as_str().unwrap(),
                    "credential_id_b64": URL_SAFE_NO_PAD.encode(cred_id),
                    "client_data_json_b64": URL_SAFE_NO_PAD.encode(log_cd.as_bytes()),
                    "authenticator_data_b64": auth_data_b64,
                    "signature_b64": sig_b64,
                })
                .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_log2, StatusCode::OK);
    let log_done: Value = serde_json::from_slice(&b_log2).unwrap();
    let cookie = extract_cookie_pair(&h_log2);
    let csrf = log_done["csrf_token"].as_str().unwrap().to_string();

    // Replay with non-advancing sign_count (2 <= 2) must be rejected (401 clone protection)
    let (_, _, b_log_r) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/login/start"
            ))
            .header("origin", &origin)
            .body(Full::new(Bytes::from("{}")))
            .unwrap(),
    )
    .await;
    let lr: Value = serde_json::from_slice(&b_log_r).unwrap();
    let lr_cd = json!({
        "type": "webauthn.get",
        "challenge": lr["challenge"].as_str().unwrap(),
        "origin": origin,
    })
    .to_string();
    let (ad_r, sig_r) = sign_es256_assertion(&keypair, "localhost", lr_cd.as_bytes(), 2);
    let (s_clone, _, _) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/passkeys/login/finish"
            ))
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({
                    "challenge_id": lr["challenge_id"].as_str().unwrap(),
                    "credential_id_b64": URL_SAFE_NO_PAD.encode(cred_id),
                    "client_data_json_b64": URL_SAFE_NO_PAD.encode(lr_cd.as_bytes()),
                    "authenticator_data_b64": ad_r,
                    "signature_b64": sig_r,
                })
                .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_clone, StatusCode::UNAUTHORIZED);

    // 7. Missing CSRF rejected (401); wrong Origin rejected (403)
    assert_eq!(
        send_req(
            Request::builder()
                .method("PUT")
                .uri(format!("http://{kv_addr}/_keyveil/admin/api/services/demo"))
                .header("cookie", &cookie)
                .header("origin", &origin)
                .body(Full::new(Bytes::from("{}")))
                .unwrap()
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_req(
            Request::builder()
                .method("PUT")
                .uri(format!("http://{kv_addr}/_keyveil/admin/api/services/demo"))
                .header("cookie", &cookie)
                .header("x-keyveil-csrf", &csrf)
                .header("origin", "https://evil.example")
                .body(Full::new(Bytes::from("{}")))
                .unwrap()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // 8. Write-only secret creation (file:// inside writable_secrets_dir)
    let (s_sec, _, b_sec) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!("http://{kv_addr}/_keyveil/admin/api/secrets/write"))
            .header("cookie", &cookie)
            .header("x-keyveil-csrf", &csrf)
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({
                    "provider": "file",
                    "name": "backend-token",
                    "value": "REAL-SECRET-V1"
                })
                .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_sec, StatusCode::OK);
    let sec_json: Value = serde_json::from_slice(&b_sec).unwrap();
    let secret_uri = sec_json["uri"].as_str().unwrap().to_string();
    assert!(!String::from_utf8_lossy(&b_sec).contains("REAL-SECRET-V1"));

    // 9. Add Backend service via Admin API
    let (s_svc, _, _) = send_req(
        Request::builder()
            .method("PUT")
            .uri(format!(
                "http://{kv_addr}/_keyveil/admin/api/services/myapi"
            ))
            .header("cookie", &cookie)
            .header("x-keyveil-csrf", &csrf)
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({
                    "upstream": format!("http://{up_addr}"),
                    "secret": secret_uri,
                    "inject": { "type": "bearer" }
                })
                .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_svc, StatusCode::OK);

    // 10. Create Caller with auto-generated Virtual Key (shown once)
    let (s_cal, _, b_cal) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!("http://{kv_addr}/_keyveil/admin/api/callers"))
            .header("cookie", &cookie)
            .header("x-keyveil-csrf", &csrf)
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({
                    "name": "ui-created-agent",
                    "generate_virtual_key": true,
                    "services": [{ "service": "myapi", "allow_methods": ["GET"] }]
                })
                .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_cal, StatusCode::CREATED);
    let cal_json: Value = serde_json::from_slice(&b_cal).unwrap();
    let virtual_key = cal_json["virtual_key"].as_str().unwrap().to_string();
    assert!(virtual_key.starts_with("kvk_"));

    // 11. Live proxy call works IMMEDIATELY with newly created virtual key & secret!
    let (s_proxy1, _, b_proxy1) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/v1/test"))
            .header("authorization", format!("Bearer {virtual_key}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_proxy1, StatusCode::OK);
    let p1: Value = serde_json::from_slice(&b_proxy1).unwrap();
    assert_eq!(p1["authorization"], "Bearer REAL-SECRET-V1");

    // 12. Rotate the real secret via Write-Only Secret API -> cache evicted -> next call gets V2!
    let (s_rot, _, _) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!("http://{kv_addr}/_keyveil/admin/api/secrets/write"))
            .header("cookie", &cookie)
            .header("x-keyveil-csrf", &csrf)
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({
                    "provider": "file",
                    "name": "backend-token",
                    "value": "REAL-SECRET-V2"
                })
                .to_string(),
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(s_rot, StatusCode::OK);

    let (s_proxy2, _, b_proxy2) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/v1/test"))
            .header("authorization", format!("Bearer {virtual_key}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_proxy2, StatusCode::OK);
    let p2: Value = serde_json::from_slice(&b_proxy2).unwrap();
    assert_eq!(p2["authorization"], "Bearer REAL-SECRET-V2");

    // 13. Export YAML contains config & hash (never plaintext virtual key or secret!)
    let (s_exp, _, b_exp) = send_req(
        Request::builder()
            .uri(format!("http://{kv_addr}/_keyveil/admin/api/export"))
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(s_exp, StatusCode::OK);
    let exported = String::from_utf8(b_exp.to_vec()).unwrap();
    assert!(exported.contains("myapi"));
    assert!(exported.contains("ui-created-agent"));
    assert!(!exported.contains(&virtual_key));
    assert!(!exported.contains("REAL-SECRET-V2"));
    Config::from_yaml_str(&exported).expect("exported YAML must be valid");

    // 14. Cannot delete the last remaining Passkey (prevents lockout)
    assert_eq!(
        send_req(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "http://{kv_addr}/_keyveil/admin/api/passkeys/{pk_id}"
                ))
                .header("cookie", &cookie)
                .header("x-keyveil-csrf", &csrf)
                .header("origin", &origin)
                .body(Full::new(Bytes::new()))
                .unwrap()
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // 15. Verify atomic FileStateStore persisted services, callers, and passkeys on disk
    let _ = tx_stop.send(());
    assert!(state_file.is_file());
    let reloaded_cfg = Config::from_yaml_str(&yaml).unwrap();
    let (_, merged_after_restart, bootstrap_after_restart) =
        AdminController::init(reloaded_cfg, kv_addr.port())
            .await
            .unwrap();
    assert!(
        bootstrap_after_restart.is_none(),
        "passkey persisted -> no bootstrap token on restart"
    );
    assert!(merged_after_restart.services.contains_key("myapi"));
    assert!(merged_after_restart
        .callers
        .iter()
        .any(|c| c.name == "ui-created-agent"));

    // 16. Verify GCP Secret Manager write-only put_secret_version end-to-end against mock SM API
    let mut rng_rsa = rand::thread_rng();
    let rsa_priv = rsa::RsaPrivateKey::new(&mut rng_rsa, 2048).unwrap();
    let rsa_pem =
        rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_pem(&rsa_priv, rsa::pkcs1::LineEnding::LF)
            .unwrap();

    let (gcp_addr, _gcp_stop) = start_mock_server(|req: Request<Incoming>| async move {
        let path = req.uri().path().to_string();
        if path == "/token" {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(
                    json!({"access_token": "tok-write-1", "expires_in": 3600}).to_string(),
                )))
                .unwrap();
        }
        if path == "/v1/projects/p1/secrets" {
            return Response::builder()
                .status(StatusCode::CONFLICT) // already exists -> handled cleanly
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        if path == "/v1/projects/p1/secrets/s1:addVersion" {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                v["payload"]["data"].as_str().unwrap(),
                STANDARD.encode("gcp-val-99")
            );
            return Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(
                    json!({"name": "projects/p1/secrets/s1/versions/7"}).to_string(),
                )))
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let sa_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        sa_file.path(),
        json!({
            "type": "service_account",
            "client_email": "keyveil@p1.iam.gserviceaccount.com",
            "private_key": rsa_pem.as_str(),
            "token_uri": format!("http://{gcp_addr}/token")
        })
        .to_string(),
    )
    .unwrap();

    let gcp_provider = keyveil::secrets::gcp::GcpSecretManagerProvider::new(
        keyveil::config::GcpSecretProviderConfig {
            default_project: Some("p1".to_string()),
            api_endpoint: format!("http://{gcp_addr}"),
            token_endpoint: format!("http://{gcp_addr}/token"),
            credentials_file: Some(sa_file.path().display().to_string()),
            ..Default::default()
        },
    );
    let version = gcp_provider
        .put_secret_version("s1", b"gcp-val-99")
        .await
        .unwrap();
    assert_eq!(version, "projects/p1/secrets/s1/versions/7");
}
