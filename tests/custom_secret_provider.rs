//! Embedder-registered secret providers (`AppState::with_secret_providers`).

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use keyveil::auth::generate_virtual_key;
use keyveil::config::{validate_custom_secret_scheme, Config};
use keyveil::error::KeyveilError;
use keyveil::http_client::{build_http_client, ensure_crypto_provider};
use keyveil::metrics::Metrics;
use keyveil::proxy::{serve_listener, AppState};
use keyveil::secrets::{SecretProvider, SecretStore, SecretValue};

/// In-memory provider standing in for an OS keychain.
struct VaultProvider {
    scheme: &'static str,
    items: HashMap<&'static str, &'static str>,
}

#[async_trait]
impl SecretProvider for VaultProvider {
    fn scheme(&self) -> &'static str {
        self.scheme
    }

    async fn fetch(&self, reference: &str) -> Result<SecretValue, KeyveilError> {
        self.items
            .get(reference)
            .map(|v| SecretValue::new((*v).to_string()))
            .ok_or_else(|| KeyveilError::SecretProvider(format!("no item '{reference}'")))
    }
}

fn vault(scheme: &'static str) -> Arc<dyn SecretProvider> {
    Arc::new(VaultProvider {
        scheme,
        items: HashMap::from([("openai", "sk-real-from-vault")]),
    })
}

fn yaml(upstream: &str, hash: &str, secret: &str) -> String {
    format!(
        r#"
services:
  openai:
    upstream: "{upstream}"
    secret: "{secret}"
    inject:
      type: bearer
callers:
  - name: "app"
    virtual_key_hash: "{hash}"
    services:
      - service: openai
"#
    )
}

#[test]
fn custom_scheme_rejected_without_provider() {
    let (_, hash) = generate_virtual_key("kvk");
    let cfg = Config::from_yaml_str(&yaml("http://127.0.0.1:9", &hash, "vault://openai"));
    assert!(cfg.is_err(), "unknown scheme must be rejected by default");
}

#[test]
fn custom_scheme_accepted_only_when_registered() {
    let (_, hash) = generate_virtual_key("kvk");
    let raw: Config = serde_yaml_ng::from_str(&yaml("http://127.0.0.1:9", &hash, "vault://openai"))
        .expect("parse");
    assert!(raw.validate().is_err());
    assert!(raw.validate_with_secret_schemes(&["other"]).is_err());
    assert!(raw.validate_with_secret_schemes(&["vault"]).is_ok());
    assert!(AppState::with_secret_providers(raw, None, vec![vault("vault")]).is_ok());
}

#[test]
fn custom_reference_must_be_clean() {
    let (_, hash) = generate_virtual_key("kvk");
    for bad in ["vault://", "vault://a b", "vault://a\nb"] {
        let raw: Config =
            serde_yaml_ng::from_str(&yaml("http://127.0.0.1:9", &hash, bad)).expect("parse");
        assert!(
            raw.validate_with_secret_schemes(&["vault"]).is_err(),
            "{bad:?} must be rejected"
        );
    }
}

#[test]
fn builtin_and_malformed_schemes_cannot_be_claimed() {
    for scheme in [
        "gcp", "pg", "env", "file", "static", "", "Vault", "1x", "a_b", "a/b",
    ] {
        assert!(
            validate_custom_secret_scheme(scheme).is_err(),
            "{scheme:?} must be rejected"
        );
    }
    let metrics = Arc::new(Metrics::new());
    let cfg = Config::default();
    assert!(
        SecretStore::from_config_with_providers(
            &cfg.secrets,
            Arc::clone(&metrics),
            &[vault("env")]
        )
        .is_err(),
        "a custom provider must not replace env://"
    );
    assert!(
        SecretStore::from_config_with_providers(
            &cfg.secrets,
            metrics,
            &[vault("vault"), vault("vault")]
        )
        .is_err(),
        "duplicate custom schemes must be rejected"
    );
}

#[tokio::test]
async fn proxies_with_secret_from_custom_provider_and_survives_reload() {
    ensure_crypto_provider();

    // Upstream echoing the Authorization header it received.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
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

    let (key, hash) = generate_virtual_key("kvk");
    let upstream_url = format!("http://{upstream_addr}");
    let raw: Config =
        serde_yaml_ng::from_str(&yaml(&upstream_url, &hash, "vault://openai")).unwrap();
    let state = AppState::with_secret_providers(raw.clone(), None, vec![vault("vault")]).unwrap();

    // Reload must keep the custom provider.
    state
        .reload(raw)
        .await
        .expect("reload keeps custom providers");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_listener(listener, state, async move {
        let _ = rx.await;
    }));

    let client = build_http_client::<Full<Bytes>>(Duration::from_secs(5));
    let req = Request::builder()
        .uri(format!("http://{addr}/v1/models"))
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"Bearer sk-real-from-vault");
    let _ = tx.send(());
}
