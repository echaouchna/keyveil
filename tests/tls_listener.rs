//! `serve_tls_listener`: the same proxy over TLS, for clients that insist on https:// base URLs.

use std::sync::Arc;

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::http_client::ensure_crypto_provider;
use keyveil::proxy::{serve_tls_listener, AppState};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn config() -> Config {
    let (_, hash) = generate_virtual_key("kvk");
    Config::from_yaml_str(&format!(
        r#"
security:
  allowed_hosts: ["localhost", "127.0.0.1"]
services:
  demo:
    upstream: "http://127.0.0.1:9"
    secret: "static://demo"
    inject:
      type: bearer
callers:
  - name: "app"
    virtual_key_hash: "{hash}"
    services:
      - service: demo
"#
    ))
    .unwrap()
}

#[tokio::test]
async fn serves_https_with_the_given_certificate() {
    ensure_crypto_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let mut server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key)
        .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec()];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve_tls_listener(
        listener,
        AppState::new(config()).unwrap(),
        Arc::new(server),
        std::future::pending(),
    ));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));

    for name in ["localhost", "127.0.0.1"] {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from(name).unwrap().to_owned(), tcp)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        tls.write_all(
            format!("GET /_keyveil/healthz HTTP/1.1\r\nhost: {name}:{port}\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        let _ = tls.read_to_string(&mut out).await;
        assert!(out.starts_with("HTTP/1.1 200"), "{name}: {out}");
    }

    // A plain-HTTP request on the TLS port gets no response.
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.write_all(b"GET /_keyveil/healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out).await;
    assert!(!String::from_utf8_lossy(&out).contains("200"));
}
