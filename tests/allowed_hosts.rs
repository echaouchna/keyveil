//! `security.allowed_hosts`: a loopback proxy refuses requests addressed to other host names
//! (DNS rebinding from a web page), before any route, including `/_keyveil/*`, is served.

use keyveil::auth::generate_virtual_key;
use keyveil::config::Config;
use keyveil::proxy::{serve_listener, AppState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn config(allowed: &str) -> Config {
    let (_, hash) = generate_virtual_key("kvk");
    Config::from_yaml_str(&format!(
        r#"
security:
  allowed_hosts: {allowed}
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
    .expect("valid config")
}

async fn start(cfg: Config) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(cfg).unwrap();
    tokio::spawn(serve_listener(listener, state, std::future::pending()));
    port
}

async fn status(port: u16, request_head: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(format!("{request_head}connection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out.lines().next().unwrap_or_default().to_string()
}

#[tokio::test]
async fn only_listed_hosts_are_served() {
    let port = start(config(r#"["127.0.0.1", "localhost", "::1"]"#)).await;
    let get = |host: &str| format!("GET /_keyveil/healthz HTTP/1.1\r\nhost: {host}\r\n");

    for ok in [
        "127.0.0.1",
        &format!("127.0.0.1:{port}"),
        "LOCALHOST:7777",
        "[::1]:7777",
    ] {
        assert!(
            status(port, &get(ok)).await.contains(" 200 "),
            "{ok} should be served"
        );
    }
    for bad in [
        "evil.example",
        "evil.example:7777",
        "127.0.0.1.evil.example",
        "localhost.",
        "",
    ] {
        assert!(
            status(port, &get(bad)).await.contains(" 421 "),
            "{bad:?} must be refused"
        );
    }
    // No Host header at all.
    assert!(status(port, "GET /_keyveil/healthz HTTP/1.0\r\n")
        .await
        .contains(" 421 "));
    // Absolute-form target that disagrees with the Host header.
    let mismatch = "GET http://evil.example/_keyveil/healthz HTTP/1.1\r\nhost: 127.0.0.1\r\n";
    assert!(!status(port, mismatch).await.contains(" 200 "));
}

#[tokio::test]
async fn empty_list_accepts_any_host() {
    let port = start(config("[]")).await;
    let req = "GET /_keyveil/healthz HTTP/1.1\r\nhost: anything.example\r\n";
    assert!(status(port, req).await.contains(" 200 "));
}

#[test]
fn malformed_entries_are_rejected() {
    let (_, hash) = generate_virtual_key("kvk");
    for bad in [r#"[""]"#, r#"["a b"]"#, r#"["http://x/"]"#] {
        let yaml = format!(
            "security:\n  allowed_hosts: {bad}\nservices:\n  demo:\n    upstream: \"http://127.0.0.1:9\"\n    secret: \"static://d\"\n    inject:\n      type: bearer\ncallers:\n  - name: app\n    virtual_key_hash: \"{hash}\"\n    services:\n      - service: demo\n"
        );
        assert!(
            Config::from_yaml_str(&yaml).is_err(),
            "{bad} must be rejected"
        );
    }
}

#[tokio::test]
async fn web_pages_cannot_use_machine_host_names() {
    let (_, hash) = generate_virtual_key("kvk");
    let cfg = Config::from_yaml_str(&format!(
        r#"
security:
  allowed_hosts: ["127.0.0.1", "host.docker.internal"]
  no_browser_hosts: ["host.docker.internal"]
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
    .expect("valid config");
    let port = start(cfg).await;
    let req = |host: &str, extra: &str| {
        format!("GET /_keyveil/healthz HTTP/1.1\r\nhost: {host}\r\n{extra}")
    };
    // A program in a container: served.
    assert!(status(port, &req("host.docker.internal", ""))
        .await
        .contains(" 200 "));
    // A web page that rebound the name: refused, however it shows itself.
    for browser in [
        "origin: https://evil.example\r\n",
        "sec-fetch-site: cross-site\r\n",
        "Sec-Fetch-Mode: no-cors\r\n",
    ] {
        assert!(
            status(port, &req("host.docker.internal:7777", browser))
                .await
                .contains(" 421 "),
            "{browser:?} must be refused"
        );
    }
    // The loopback name itself stays usable from a browser (e.g. the home page).
    assert!(
        status(port, &req("127.0.0.1", "origin: http://127.0.0.1\r\n"))
            .await
            .contains(" 200 ")
    );
}
