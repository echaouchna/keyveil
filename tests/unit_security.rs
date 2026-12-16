use keyveil::auth::{generate_virtual_key, hash_virtual_key};
use keyveil::config::{Config, GcpSecretProviderConfig, InjectConfig};
use keyveil::policy::{glob_match, path_glob_match, sanitize_and_normalize_path};
use keyveil::proxy::scrub_secret_bytes;
use keyveil::secrets::envelope::{
    generate_master_key_b64, open_secret, parse_master_key, seal_secret, EnvMasterKeyEncryptor,
};
use keyveil::secrets::gcp::GcpSecretManagerProvider;
use keyveil::secrets::SecretValue;

#[test]
fn secret_value_debug_never_leaks_plaintext() {
    let secret = SecretValue::new("super-secret-token-xyz-999".to_string());
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("super-secret"));
    assert!(dbg.contains("REDACTED"));
}

#[test]
fn virtual_key_generation_and_hash_format() {
    let (k1, h1) = generate_virtual_key("kvk");
    let (k2, h2) = generate_virtual_key("kvk");
    assert_ne!(k1, k2);
    assert_ne!(h1, h2);
    assert!(k1.starts_with("kvk_"));
    assert!(h1.starts_with("sha256:"));
    assert_eq!(h1.len(), 7 + 64);
    assert_eq!(hash_virtual_key(&k1), h1);
}

#[test]
fn path_sanitization_blocks_all_traversal_variants() {
    assert_eq!(sanitize_and_normalize_path("/").unwrap(), "/");
    assert_eq!(
        sanitize_and_normalize_path("///v1//chat/completions").unwrap(),
        "/v1/chat/completions"
    );
    assert_eq!(
        sanitize_and_normalize_path("/v1/models/").unwrap(),
        "/v1/models/"
    );

    let bad_paths = [
        "relative/path",
        "/v1/../admin",
        "/v1/./admin",
        "/..",
        "/.",
        "/v1/%2e%2e/admin",
        "/v1/%2E%2E/admin",
        "/v1/%252e%252e/admin",
        "/v1/a%2fb",
        "/v1/a\\b",
        "/v1/a%5cb",
        "/v1/a%00b",
        "/v1/a\nb",
    ];
    for p in bad_paths {
        assert!(
            sanitize_and_normalize_path(p).is_err(),
            "expected '{p}' to be rejected"
        );
    }
}

#[test]
fn path_glob_and_email_glob_matching() {
    assert!(path_glob_match("/v1/models", "/v1/models"));
    assert!(!path_glob_match("/v1/models", "/v1/models/gpt-4"));
    assert!(path_glob_match("/v1/models/*", "/v1/models/gpt-4"));
    assert!(!path_glob_match("/v1/models/*", "/v1/models/gpt-4/extra"));
    assert!(path_glob_match("/v1/models/**", "/v1/models/gpt-4/extra"));
    assert!(path_glob_match(
        "/api/v4/projects/**",
        "/api/v4/projects/123/merge_requests"
    ));

    assert!(glob_match(
        "*@my-proj.iam.gserviceaccount.com",
        "agent-1@my-proj.iam.gserviceaccount.com"
    ));
    assert!(!glob_match(
        "*@my-proj.iam.gserviceaccount.com",
        "agent-1@other-proj.iam.gserviceaccount.com"
    ));
}

#[test]
fn gcp_secret_reference_resolution() {
    let provider = GcpSecretManagerProvider::new(GcpSecretProviderConfig {
        default_project: Some("my-proj".to_string()),
        ..Default::default()
    });

    assert_eq!(
        provider.resolve_resource_path("openai-key").unwrap(),
        "projects/my-proj/secrets/openai-key/versions/latest"
    );
    assert_eq!(
        provider.resolve_resource_path("openai-key:4").unwrap(),
        "projects/my-proj/secrets/openai-key/versions/4"
    );
    assert_eq!(
        provider
            .resolve_resource_path("projects/other/secrets/s1")
            .unwrap(),
        "projects/other/secrets/s1/versions/latest"
    );
    assert_eq!(
        provider
            .resolve_resource_path("projects/other/secrets/s1/versions/9")
            .unwrap(),
        "projects/other/secrets/s1/versions/9"
    );

    assert!(provider.resolve_resource_path("../escape").is_err());
    assert!(provider
        .resolve_resource_path("projects/p/secrets/s?foo=1")
        .is_err());
}

#[test]
fn scrub_secret_bytes_handles_raw_urlencoded_and_basic() {
    let secret = "sk-live+secret/12345";
    let (out, changed) = scrub_secret_bytes(
        b"upstream rejected key sk-live+secret/12345 and sk-live%2Bsecret%2F12345",
        secret,
        &InjectConfig::Bearer,
    );
    assert!(changed);
    let s = String::from_utf8(out.to_vec()).unwrap();
    assert!(!s.contains("sk-live"));
    assert!(!s.contains("12345"));
    assert_eq!(s, "upstream rejected key [REDACTED] and [REDACTED]");

    // Basic auth base64 form
    let (out2, changed2) = scrub_secret_bytes(
        b"bad auth YWRtaW46c3VwZXItc2VjcmV0",
        "super-secret",
        &InjectConfig::Basic {
            username: Some("admin".to_string()),
        },
    );
    assert!(changed2);
    assert_eq!(out2.as_ref(), b"bad auth [REDACTED]");
}

#[test]
fn config_validation_rejects_dangerous_and_invalid_configs() {
    let (_, hash) = generate_virtual_key("kvk");

    // 1. Embedded credentials in upstream URL rejected
    let bad_url = format!(
        r#"
version: "1"
services:
  s:
    upstream: "https://user:pass@api.example.com"
    secret: "static://abc"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{hash}"
    services: [{{ service: s }}]
"#
    );
    assert!(Config::from_yaml_str(&bad_url).is_err());

    // 2. Non-HTTP upstream scheme rejected (anti-SSRF)
    let bad_scheme = format!(
        r#"
version: "1"
services:
  s:
    upstream: "file:///etc/passwd"
    secret: "static://abc"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{hash}"
    services: [{{ service: s }}]
"#
    );
    assert!(Config::from_yaml_str(&bad_scheme).is_err());

    // 3. GCP SA caller without oidc.audience rejected
    let missing_aud = r#"
version: "1"
services:
  s:
    upstream: "https://api.example.com"
    secret: "static://abc"
    inject: { type: bearer }
callers:
  - name: sa
    gcp_service_account: "bot@proj.iam.gserviceaccount.com"
    services: [{ service: s }]
"#;
    assert!(Config::from_yaml_str(missing_aud).is_err());

    // 4. Shorthand gcp:// without default_project rejected
    let missing_proj = format!(
        r#"
version: "1"
services:
  s:
    upstream: "https://api.example.com"
    secret: "gcp://my-key"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{hash}"
    services: [{{ service: s }}]
"#
    );
    assert!(Config::from_yaml_str(&missing_proj).is_err());

    // 5. Reserved prefix /_keyveil rejected
    let reserved_prefix = format!(
        r#"
version: "1"
services:
  s:
    upstream: "https://api.example.com"
    secret: "static://abc"
    path_prefix: "/_keyveil/evil"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{hash}"
    services: [{{ service: s }}]
"#
    );
    assert!(Config::from_yaml_str(&reserved_prefix).is_err());
}

#[test]
fn committed_json_schema_matches_code() {
    let expected = Config::json_schema_string().unwrap();
    let on_disk = std::fs::read_to_string("schema/keyveil.schema.json")
        .expect("schema/keyveil.schema.json must exist");
    assert_eq!(
        on_disk.trim(),
        expected.trim(),
        "schema/keyveil.schema.json is out of sync; run `cargo run -- schema --out schema/keyveil.schema.json`"
    );
}

#[tokio::test]
async fn envelope_encryption_blocks_stolen_db_tampering_and_row_swapping() {
    let k1_b64 = generate_master_key_b64();
    let k2_b64 = generate_master_key_b64();
    let k1 = parse_master_key(&k1_b64).unwrap();
    let k2 = parse_master_key(&k2_b64).unwrap();

    let enc_v1 = EnvMasterKeyEncryptor::from_raw_key("env-v1".to_string(), k1.clone());

    // Seal a secret for ("prod-stripe", version 1)
    let sealed = seal_secret(&enc_v1, "prod-stripe", 1, "sk_live_top_secret_999")
        .await
        .unwrap();

    // Ciphertext and wrapped DEK must NEVER contain plaintext
    assert!(!sealed.ciphertext.windows(7).any(|w| w == b"sk_live"));
    assert!(!sealed.wrapped_dek.windows(7).any(|w| w == b"sk_live"));

    // 1. Valid open succeeds
    let opened = open_secret(&enc_v1, "prod-stripe", 1, &sealed)
        .await
        .unwrap();
    assert_eq!(opened.expose(), "sk_live_top_secret_999");

    // 2. Wrong KEK (stolen DB without master key) fails decryption
    let wrong_enc = EnvMasterKeyEncryptor::from_raw_key("env-v1".to_string(), k2.clone());
    assert!(open_secret(&wrong_enc, "prod-stripe", 1, &sealed)
        .await
        .is_err());

    // 3. Row-swapping attack: attacker copies row into ("dev-demo", 1) -> AAD mismatch blocks it!
    assert!(open_secret(&enc_v1, "dev-demo", 1, &sealed).await.is_err());

    // 4. Version-swapping attack: attacker changes version 1 -> 2 -> AAD mismatch blocks it!
    assert!(open_secret(&enc_v1, "prod-stripe", 2, &sealed)
        .await
        .is_err());

    // 5. Bit-flip tampering in ciphertext -> GCM auth tag rejects it!
    let mut tampered = sealed.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(open_secret(&enc_v1, "prod-stripe", 1, &tampered)
        .await
        .is_err());

    // 6. Zero-downtime KEK rotation: new active key "env-v2" with previous "env-v1" opens old row!
    let mut rotated = EnvMasterKeyEncryptor::from_raw_key("env-v2".to_string(), k2);
    rotated.add_previous_key("env-v1".to_string(), k1);
    let reopened = open_secret(&rotated, "prod-stripe", 1, &sealed)
        .await
        .unwrap();
    assert_eq!(reopened.expose(), "sk_live_top_secret_999");
}

#[test]
fn pg_secret_uri_requires_postgres_config() {
    let (_, hash) = generate_virtual_key("kvk");
    let missing_pg = format!(
        r#"
version: "1"
services:
  s:
    upstream: "https://api.example.com"
    secret: "pg://my-secret"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{hash}"
    services: [{{ service: s }}]
"#
    );
    assert!(Config::from_yaml_str(&missing_pg).is_err());

    let valid_pg = format!(
        r#"
version: "1"
secrets:
  postgres:
    url_env: "KEYVEIL_POSTGRES_URL"
    ssl_mode: require
    kek:
      type: master_key_env
      env: "KEYVEIL_MASTER_KEY"
      kek_id: "env-v1"
services:
  s:
    upstream: "https://api.example.com"
    secret: "pg://my-secret"
    inject: {{ type: bearer }}
callers:
  - name: c
    virtual_key_hash: "{hash}"
    services: [{{ service: s }}]
"#
    );
    assert!(Config::from_yaml_str(&valid_pg).is_ok());
}

#[test]
fn glob_iterative_no_stack_overflow_and_max_path_cap() {
    // F1: Oversized paths are rejected before glob evaluation
    let huge_path = format!("/{}", "a".repeat(5000));
    assert!(sanitize_and_normalize_path(&huge_path).is_err());

    // F1: Iterative DP handles 10,000-char inputs with consecutive ** without stack overflow
    let long_target = format!("/{}/end", "seg/".repeat(2500));
    assert!(path_glob_match("/**/**/**/end", &long_target));
    assert!(!path_glob_match("/**/**/**/other", &long_target));
}

#[test]
fn webauthn_challenge_map_bounded_against_memory_dos() {
    use keyveil::admin::webauthn::{ChallengeKind, PasskeyEngine, MAX_PENDING_CHALLENGES};

    // F2: Pending challenge map is strictly capped
    let mut engine = PasskeyEngine::new(
        "localhost".into(),
        "http://localhost:8080".into(),
        false,
        3600,
    );
    for _ in 0..MAX_PENDING_CHALLENGES {
        assert!(engine
            .create_challenge(ChallengeKind::Authentication, None)
            .is_ok());
    }
    assert!(engine
        .create_challenge(ChallengeKind::Authentication, None)
        .is_err());
}

#[test]
fn deny_rules_cover_the_collection_and_encoded_spellings() {
    use keyveil::policy::{path_glob_match, sanitize_and_normalize_path};
    // `/**` covers the collection itself, not just what's under it, nor its neighbours.
    assert!(path_glob_match("/user/keys/**", "/user/keys"));
    assert!(path_glob_match("/user/keys/**", "/user/keys/1"));
    assert!(path_glob_match(
        "/repos/*/*/actions/secrets/**",
        "/repos/a/b/actions/secrets"
    ));
    assert!(!path_glob_match("/user/keys/**", "/user/keysx"));
    assert!(!path_glob_match("/user/keys/**", "/user"));
    // Encoded letters mean the letters, and are what's sent.
    let n = |p: &str| sanitize_and_normalize_path(p).unwrap();
    assert_eq!(n("/v1/fine_%74uning/jobs"), "/v1/fine_tuning/jobs");
    assert_eq!(n("/api/v1/k%65ys/%7Eme"), "/api/v1/keys/~me");
    assert!(path_glob_match(
        "/v1/fine_tuning/**",
        &n("/v1/%66ine_tuning/jobs")
    ));
    // Anything else stays encoded; broken escapes are left alone.
    assert_eq!(n("/a%20b/c%3Ad/%zz/%4"), "/a%20b/c%3Ad/%zz/%4");
    assert_eq!(n("/caf%C3%A9/é"), "/caf%C3%A9/é");
}
