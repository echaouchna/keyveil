use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use keyveil::admin::AdminController;
use keyveil::auth::generate_virtual_key;
use keyveil::build_info::{BUILD_FEATURES, BUILD_GIT_SHA, BUILD_VERSION};
use keyveil::config::{AdminStoreConfig, Config, LogFormat};
use keyveil::error::KeyveilError;
use keyveil::http_client::ensure_crypto_provider;
use keyveil::metrics::Metrics;
use keyveil::proxy::{serve_listener, AppState};
use keyveil::secrets::envelope::generate_master_key_b64;
use keyveil::secrets::SecretStore;

#[derive(Parser)]
#[command(
    name = "keyveil",
    version = concat!(env!("CARGO_PKG_VERSION"), " (rev ", env!("KEYVEIL_GIT_SHA"), ", features: ", env!("KEYVEIL_FEATURES"), ")"),
    about = "Secret-blind credential-injecting reverse proxy",
    long_about = "Keyveil hides real API secrets behind virtual keys and cloud service accounts.\nSingle binary, zero external database, runs anywhere (local, Docker, Cloud Run, Kubernetes)."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Keyveil reverse proxy server (works even with no config file!).
    Serve {
        /// Path to the YAML/JSON configuration file (optional — when omitted and not found, runs with minimal defaults).
        #[arg(short, long, env = "KEYVEIL_CONFIG")]
        config: Option<PathBuf>,

        /// Override the listen address (e.g. `0.0.0.0:8080`). Also respects Cloud Run's `PORT` env var.
        #[arg(short, long, env = "KEYVEIL_LISTEN")]
        listen: Option<String>,

        /// Opt in to serving the embedded Home Page & telemetry endpoints (`/_keyveil`).
        #[arg(long, env = "KEYVEIL_UI")]
        ui: bool,

        /// Opt in to enabling the Passkey-protected Admin UI (`/_keyveil/admin`).
        #[arg(long, env = "KEYVEIL_ADMIN")]
        admin: bool,

        /// Persist Admin UI state to a local atomic JSON file (zero database).
        #[arg(long, env = "KEYVEIL_ADMIN_FILE")]
        admin_file: Option<String>,

        /// Opt in to write-only secret creation/rotation from the Admin UI.
        #[arg(long, env = "KEYVEIL_ALLOW_SECRET_WRITES")]
        allow_secret_writes: bool,
    },

    /// Generate a cryptographically random virtual key and its YAML config snippet.
    Keygen {
        /// Key prefix (default: `kvk`).
        #[arg(short, long, default_value = "kvk")]
        prefix: String,

        /// Caller name used in the printed YAML snippet.
        #[arg(short, long, default_value = "my-caller")]
        name: String,

        /// Output JSON instead of human-readable YAML snippet.
        #[arg(long)]
        json: bool,
    },

    /// Validate a Keyveil configuration file (and optionally test secret provider access).
    Check {
        /// Path to the YAML/JSON configuration file.
        #[arg(short, long, env = "KEYVEIL_CONFIG", default_value = "keyveil.yaml")]
        config: PathBuf,

        /// Also attempt to fetch every configured secret URI to verify provider connectivity.
        #[arg(long)]
        test_secrets: bool,

        /// Opt-in strict security policy audit: fail if non-expiring virtual keys, overly broad
        /// method/path permissions, missing rate limits, plaintext http:// upstreams, static://
        /// secrets, or unblocked 3xx redirects are present.
        #[arg(long)]
        strict: bool,
    },

    /// Print or write the JSON Schema for `keyveil.yaml` (for IDE autocomplete & CI validation).
    Schema {
        /// Optional output file path; prints to stdout when omitted.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },

    /// Scaffold a ready-to-run `keyveil.yaml` with a freshly generated virtual key.
    Init {
        /// Output configuration file path.
        #[arg(short, long, default_value = "keyveil.yaml")]
        out: PathBuf,

        /// Overwrite existing file if present.
        #[arg(long)]
        force: bool,
    },

    /// Export a validated configuration as clean, schema-annotated YAML.
    Export {
        /// Input configuration file (optional).
        #[arg(short, long, env = "KEYVEIL_CONFIG")]
        config: Option<PathBuf>,
    },

    /// Generate a cryptographically random 256-bit master KEK for Postgres envelope encryption (`KEYVEIL_MASTER_KEY`).
    MasterKeygen,
}

#[tokio::main]
async fn main() -> ExitCode {
    ensure_crypto_provider();
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Serve {
            config,
            listen,
            ui,
            admin,
            admin_file,
            allow_secret_writes,
        } => cmd_serve(config, listen, ui, admin, admin_file, allow_secret_writes).await,
        Commands::Keygen { prefix, name, json } => cmd_keygen(prefix, name, json),
        Commands::Check {
            config,
            test_secrets,
            strict,
        } => cmd_check(config, test_secrets, strict).await,
        Commands::Schema { out } => cmd_schema(out),
        Commands::Init { out, force } => cmd_init(out, force),
        Commands::Export { config } => cmd_export(config),
        Commands::MasterKeygen => {
            let key = generate_master_key_b64();
            println!("# 256-bit AES-GCM Master Key (set as KEYVEIL_MASTER_KEY; NEVER store in Postgres or git):");
            println!("export KEYVEIL_MASTER_KEY=\"{key}\"");
            Ok(())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn cmd_serve(
    config_path: Option<PathBuf>,
    listen_override: Option<String>,
    enable_ui: bool,
    enable_admin: bool,
    admin_file: Option<String>,
    allow_secret_writes: bool,
) -> Result<(), KeyveilError> {
    let (mut config, loaded_path) = match config_path {
        Some(path) => (Config::from_file(&path)?, Some(path)),
        None => {
            let default_path = PathBuf::from("keyveil.yaml");
            if default_path.is_file() {
                (Config::from_file(&default_path)?, Some(default_path))
            } else {
                (Config::default(), None)
            }
        }
    };

    if enable_ui {
        config.ui.enabled = true;
        config.ui.expose_topology = true;
        config.ui.expose_schema = true;
    }
    if enable_admin {
        config.admin.enabled = true;
    }
    if let Some(path) = admin_file {
        config.admin.store = AdminStoreConfig::File { path };
    }
    if allow_secret_writes {
        config.admin.allow_secret_writes = true;
    }
    config.validate()?;

    init_logging(config.server.log_format);

    // Resolve listen address: --listen / KEYVEIL_LISTEN > Cloud Run PORT env > config.server.listen
    let listen_addr = if let Some(addr) = listen_override {
        addr
    } else if let Ok(port) = std::env::var("PORT") {
        if !port.trim().is_empty() {
            format!("0.0.0.0:{}", port.trim())
        } else {
            config.server.listen.clone()
        }
    } else {
        config.server.listen.clone()
    };

    let listener = TcpListener::bind(&listen_addr)
        .await
        .map_err(|e| KeyveilError::Server(format!("failed to bind to '{listen_addr}': {e}")))?;
    let local_addr = listener.local_addr()?;

    let (admin_ctrl, final_config, bootstrap_token) = if config.admin.enabled {
        let (ctrl, merged, tok) = AdminController::init(config, local_addr.port()).await?;
        (Some(ctrl), merged, tok)
    } else {
        (None, config, None)
    };

    let services_count = final_config.services.len();
    let callers_count = final_config.callers.len();
    let ui_enabled = final_config.ui.enabled;
    let admin_enabled = final_config.admin.enabled;
    let admin_store = admin_ctrl
        .as_ref()
        .map(|a| a.store_kind())
        .unwrap_or("disabled");
    let rp_id = final_config.admin.rp_id.clone();
    let origin = final_config.admin.origin.clone();

    let state = AppState::with_admin(final_config, admin_ctrl)?;

    info!(
        version = BUILD_VERSION,
        git_sha = BUILD_GIT_SHA,
        features = BUILD_FEATURES,
        listen = %local_addr,
        config = %loaded_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "<defaults>".to_string()),
        services = services_count,
        callers = callers_count,
        ui_enabled,
        admin_enabled,
        admin_store,
        "Keyveil started"
    );

    if let Some(token) = bootstrap_token {
        let base = origin.unwrap_or_else(|| {
            if rp_id == "localhost" {
                format!("http://localhost:{}", local_addr.port())
            } else {
                format!("https://{rp_id}")
            }
        });
        eprintln!("\n================================================================");
        eprintln!("  Keyveil Passkey Admin UI — One-Time Setup (expires in 15m)");
        eprintln!("  Open: {base}/_keyveil/admin#bootstrap={token}");
        eprintln!("================================================================\n");
    }

    // Spawn SIGHUP hot-reload watcher on Unix when backed by a local declarative config file.
    // Note: SIGHUP rereads ONLY the local YAML path on its currently mounted inode. When the
    // Passkey Admin state store is enabled, SIGHUP does NOT reload shared admin state and must
    // not overwrite Admin-managed services/callers with stale local YAML.
    #[cfg(unix)]
    if let Some(reload_path) = loaded_path {
        let reload_state = state.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    if admin_enabled {
                        warn!(
                            admin_store,
                            "SIGHUP ignored while Admin state store is enabled (SIGHUP only reloads local YAML); restart or recreate replicas to reload shared admin state"
                        );
                        continue;
                    }
                    info!(config = %reload_path.display(), "SIGHUP received; reloading local configuration file");
                    match Config::from_file(&reload_path) {
                        Ok(new_cfg) => {
                            if let Err(e) = reload_state.reload(new_cfg).await {
                                error!(error = %e, "failed to apply reloaded config; keeping previous config");
                            }
                        }
                        Err(e) => {
                            error!(error = %e, "invalid reloaded config; keeping previous config");
                        }
                    }
                }
            }
        });
    }

    serve_listener(listener, state, shutdown_signal()).await
}

fn cmd_export(config_path: Option<PathBuf>) -> Result<(), KeyveilError> {
    let cfg = match config_path {
        Some(p) => Config::from_file(&p)?,
        None => Config::default(),
    };
    print!("{}", cfg.to_yaml_string()?);
    Ok(())
}

fn cmd_keygen(prefix: String, name: String, json: bool) -> Result<(), KeyveilError> {
    let (key, hash) = generate_virtual_key(&prefix);
    if json {
        let out = serde_json::json!({
            "caller": name,
            "virtual_key": key,
            "virtual_key_hash": hash,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("# Virtual key (give ONLY to the caller — never commit to git):");
        println!("{key}\n");
        println!("# Paste into keyveil.yaml under `callers:`:");
        println!("- name: \"{name}\"");
        println!("  virtual_key_hash: \"{hash}\"");
        println!("  services:");
        println!("    - service: \"my-service\"");
    }
    Ok(())
}

async fn cmd_check(
    config_path: PathBuf,
    test_secrets: bool,
    strict: bool,
) -> Result<(), KeyveilError> {
    let config = Config::from_file(&config_path)?;
    println!(
        "OK: '{}' is valid ({} service(s), {} caller(s), version {})",
        config_path.display(),
        config.services.len(),
        config.callers.len(),
        config.version
    );

    if strict {
        let findings = config.strict_policy_warnings();
        if findings.is_empty() {
            println!("STRICT POLICY: passed (0 warnings)");
        } else {
            eprintln!("STRICT POLICY: {} warning(s) found:", findings.len());
            for (idx, f) in findings.iter().enumerate() {
                eprintln!("  {}. [{}] {} — {}", idx + 1, f.code, f.subject, f.message);
                eprintln!("     Fix: {}", f.fix);
            }
            return Err(KeyveilError::Config(format!(
                "strict policy check failed with {} warning(s)",
                findings.len()
            )));
        }
    }

    if test_secrets {
        let uris = config.all_secret_uris();
        println!("Testing {} secret URI(s)...", uris.len());
        let metrics = std::sync::Arc::new(Metrics::new());
        let store = SecretStore::from_config(&config.secrets, metrics);
        let mut failed = 0usize;
        for uri in &uris {
            match store.fetch_uncached(uri).await {
                Ok(val) => {
                    println!("  [OK]   {uri} (length: {} chars)", val.expose().len());
                }
                Err(e) => {
                    println!("  [FAIL] {uri}: {e}");
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            return Err(KeyveilError::SecretProvider(format!(
                "{failed} of {} secret URI(s) could not be resolved",
                uris.len()
            )));
        }
    }

    Ok(())
}

fn cmd_schema(out: Option<PathBuf>) -> Result<(), KeyveilError> {
    let schema = Config::json_schema_string()?;
    if let Some(path) = out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(&path, format!("{schema}\n"))?;
        println!("Wrote JSON Schema to {}", path.display());
    } else {
        println!("{schema}");
    }
    Ok(())
}

fn cmd_init(out: PathBuf, force: bool) -> Result<(), KeyveilError> {
    if out.exists() && !force {
        return Err(KeyveilError::Config(format!(
            "'{}' already exists (pass --force to overwrite)",
            out.display()
        )));
    }

    let (key, hash) = generate_virtual_key("kvk");
    let template = format!(
        r#"# yaml-language-server: $schema=./schema/keyveil.schema.json
version: "1"

server:
  listen: "0.0.0.0:8080"
  log_format: pretty

security:
  scrub_error_responses: true
  strip_cookies: true

ui:
  enabled: true
  expose_topology: true
  expose_metrics: true
  expose_schema: true

secrets:
  cache_ttl_secs: 300
  retry_on_401: true
  gcp:
    # Set your GCP project to use shorthand `gcp://my-secret` URIs
    default_project: "your-gcp-project-id"

services:
  # Example backend — swap `env://DEMO_UPSTREAM_TOKEN` for `gcp://my-api-key` in production
  httpbin:
    description: "Demo upstream (echoes injected headers for local testing)"
    upstream: "https://httpbin.org"
    secret: "env://DEMO_UPSTREAM_TOKEN"
    inject:
      type: bearer

callers:
  - name: "demo-user"
    virtual_key_hash: "{hash}"
    # Single bound service = Pure Magic routing (no URL prefix needed)
    services:
      - service: "httpbin"
        allow_methods: ["GET", "POST"]
        allow_paths: ["/anything/**", "/headers", "/get", "/post"]
    rate_limit:
      requests_per_minute: 120
      burst: 20
"#
    );

    std::fs::write(&out, template)?;
    println!("Created {}\n", out.display());
    println!("Your starter virtual key (save this — only its SHA-256 hash was written to YAML):");
    println!("  {key}\n");
    println!("Try it right now:");
    println!(
        "  DEMO_UPSTREAM_TOKEN=real-secret-never-exposed keyveil serve -c {}",
        out.display()
    );
    println!("  curl -H \"Authorization: Bearer {key}\" http://localhost:8080/headers");
    Ok(())
}

fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_current_span(false)
                .init();
        }
        LogFormat::Pretty => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .compact()
                .init();
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => { warn!("SIGINT received"); }
        _ = terminate => { warn!("SIGTERM received"); }
    }
}
