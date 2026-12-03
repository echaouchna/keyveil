use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=KEYVEIL_GIT_SHA");
    println!("cargo:rerun-if-env-changed=KEYVEIL_GIT_TAG");
    println!("cargo:rerun-if-changed=.git/HEAD");

    let git_sha = std::env::var("KEYVEIL_GIT_SHA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(detect_git_sha)
        .unwrap_or_else(|| "unknown".to_string());

    let mut features: Vec<&str> = Vec::new();
    if std::env::var_os("CARGO_FEATURE_DB").is_some() {
        features.push("db");
    }
    if std::env::var_os("CARGO_FEATURE_POSTGRES").is_some() {
        features.push("postgres");
    }
    let features_str = if features.is_empty() {
        "default".to_string()
    } else {
        features.join(",")
    };

    println!("cargo:rustc-env=KEYVEIL_GIT_SHA={git_sha}");
    println!("cargo:rustc-env=KEYVEIL_FEATURES={features_str}");
}

fn detect_git_sha() -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut sha = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if sha.is_empty() {
        return None;
    }
    let dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .map(|o| o.status.success() && !o.stdout.is_empty())
        .unwrap_or(false);
    if dirty {
        sha.push_str("-dirty");
    }
    Some(sha)
}
