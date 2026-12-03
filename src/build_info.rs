use serde::Serialize;

/// Compile-time build identity metadata (exposes no configuration or secrets).
#[derive(Debug, Clone, Serialize)]
pub struct BuildInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub git_sha: &'static str,
    pub features: &'static str,
}

pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_GIT_SHA: &str = env!("KEYVEIL_GIT_SHA");
pub const BUILD_FEATURES: &str = env!("KEYVEIL_FEATURES");

pub fn build_info() -> BuildInfo {
    BuildInfo {
        name: "keyveil",
        version: BUILD_VERSION,
        git_sha: BUILD_GIT_SHA,
        features: BUILD_FEATURES,
    }
}

pub fn version_string() -> String {
    format!("{BUILD_VERSION} (rev {BUILD_GIT_SHA}, features: {BUILD_FEATURES})")
}
