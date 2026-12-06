//! A hook for embedders to decide, per request, whether the client that sent it may use the
//! caller's credentials, from the client's address.
//!
//! keyveil authenticates the key a request carries; it can't tell which program on the machine
//! sent it. An embedder that can (for example a desktop app that maps a loopback connection to
//! its process) plugs a [`ClientGate`] in with [`crate::proxy::AppState::with_client_gate`] and
//! refuses keys used by programs it hasn't allowed.

use std::net::SocketAddr;

/// Decides whether a client may use an authenticated caller's credentials.
pub trait ClientGate: Send + Sync {
    /// Called after authentication, before rate limiting, routing and policy. `principal` is the
    /// authenticated principal (for keys from a [`crate::auth::KeyResolver`], the one it
    /// returned). `Err` refuses the request with 403 and reason `client_not_allowed`; the message
    /// is logged, never sent to the client.
    ///
    /// Runs on a blocking thread, so it may inspect the system; keep it fast, as every request
    /// of the caller waits for it.
    fn check(&self, caller: &str, principal: &str, peer: SocketAddr) -> Result<(), String>;
}
