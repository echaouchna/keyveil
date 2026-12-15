//! A hook for embedders to decide, per request, whether the client that sent it may use the
//! caller's credentials, from the client's address.
//!
//! keyveil authenticates the key a request carries; it can't tell which program on the machine
//! sent it. An embedder that can (for example a desktop app that maps a loopback connection to
//! its process) plugs a [`ClientGate`] in with [`crate::proxy::AppState::with_client_gate`] and
//! refuses keys used by programs it hasn't allowed.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// The client a request came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client {
    /// The client's address.
    pub addr: SocketAddr,
    /// The connection the request came on: unique for this process's lifetime and never reused,
    /// unlike the client's port. Requests on one connection share it, so an embedder may work
    /// out who holds a connection once and remember it for as long as the connection is used.
    /// Also logged with each request as `connection`.
    pub connection: u64,
}

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

/// A new connection's number.
pub(crate) fn next_connection() -> u64 {
    NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed)
}

/// Decides whether a client may use an authenticated caller's credentials.
pub trait ClientGate: Send + Sync {
    /// Called after authentication, before rate limiting, routing and policy. `principal` is the
    /// authenticated principal (for keys from a [`crate::auth::KeyResolver`], the one it
    /// returned). `Err` refuses the request with 403 and reason `client_not_allowed`; the message
    /// is logged, never sent to the client.
    ///
    /// Runs on a blocking thread, so it may inspect the system; keep it fast, as every request
    /// of the caller waits for it. It may also hold a request, say to ask a person: if the
    /// check was slow or the configuration changed meanwhile, the request's credentials are
    /// checked again afterwards, and the current configuration applies.
    fn check(&self, caller: &str, principal: &str, client: &Client) -> Result<(), String>;
}
