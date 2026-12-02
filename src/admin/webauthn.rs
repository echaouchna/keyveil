use std::collections::HashMap;
use std::io::Cursor;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use ciborium::Value as CborValue;
use rand::rngs::OsRng;
use rand::RngCore;
use ring::hmac;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::KeyveilError;

const CHALLENGE_TTL: Duration = Duration::from_secs(300);
/// Hard cap on simultaneous pending WebAuthn challenges (prevents unauthenticated memory DoS).
pub const MAX_PENDING_CHALLENGES: usize = 256;

/// Cryptographic algorithm of a stored WebAuthn Passkey.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "alg", rename_all = "snake_case")]
pub enum PasskeyPublicKey {
    /// ECDSA P-256 with SHA-256 (COSE alg -7). Stores base64url uncompressed SEC1 point (65 bytes).
    Es256 { point_b64: String },
    /// RSASSA-PKCS1-v1_5 with SHA-256 (COSE alg -257). Stores base64url modulus & exponent.
    Rs256 { n_b64: String, e_b64: String },
}

/// Persisted Passkey metadata & public key (never stores private material).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: String,
    pub credential_id_b64: String,
    pub label: String,
    pub public_key: PasskeyPublicKey,
    pub sign_count: u32,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Pending single-use WebAuthn challenge.
pub struct PendingChallenge {
    pub challenge_b64: String,
    pub kind: ChallengeKind,
    pub label: Option<String>,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    Registration,
    Authentication,
}

/// Signed admin session claims stored inside an `HttpOnly; SameSite=Strict` cookie.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSession {
    pub passkey_id: String,
    pub label: String,
    pub csrf_token: String,
    pub exp: i64,
}

/// Request payload from the browser after `navigator.credentials.create(...)`.
#[derive(Debug, Deserialize)]
pub struct RegistrationFinishRequest {
    pub challenge_id: String,
    pub client_data_json_b64: String,
    pub attestation_object_b64: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub bootstrap_token: Option<String>,
}

/// Request payload from the browser after `navigator.credentials.get(...)`.
#[derive(Debug, Deserialize)]
pub struct LoginFinishRequest {
    pub challenge_id: String,
    pub credential_id_b64: String,
    pub client_data_json_b64: String,
    pub authenticator_data_b64: String,
    pub signature_b64: String,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
    origin: String,
}

/// Pure-Rust W3C WebAuthn Level 2 Passkey verifier & HMAC session signer.
pub struct PasskeyEngine {
    rp_id: String,
    rp_id_hash: [u8; 32],
    expected_origin: String,
    require_uv: bool,
    session_key: hmac::Key,
    session_ttl_secs: u64,
    challenges: HashMap<String, PendingChallenge>,
}

impl PasskeyEngine {
    pub fn new(
        rp_id: String,
        expected_origin: String,
        require_uv: bool,
        session_ttl_secs: u64,
    ) -> Self {
        let rp_id_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
        let mut key_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut key_bytes);
        let session_key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);

        Self {
            rp_id,
            rp_id_hash,
            expected_origin: expected_origin.trim_end_matches('/').to_string(),
            require_uv,
            session_key,
            session_ttl_secs,
            challenges: HashMap::new(),
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    pub fn is_https(&self) -> bool {
        self.expected_origin.starts_with("https://")
    }

    pub fn session_ttl_secs(&self) -> u64 {
        self.session_ttl_secs
    }

    /// Generate and store a single-use 32-byte WebAuthn challenge (bounded to prevent memory DoS).
    pub fn create_challenge(
        &mut self,
        kind: ChallengeKind,
        label: Option<String>,
    ) -> Result<(String, String), KeyveilError> {
        self.prune_expired_challenges();
        if self.challenges.len() >= MAX_PENDING_CHALLENGES {
            return Err(KeyveilError::Auth(
                "too many pending authentication challenges; try again shortly".to_string(),
            ));
        }

        let mut id_bytes = [0u8; 16];
        let mut ch_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut id_bytes);
        OsRng.fill_bytes(&mut ch_bytes);

        let challenge_id = URL_SAFE_NO_PAD.encode(id_bytes);
        let challenge_b64 = URL_SAFE_NO_PAD.encode(ch_bytes);

        self.challenges.insert(
            challenge_id.clone(),
            PendingChallenge {
                challenge_b64: challenge_b64.clone(),
                kind,
                label,
                expires_at: Instant::now() + CHALLENGE_TTL,
            },
        );
        Ok((challenge_id, challenge_b64))
    }

    /// Verify a WebAuthn Passkey registration response and produce a `PasskeyRecord`.
    pub fn verify_registration(
        &mut self,
        req: &RegistrationFinishRequest,
    ) -> Result<PasskeyRecord, KeyveilError> {
        let pending = self.consume_challenge(&req.challenge_id, ChallengeKind::Registration)?;

        let client_data_bytes = decode_b64url(&req.client_data_json_b64, "clientDataJSON")?;
        let client_data: ClientData = serde_json::from_slice(&client_data_bytes)
            .map_err(|e| KeyveilError::Auth(format!("invalid clientDataJSON: {e}")))?;

        verify_client_data(
            &client_data,
            "webauthn.create",
            &pending.challenge_b64,
            &self.expected_origin,
        )?;

        let att_bytes = decode_b64url(&req.attestation_object_b64, "attestationObject")?;
        let auth_data = extract_auth_data_from_attestation(&att_bytes)?;

        if auth_data.len() < 55 {
            return Err(KeyveilError::Auth(
                "authenticatorData too short for registration".to_string(),
            ));
        }

        // Verify rpIdHash (constant time)
        if !bool::from(auth_data[0..32].ct_eq(&self.rp_id_hash)) {
            return Err(KeyveilError::Auth("rpIdHash mismatch".to_string()));
        }

        let flags = auth_data[32];
        let up = (flags & 0x01) != 0;
        let uv = (flags & 0x04) != 0;
        let at = (flags & 0x40) != 0;
        if !up {
            return Err(KeyveilError::Auth(
                "user presence (UP) flag not set".to_string(),
            ));
        }
        if self.require_uv && !uv {
            return Err(KeyveilError::Auth(
                "user verification (UV) flag required".to_string(),
            ));
        }
        if !at {
            return Err(KeyveilError::Auth(
                "attested credential data (AT) flag not set".to_string(),
            ));
        }

        let sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        if cred_len == 0 || auth_data.len() < 55 + cred_len {
            return Err(KeyveilError::Auth(
                "invalid credential ID length".to_string(),
            ));
        }

        let cred_id = &auth_data[55..55 + cred_len];
        let cose_slice = &auth_data[55 + cred_len..];
        let public_key = parse_cose_public_key(cose_slice)?;

        let mut rec_id = [0u8; 8];
        OsRng.fill_bytes(&mut rec_id);

        let label = req
            .label
            .clone()
            .or(pending.label)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Admin Passkey".to_string());

        Ok(PasskeyRecord {
            id: format!("pk_{}", hex::encode(rec_id)),
            credential_id_b64: URL_SAFE_NO_PAD.encode(cred_id),
            label,
            public_key,
            sign_count,
            created_at: Utc::now(),
            last_used_at: None,
        })
    }

    /// Verify a WebAuthn Passkey login assertion against the matching stored `PasskeyRecord`.
    /// Updates `sign_count` and `last_used_at` on success.
    pub fn verify_authentication(
        &mut self,
        req: &LoginFinishRequest,
        passkeys: &mut [PasskeyRecord],
    ) -> Result<PasskeyRecord, KeyveilError> {
        let pending = self.consume_challenge(&req.challenge_id, ChallengeKind::Authentication)?;

        let client_data_bytes = decode_b64url(&req.client_data_json_b64, "clientDataJSON")?;
        let client_data: ClientData = serde_json::from_slice(&client_data_bytes)
            .map_err(|e| KeyveilError::Auth(format!("invalid clientDataJSON: {e}")))?;

        verify_client_data(
            &client_data,
            "webauthn.get",
            &pending.challenge_b64,
            &self.expected_origin,
        )?;

        let auth_data = decode_b64url(&req.authenticator_data_b64, "authenticatorData")?;
        if auth_data.len() < 37 {
            return Err(KeyveilError::Auth(
                "authenticatorData too short".to_string(),
            ));
        }
        if !bool::from(auth_data[0..32].ct_eq(&self.rp_id_hash)) {
            return Err(KeyveilError::Auth("rpIdHash mismatch".to_string()));
        }

        let flags = auth_data[32];
        let up = (flags & 0x01) != 0;
        let uv = (flags & 0x04) != 0;
        if !up {
            return Err(KeyveilError::Auth(
                "user presence (UP) flag not set".to_string(),
            ));
        }
        if self.require_uv && !uv {
            return Err(KeyveilError::Auth(
                "user verification (UV) flag required".to_string(),
            ));
        }

        let new_sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        let signature = decode_b64url(&req.signature_b64, "signature")?;

        let record = passkeys
            .iter_mut()
            .find(|pk| pk.credential_id_b64 == req.credential_id_b64)
            .ok_or_else(|| KeyveilError::Auth("unknown passkey credential".to_string()))?;

        // Build signed message: authenticatorData || SHA-256(clientDataJSON)
        let client_hash = Sha256::digest(&client_data_bytes);
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_hash);

        match &record.public_key {
            PasskeyPublicKey::Es256 { point_b64 } => {
                let point = decode_b64url(point_b64, "es256_point")?;
                let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point);
                verifier.verify(&signed_msg, &signature).map_err(|_| {
                    KeyveilError::Auth("invalid ES256 passkey signature".to_string())
                })?;
            }
            PasskeyPublicKey::Rs256 { n_b64, e_b64 } => {
                let n = decode_b64url(n_b64, "rs256_n")?;
                let e = decode_b64url(e_b64, "rs256_e")?;
                let rsa_pub = RsaPublicKeyComponents { n, e };
                rsa_pub
                    .verify(&RSA_PKCS1_2048_8192_SHA256, &signed_msg, &signature)
                    .map_err(|_| {
                        KeyveilError::Auth("invalid RS256 passkey signature".to_string())
                    })?;
            }
        }

        // W3C §7.2 clone detection: synced passkeys may report 0, otherwise counter must strictly increase
        if (record.sign_count > 0 || new_sign_count > 0) && new_sign_count <= record.sign_count {
            return Err(KeyveilError::Auth(
                "passkey sign_count did not advance (possible cloned authenticator)".to_string(),
            ));
        }

        record.sign_count = new_sign_count;
        record.last_used_at = Some(Utc::now());
        Ok(record.clone())
    }

    /// Mint a signed admin session cookie value (`payload.sig`) + CSRF token.
    pub fn issue_session(
        &self,
        passkey: &PasskeyRecord,
    ) -> Result<(String, AdminSession), KeyveilError> {
        let mut csrf_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut csrf_bytes);
        let session = AdminSession {
            passkey_id: passkey.id.clone(),
            label: passkey.label.clone(),
            csrf_token: URL_SAFE_NO_PAD.encode(csrf_bytes),
            exp: Utc::now().timestamp() + self.session_ttl_secs as i64,
        };
        let payload_json = serde_json::to_vec(&session)?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
        let tag = hmac::sign(&self.session_key, payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(tag.as_ref());
        Ok((format!("{payload_b64}.{sig_b64}"), session))
    }

    /// Verify a signed session cookie value and return the active `AdminSession`.
    pub fn verify_session(&self, cookie_val: &str) -> Option<AdminSession> {
        let (payload_b64, sig_b64) = cookie_val.split_once('.')?;
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
        hmac::verify(&self.session_key, payload_b64.as_bytes(), &sig).ok()?;
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let session: AdminSession = serde_json::from_slice(&payload_bytes).ok()?;
        if Utc::now().timestamp() >= session.exp {
            return None;
        }
        Some(session)
    }

    fn consume_challenge(
        &mut self,
        challenge_id: &str,
        expected_kind: ChallengeKind,
    ) -> Result<PendingChallenge, KeyveilError> {
        self.prune_expired_challenges();
        let pending = self
            .challenges
            .remove(challenge_id)
            .ok_or_else(|| KeyveilError::Auth("challenge missing or expired".to_string()))?;
        if pending.kind != expected_kind {
            return Err(KeyveilError::Auth("challenge kind mismatch".to_string()));
        }
        if Instant::now() > pending.expires_at {
            return Err(KeyveilError::Auth("challenge expired".to_string()));
        }
        Ok(pending)
    }

    fn prune_expired_challenges(&mut self) {
        let now = Instant::now();
        self.challenges.retain(|_, v| v.expires_at > now);
    }
}

fn verify_client_data(
    cd: &ClientData,
    expected_type: &str,
    expected_challenge: &str,
    expected_origin: &str,
) -> Result<(), KeyveilError> {
    if cd.typ != expected_type {
        return Err(KeyveilError::Auth(format!(
            "unexpected clientData.type '{}'",
            cd.typ
        )));
    }
    if !bool::from(cd.challenge.as_bytes().ct_eq(expected_challenge.as_bytes())) {
        return Err(KeyveilError::Auth("challenge mismatch".to_string()));
    }
    if cd.origin.trim_end_matches('/') != expected_origin {
        return Err(KeyveilError::Auth(format!(
            "origin mismatch: expected '{expected_origin}', got '{}'",
            cd.origin
        )));
    }
    Ok(())
}

fn extract_auth_data_from_attestation(cbor_bytes: &[u8]) -> Result<Vec<u8>, KeyveilError> {
    let val: CborValue = ciborium::from_reader(Cursor::new(cbor_bytes))
        .map_err(|e| KeyveilError::Auth(format!("invalid attestationObject CBOR: {e}")))?;
    let map = val
        .as_map()
        .ok_or_else(|| KeyveilError::Auth("attestationObject must be a CBOR map".to_string()))?;

    for (k, v) in map {
        if k.as_text() == Some("authData") {
            if let Some(bytes) = v.as_bytes() {
                return Ok(bytes.clone());
            }
        }
    }
    Err(KeyveilError::Auth(
        "attestationObject missing authData".to_string(),
    ))
}

fn parse_cose_public_key(cose_bytes: &[u8]) -> Result<PasskeyPublicKey, KeyveilError> {
    let val: CborValue = ciborium::from_reader(Cursor::new(cose_bytes))
        .map_err(|e| KeyveilError::Auth(format!("invalid COSE public key CBOR: {e}")))?;
    let map = val
        .as_map()
        .ok_or_else(|| KeyveilError::Auth("COSE key must be a CBOR map".to_string()))?;

    let get_int = |key: i128| -> Option<i128> {
        for (k, v) in map {
            if k.as_integer().map(i128::from) == Some(key) {
                return v.as_integer().map(i128::from);
            }
        }
        None
    };
    let get_bytes = |key: i128| -> Option<&[u8]> {
        for (k, v) in map {
            if k.as_integer().map(i128::from) == Some(key) {
                return v.as_bytes().map(Vec::as_slice);
            }
        }
        None
    };

    let kty = get_int(1).ok_or_else(|| KeyveilError::Auth("COSE key missing kty".to_string()))?;
    let alg = get_int(3).ok_or_else(|| KeyveilError::Auth("COSE key missing alg".to_string()))?;

    match (kty, alg) {
        // EC2 + ES256 (P-256)
        (2, -7) => {
            if get_int(-1) != Some(1) {
                return Err(KeyveilError::Auth(
                    "only P-256 curve is supported for ES256".to_string(),
                ));
            }
            let x = get_bytes(-2)
                .ok_or_else(|| KeyveilError::Auth("COSE EC2 key missing x".to_string()))?;
            let y = get_bytes(-3)
                .ok_or_else(|| KeyveilError::Auth("COSE EC2 key missing y".to_string()))?;
            if x.len() > 32 || y.len() > 32 {
                return Err(KeyveilError::Auth(
                    "invalid P-256 coordinate length".to_string(),
                ));
            }
            let mut point = [0u8; 65];
            point[0] = 0x04;
            point[1 + (32 - x.len())..33].copy_from_slice(x);
            point[33 + (32 - y.len())..65].copy_from_slice(y);
            Ok(PasskeyPublicKey::Es256 {
                point_b64: URL_SAFE_NO_PAD.encode(point),
            })
        }
        // RSA + RS256
        (3, -257) => {
            let n = get_bytes(-1)
                .ok_or_else(|| KeyveilError::Auth("COSE RSA key missing n".to_string()))?;
            let e = get_bytes(-2)
                .ok_or_else(|| KeyveilError::Auth("COSE RSA key missing e".to_string()))?;
            if n.len() < 256 {
                return Err(KeyveilError::Auth(
                    "RSA passkey modulus must be at least 2048 bits".to_string(),
                ));
            }
            Ok(PasskeyPublicKey::Rs256 {
                n_b64: URL_SAFE_NO_PAD.encode(n),
                e_b64: URL_SAFE_NO_PAD.encode(e),
            })
        }
        _ => Err(KeyveilError::Auth(format!(
            "unsupported COSE key type/algorithm (kty={kty}, alg={alg}); use ES256 or RS256"
        ))),
    }
}

fn decode_b64url(input: &str, field: &str) -> Result<Vec<u8>, KeyveilError> {
    URL_SAFE_NO_PAD
        .decode(input.trim_end_matches('='))
        .map_err(|e| KeyveilError::Auth(format!("invalid base64url in {field}: {e}")))
}

/// Generate a cryptographically random 256-bit bootstrap token for first-run Passkey registration.
pub fn generate_bootstrap_token() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}
