//! `mls_suite` (L9-WP09): the two MLS ciphersuites citrate-comms accepts.
//!
//! * [`Suite::Classic`], 0x0001 `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`: every group
//!   created before this change and every group created without the PQ flag. Classical only.
//! * [`Suite::Pq`], 0x004E `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`: the X-Wing hybrid
//!   KEM (ML-KEM-768, FIPS 203, combined with X25519), AES-256-GCM, SHA-384. Group secrets are
//!   protected against a future quantum attacker as long as either ML-KEM-768 or X25519 holds.
//!   Signatures stay Ed25519 (FIPS 186-5, not post-quantum): authentication, not secrecy, so a
//!   later quantum attacker cannot read recorded traffic, only forge future signatures.
//!
//! The PQ codepoint is provisional (draft-ietf-mls-pq-ciphersuites), so only citrate-comms
//! clients interoperate on it, which is all a group ever contains. Both suites use the same
//! RustCrypto provider and the same Ed25519 signer, so one member key and one keystore serve
//! both. An MLS group keeps its suite for life; moving an existing group to PQ is a successor
//! group (L9-WP10).
//!
//! Every other suite, including X-Wing with ChaCha20-Poly1305 (0x004D), is refused with
//! [`MlsError::UnsupportedSuite`], never a panic.

use openmls::prelude::Ciphersuite;

use crate::mls::MlsError;

/// The env flag that lets a member daemon create PQ groups and publish PQ key packages.
pub const PQ_MLS_ENV: &str = "CITRATE_COMMS_PQ_MLS";

/// One of the two accepted suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// 0x0001, classical.
    Classic,
    /// 0x004E, X-Wing hybrid KEM with AES-256-GCM and SHA-384.
    Pq,
}

/// What a suite is made of, for status text and the security screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteParts {
    pub kem: &'static str,
    pub aead: &'static str,
    pub hash: &'static str,
    pub signature: &'static str,
}

impl Suite {
    /// The OpenMLS ciphersuite.
    pub fn ciphersuite(self) -> Ciphersuite {
        match self {
            Suite::Classic => Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            Suite::Pq => Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519,
        }
    }

    /// The 16-bit codepoint on the wire.
    pub fn codepoint(self) -> u16 {
        self.ciphersuite() as u16
    }
}

/// Both accepted suites, classic first.
pub const ACCEPTED: [Suite; 2] = [Suite::Classic, Suite::Pq];

/// The suite for a codepoint, or [`MlsError::UnsupportedSuite`].
pub fn from_codepoint(v: u16) -> Result<Suite, MlsError> {
    ACCEPTED
        .into_iter()
        .find(|s| s.codepoint() == v)
        .ok_or(MlsError::UnsupportedSuite(v))
}

/// The suite of an OpenMLS ciphersuite, or [`MlsError::UnsupportedSuite`].
pub fn from_ciphersuite(c: Ciphersuite) -> Result<Suite, MlsError> {
    from_codepoint(c as u16)
}

/// The parts of `s`.
pub fn describe(s: Suite) -> SuiteParts {
    match s {
        Suite::Classic => SuiteParts {
            kem: "X25519",
            aead: "AES-128-GCM",
            hash: "SHA-256",
            signature: "Ed25519",
        },
        Suite::Pq => SuiteParts {
            kem: "X-Wing (ML-KEM-768 + X25519)",
            aead: "AES-256-GCM",
            hash: "SHA-384",
            signature: "Ed25519",
        },
    }
}

/// Parse [`PQ_MLS_ENV`]: unset, empty, `0`, `false` or `off` is off; `1`, `true` or `on` is on;
/// anything else is refused.
pub fn pq_mls_enabled(v: Option<&str>) -> Result<bool, String> {
    match v.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("0") | Some("false") | Some("off") => Ok(false),
        Some("1") | Some("true") | Some("on") => Ok(true),
        Some(other) => Err(format!("{PQ_MLS_ENV} must be 1 or 0, got {other:?}")),
    }
}
