//! `kp_header` (L9-WP09): the ciphersuite of a TLS-serialized MLS KeyPackage, read from its fixed
//! header, with no MLS parsing.
//!
//! RFC 9420 §10: a KeyPackage starts with `ProtocolVersion version` (u16, `mls10` = 1) and
//! `CipherSuite cipher_suite` (u16), both big-endian. The relay links no OpenMLS (the server-blind
//! invariant), so this is how it sorts its KeyPackage directory by suite. It reads public bytes
//! only, and it is a routing hint: the admin's client still validates the package
//! (`mls::verify_incoming_key_package`) and OpenMLS refuses a package of the wrong suite.

/// MLS 1.0 (`mls10`).
pub const MLS10: u16 = 0x0001;

/// The PQ ciphersuite code point this build's OpenMLS puts on the wire (`mls_suite::Suite::Pq`):
/// X-Wing, AES-256-GCM, SHA-384, Ed25519. OpenMLS 0.9 uses the provisional 0x004E; the IETF code
/// point of the same suite is [`crate::suite_policy::IETF_PQ_SUITE`] (0x0011). Use
/// [`crate::suite_policy::is_pq`] to ask whether a package is PQ at all.
pub const PQ_SUITE: u16 = crate::suite_policy::PROVISIONAL_PQ_SUITE;

/// The suite of `key_package`, or `None` when it does not start with an MLS 1.0 header.
pub fn suite_of(key_package: &[u8]) -> Option<u16> {
    match key_package {
        [v0, v1, s0, s1, ..] if u16::from_be_bytes([*v0, *v1]) == MLS10 => {
            Some(u16::from_be_bytes([*s0, *s1]))
        }
        _ => None,
    }
}
