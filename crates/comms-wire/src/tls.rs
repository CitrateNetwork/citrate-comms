//! TLS crypto provider for every comms `wss://` dial (L9-WP07, AR-E15.3 / E15.6, federation
//! crypto profile P-TLS).
//!
//! rustls 0.23 has no automatic default provider; with more than one in the tree the first
//! `wss://` dial panics unless one is installed. This module installs the `aws-lc-rs` provider,
//! whose key-exchange list starts with the hybrid post-quantum group **X25519MLKEM768**
//! (ML-KEM-768, FIPS 203, combined with X25519). TLS 1.3 servers that support it (Cloudflare, the
//! relay once its edge offers it) negotiate it on the first flight; a classical-only server still
//! works through X25519, so nothing breaks during the transition. Certificate verification is
//! unchanged (webpki roots through tokio-tungstenite).
//!
//! `CITRATE_TLS_CLASSICAL_ONLY=1` removes the post-quantum groups. It exists only to diagnose a
//! middlebox that drops large ClientHellos, and says so on stderr every time it is used.
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::NamedGroup;

/// The diagnostic switch that drops the post-quantum groups (`1` only).
pub const CLASSICAL_ONLY_ENV: &str = "CITRATE_TLS_CLASSICAL_ONLY";

/// Whether `value` (of [`CLASSICAL_ONLY_ENV`]) turns the post-quantum groups off.
pub fn classical_only_from(value: Option<&str>) -> bool {
    value.map(str::trim) == Some("1")
}

fn is_post_quantum(g: NamedGroup) -> bool {
    matches!(
        g,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// The provider, with (`classical_only = false`) or without the post-quantum groups.
pub fn provider_for(classical_only: bool) -> CryptoProvider {
    let mut p = aws_lc_rs::default_provider();
    if classical_only {
        p.kx_groups.retain(|g| !is_post_quantum(g.name()));
    }
    p
}

/// The provider every comms dial uses: hybrid X25519MLKEM768 first, unless the diagnostic switch
/// is set.
pub fn provider() -> CryptoProvider {
    let classical = classical_only_from(std::env::var(CLASSICAL_ONLY_ENV).ok().as_deref());
    if classical {
        eprintln!(
            "comms tls: {CLASSICAL_ONLY_ENV}=1, post-quantum key exchange is OFF for this process (diagnostic only)"
        );
    }
    provider_for(classical)
}

/// Install [`provider`] as the process default, once. If another provider was installed first
/// (by the host app), that one stays and this is a no-op.
pub fn install() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Err only means a provider is already installed.
        let _ = provider().install_default();
    });
}

/// "hybrid" for a post-quantum key exchange, "classical" otherwise: the connection label for
/// diagnostics.
pub fn group_label(g: NamedGroup) -> &'static str {
    if is_post_quantum(g) {
        "hybrid"
    } else {
        "classical"
    }
}
