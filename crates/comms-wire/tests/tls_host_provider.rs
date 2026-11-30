//! L9-WP07 follow-up (owner rule: post-quantum is never turned off silently): when the host
//! process installed a TLS provider first and that provider does not offer a post-quantum group
//! first, a comms `wss://` dial is refused with a clear error instead of going out classical-only.
//!
//! Its own test binary: the rustls process default is global, and this file installs a classical
//! one before comms gets the chance.
use comms_wire::client::RelayClient;
use comms_wire::WsError;
use rustls::crypto::{aws_lc_rs, CryptoProvider};

#[tokio::test]
async fn a_classical_host_provider_is_refused_for_wss_and_not_for_loopback_ws() {
    // The "host app": a provider with X25519 only, installed before comms runs.
    CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    }
    .install_default()
    .expect("first install in this process");

    let err =
        comms_wire::tls::install().expect_err("comms must not accept a classical-only default");
    let msg = err.to_string();
    assert!(msg.contains("post-quantum"), "{msg}");
    assert!(msg.contains(comms_wire::tls::CLASSICAL_ONLY_ENV), "{msg}");

    // A wss:// dial is refused before any TCP connect (port 1 would only fail later).
    let dial = RelayClient::connect("wss://127.0.0.1:1").await.err();
    assert!(matches!(dial, Some(WsError::TlsPolicy(_))), "{dial:?}");

    // Plaintext loopback ws:// uses no TLS, so the TLS policy does not apply to it.
    let dial = RelayClient::connect_insecure("ws://127.0.0.1:1")
        .await
        .err();
    assert!(!matches!(dial, Some(WsError::TlsPolicy(_))), "{dial:?}");

    // The diagnostic switch is the one way to accept it, and it is explicit.
    std::env::set_var(comms_wire::tls::CLASSICAL_ONLY_ENV, "1");
    assert!(comms_wire::tls::install().is_ok());
    std::env::remove_var(comms_wire::tls::CLASSICAL_ONLY_ENV);
}
