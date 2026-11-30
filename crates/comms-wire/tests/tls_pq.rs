//! L9-WP07 (AR-E15.3, E15.6): the comms client offers hybrid post-quantum TLS
//! (X25519MLKEM768, ML-KEM-768 + X25519) first, and still talks to a classical-only server.
//!
//! Each test runs a real TLS 1.3 handshake over loopback TCP between a rustls server and a
//! client built from `comms_wire::tls::provider()`, the provider every `wss://` dial installs.
//! The server certificate is a throwaway self-signed one minted per test (rcgen).
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    (
        c.cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pair.serialize_der())),
    )
}

/// A server that offers only `groups`.
fn server(groups: Vec<&'static dyn SupportedKxGroup>) -> (TlsAcceptor, CertificateDer<'static>) {
    let (c, k) = cert();
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![c.clone()], k)
        .expect("server cert");
    (TlsAcceptor::from(Arc::new(cfg)), c)
}

/// Handshake a client built from `provider` with a server offering `groups`; the negotiated
/// group as the client saw it, or the handshake error.
async fn handshake(
    provider: CryptoProvider,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Result<NamedGroup, String> {
    let (acceptor, c) = server(groups);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        if let Ok(mut tls) = acceptor.accept(tcp).await {
            let mut b = [0u8; 4];
            if tls.read_exact(&mut b).await.is_ok() {
                let _ = tls.write_all(&b).await;
            }
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(c).expect("root");
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let name = ServerName::try_from("localhost").expect("name");
    let mut tls = TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
    let mut b = [0u8; 4];
    tls.read_exact(&mut b).await.map_err(|e| e.to_string())?;
    assert_eq!(&b, b"ping");
    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or("no key exchange group")?;
    let _ = srv.await;
    Ok(group)
}

#[tokio::test]
async fn wss_negotiates_x25519mlkem768() {
    let got = handshake(
        comms_wire::tls::provider(),
        vec![aws_lc_rs::kx_group::X25519MLKEM768],
    )
    .await
    .expect("a PQ-only server accepts the comms client");
    assert_eq!(got, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn hybrid_is_chosen_when_the_server_offers_both() {
    // The server lists classical first; the client's first key share is the hybrid one, so a
    // TLS 1.3 server that supports it picks it without a retry.
    let got = handshake(
        comms_wire::tls::provider(),
        vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ],
    )
    .await
    .expect("handshake");
    assert_eq!(got, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn classical_fallback_still_works() {
    let got = handshake(
        comms_wire::tls::provider(),
        vec![aws_lc_rs::kx_group::X25519],
    )
    .await
    .expect("a classical-only server still works during the transition");
    assert_eq!(got, NamedGroup::X25519);
    assert_eq!(comms_wire::tls::group_label(got), "classical");
    assert_eq!(
        comms_wire::tls::group_label(NamedGroup::X25519MLKEM768),
        "hybrid"
    );
}

#[test]
fn the_provider_offers_the_hybrid_group_first() {
    let p = comms_wire::tls::provider();
    assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert!(p.kx_groups.iter().any(|g| g.name() == NamedGroup::X25519));
}

#[test]
fn the_classical_only_switch_is_exact_and_drops_only_pq_groups() {
    assert!(comms_wire::tls::classical_only_from(Some("1")));
    for v in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
        assert!(!comms_wire::tls::classical_only_from(v), "{v:?}");
    }
    let p = comms_wire::tls::provider_for(true);
    assert!(!p.kx_groups.is_empty());
    assert!(p
        .kx_groups
        .iter()
        .all(|g| g.name() != NamedGroup::X25519MLKEM768));
}

#[test]
fn the_provider_is_tls13_only() {
    for classical in [false, true] {
        let p = comms_wire::tls::provider_for(classical);
        assert!(!p.cipher_suites.is_empty());
        assert!(p
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13));
    }
}

#[test]
fn check_provider_wants_a_pq_group_first_unless_the_switch_is_set() {
    let ours = comms_wire::tls::provider_for(false);
    assert!(comms_wire::tls::check_provider(&ours, false).is_ok());
    let classical = comms_wire::tls::provider_for(true);
    let err = comms_wire::tls::check_provider(&classical, false).unwrap_err();
    assert!(err.to_string().contains("post-quantum"), "{err}");
    assert!(comms_wire::tls::check_provider(&classical, true).is_ok());
    // PQ offered but not first still counts as classical-first: the server would pick X25519.
    let pq_last = CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ],
        ..aws_lc_rs::default_provider()
    };
    assert!(comms_wire::tls::check_provider(&pq_last, false).is_err());
}

#[test]
fn install_makes_it_the_process_default() {
    comms_wire::tls::install().expect("ours is post-quantum first");
    comms_wire::tls::install().expect("idempotent");
    let d = CryptoProvider::get_default().expect("a process default after install");
    assert_eq!(d.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
}
