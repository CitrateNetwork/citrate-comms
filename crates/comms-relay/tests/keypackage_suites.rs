//! L9-WP09 part 2a: the relay's KeyPackage directory keeps classic and PQ packages apart.
//!
//! The relay never links OpenMLS. It reads only the fixed 4-byte header of a TLS-serialized
//! KeyPackage (protocol version, ciphersuite), so an admin adding a member to a PQ group takes
//! that member's PQ package and a classic admin keeps taking classic ones, in publish order.

use comms_core::identity::{EthWallet, SiweMessage};
use comms_core::kp_header::{self, PQ_SUITE};
use comms_proto::{KeyPackagePublication, CITRATE_CHAIN_ID};
use comms_relay::DeliveryService;

const DOMAIN: &str = "relay.citrate.ai";
const NOW: u64 = 1_800_000_000_000;

fn login(relay: &mut DeliveryService, wallet: &EthWallet) {
    let nonce = relay.issue_challenge(NOW);
    let msg = SiweMessage {
        domain: DOMAIN.into(),
        address: wallet.address(),
        statement: "Sign in to citrate-comms".into(),
        uri: format!("wss://{DOMAIN}"),
        version: "1".into(),
        chain_id: CITRATE_CHAIN_ID,
        nonce,
        issued_at_ms: NOW,
        expiration_ms: NOW + 600_000,
    };
    let sig = wallet.sign_siwe(&msg);
    relay.authenticate(&msg, &sig, NOW).unwrap();
}

/// A package whose bytes start with the MLS 1.0 header for `suite`, then `tag` filler.
fn kp_bytes(suite: u16, tag: u8) -> Vec<u8> {
    let mut b = vec![0x00, 0x01];
    b.extend_from_slice(&suite.to_be_bytes());
    b.extend(std::iter::repeat_n(tag, 60));
    b
}

fn publish(relay: &mut DeliveryService, w: &EthWallet, key_package: Vec<u8>, tag: u8) {
    let nonce = relay.issue_challenge(NOW);
    let mls_sig_pubkey = vec![tag; 32];
    let pubn = KeyPackagePublication {
        wallet: w.address(),
        key_package,
        binding_attestation: w.sign_binding(&mls_sig_pubkey, DOMAIN, &nonce).to_vec(),
        mls_sig_pubkey,
        nonce,
        relay_domain: DOMAIN.into(),
    };
    relay.publish_key_package(pubn, NOW).unwrap();
}

fn relay_with(owner: &EthWallet) -> DeliveryService {
    DeliveryService::new(DOMAIN, owner.address(), 0).unwrap()
}

#[test]
fn header_names_the_suite() {
    assert_eq!(kp_header::suite_of(&kp_bytes(0x0001, 1)), Some(0x0001));
    assert_eq!(kp_header::suite_of(&kp_bytes(PQ_SUITE, 1)), Some(0x004E));
    // Not an MLS 1.0 KeyPackage header: no suite.
    assert_eq!(kp_header::suite_of(&[0x00, 0x02, 0x00, 0x01]), None);
    assert_eq!(kp_header::suite_of(&[0x00, 0x01, 0x00]), None);
    assert_eq!(kp_header::suite_of(&[]), None);
}

#[test]
fn a_classic_take_never_returns_a_pq_package() {
    let owner = EthWallet::generate();
    let bob = EthWallet::generate();
    let mut relay = relay_with(&owner);
    login(&mut relay, &bob);
    publish(&mut relay, &bob, kp_bytes(PQ_SUITE, 1), 1);
    publish(&mut relay, &bob, kp_bytes(0x0001, 2), 2);
    let got = relay
        .take_key_package(&bob.address())
        .expect("classic package");
    assert_eq!(kp_header::suite_of(&got.key_package), Some(0x0001));
    // Only the PQ one is left, and a classic take does not hand it out.
    assert!(relay.take_key_package(&bob.address()).is_none());
    assert_eq!(relay.key_package_count(&bob.address()), 1);
}

#[test]
fn a_pq_take_returns_the_oldest_pq_package_only() {
    let owner = EthWallet::generate();
    let bob = EthWallet::generate();
    let mut relay = relay_with(&owner);
    login(&mut relay, &bob);
    publish(&mut relay, &bob, kp_bytes(0x0001, 1), 1);
    publish(&mut relay, &bob, kp_bytes(PQ_SUITE, 2), 2);
    publish(&mut relay, &bob, kp_bytes(PQ_SUITE, 3), 3);
    let first = relay
        .take_key_package_for(&bob.address(), Some(PQ_SUITE))
        .expect("pq package");
    assert_eq!(first.mls_sig_pubkey, vec![2; 32], "publish order is kept");
    let second = relay
        .take_key_package_for(&bob.address(), Some(PQ_SUITE))
        .expect("pq package");
    assert_eq!(second.mls_sig_pubkey, vec![3; 32]);
    assert!(relay
        .take_key_package_for(&bob.address(), Some(PQ_SUITE))
        .is_none());
    // The classic one is still there for a classic admin.
    assert!(relay.take_key_package(&bob.address()).is_some());
}

#[test]
fn an_unaccepted_suite_take_returns_nothing() {
    let owner = EthWallet::generate();
    let bob = EthWallet::generate();
    let mut relay = relay_with(&owner);
    login(&mut relay, &bob);
    publish(&mut relay, &bob, kp_bytes(0x004D, 1), 1);
    assert!(relay
        .take_key_package_for(&bob.address(), Some(0x004D))
        .is_none());
    assert!(relay
        .take_key_package_for(&bob.address(), Some(0x0003))
        .is_none());
}

#[test]
fn characterize_opaque_packages_still_go_to_classic_takes() {
    // Packages that are not MLS headers (test markers, old fixtures) behave as before.
    let owner = EthWallet::generate();
    let bob = EthWallet::generate();
    let mut relay = relay_with(&owner);
    login(&mut relay, &bob);
    publish(&mut relay, &bob, vec![7; 64], 7);
    assert_eq!(
        relay.take_key_package(&bob.address()).unwrap().key_package,
        vec![7; 64]
    );
}

#[test]
fn ietf_and_provisional_pq_packages_never_mix_and_never_go_to_classic_takes() {
    // Owner decision 8: the IETF code point 0x0011 and the provisional 0x004E are the same suite
    // under two code points; OpenMLS refuses a package of the other one, so the relay keeps them
    // apart, and a classic take hands out neither.
    use comms_core::suite_policy::{IETF_PQ_SUITE, PROVISIONAL_PQ_SUITE};
    let owner = EthWallet::generate();
    let bob = EthWallet::generate();
    let mut relay = relay_with(&owner);
    login(&mut relay, &bob);
    publish(&mut relay, &bob, kp_bytes(IETF_PQ_SUITE, 1), 1);
    publish(&mut relay, &bob, kp_bytes(PROVISIONAL_PQ_SUITE, 2), 2);
    assert!(relay.take_key_package(&bob.address()).is_none());
    let ietf = relay
        .take_key_package_for(&bob.address(), Some(IETF_PQ_SUITE))
        .expect("0x0011 package");
    assert_eq!(kp_header::suite_of(&ietf.key_package), Some(0x0011));
    assert!(relay
        .take_key_package_for(&bob.address(), Some(IETF_PQ_SUITE))
        .is_none());
    let prov = relay
        .take_key_package_for(&bob.address(), Some(PROVISIONAL_PQ_SUITE))
        .expect("0x004E package");
    assert_eq!(kp_header::suite_of(&prov.key_package), Some(0x004E));
}
