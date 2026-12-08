//! L9-WP09 part 1: the post-quantum MLS ciphersuite next to the classic one.
//!
//! The PQ suite is 0x004E, `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`: an X-Wing
//! (ML-KEM-768 + X25519) hybrid KEM, AES-256-GCM, SHA-384, Ed25519 signatures. Classic groups
//! stay on 0x0001 and behave exactly as before. Only these two suites are accepted; every other
//! suite is refused with an error, never a panic.
#![cfg(feature = "mls")]

use comms_core::mls::{MlsError, MlsMember};
use comms_core::mls_suite::{self, Suite};

const ALICE: [u8; 20] = [0xa1; 20];
const BOB: [u8; 20] = [0xb0; 20];

#[test]
fn characterize_classic_suite_is_0x0001() {
    assert_eq!(Suite::Classic.codepoint(), 0x0001);
    assert_eq!(
        comms_core::mls::CIPHERSUITE as u16,
        0x0001,
        "the default suite of every existing call is unchanged"
    );
    let alice = MlsMember::new(&ALICE).unwrap();
    let g = alice.create_group_owned(ALICE).unwrap();
    assert_eq!(g.ciphersuite(), 0x0001);
}

#[test]
fn pq_suite_is_xwing_with_aes256gcm_and_sha384() {
    assert_eq!(Suite::Pq.codepoint(), 0x004E);
    let d = mls_suite::describe(Suite::Pq);
    assert_eq!(d.kem, "X-Wing (ML-KEM-768 + X25519)");
    assert_eq!(d.aead, "AES-256-GCM");
    assert_eq!(d.hash, "SHA-384");
    assert_eq!(d.signature, "Ed25519");
}

#[test]
fn only_the_two_suites_are_accepted() {
    assert_eq!(mls_suite::from_codepoint(0x0001).unwrap(), Suite::Classic);
    assert_eq!(mls_suite::from_codepoint(0x004E).unwrap(), Suite::Pq);
    // X-Wing with ChaCha20 (0x004D), the other classic suites and unknown values are refused.
    for other in [
        0x0002u16, 0x0003, 0x0010, 0x004D, 0x004F, 0x0051, 0xF042, 0xFFFF, 0,
    ] {
        match mls_suite::from_codepoint(other) {
            Err(MlsError::UnsupportedSuite(v)) => assert_eq!(v, other),
            r => panic!("{other:#06x} must be refused, got {r:?}"),
        }
    }
}

#[test]
fn pq_flag_is_strict_and_on_by_default() {
    // Owner decision 8 (2026-12-08): PQ is the default for new groups.
    assert_eq!(mls_suite::pq_mls_enabled(None), Ok(true));
    assert_eq!(mls_suite::pq_mls_enabled(Some("")), Ok(true));
    assert_eq!(mls_suite::pq_mls_enabled(Some("0")), Ok(false));
    assert_eq!(mls_suite::pq_mls_enabled(Some("1")), Ok(true));
    let e = mls_suite::pq_mls_enabled(Some("yes")).unwrap_err();
    assert!(e.contains(mls_suite::PQ_MLS_ENV), "{e}");
}

#[test]
fn pq_group_create_add_message() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let bob_kp = bob.fresh_key_package_for(Suite::Pq).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    assert_eq!(ag.ciphersuite(), 0x004E);
    let add = ag.add(&alice, &bob_kp).unwrap();
    let mut bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
    assert_eq!(bg.ciphersuite(), 0x004E);
    assert_eq!(
        bg.owner(),
        Some(ALICE),
        "the owner extension works in a PQ group"
    );

    let ct = ag.send(&alice, b"post-quantum hello").unwrap();
    assert!(
        !ct.windows(b"post-quantum hello".len())
            .any(|w| w == b"post-quantum hello"),
        "the wire bytes never carry the plaintext"
    );
    let got = bg.receive(&bob, &ct).unwrap();
    assert_eq!(got.plaintext, b"post-quantum hello");
    assert_eq!(got.sender_identity, ALICE.to_vec());
    let back = bg.send(&bob, b"and back").unwrap();
    assert_eq!(ag.receive(&alice, &back).unwrap().plaintext, b"and back");
}

/// Message size budget: a PQ KeyPackage carries two X-Wing public keys (the HPKE init key and
/// the leaf encryption key), 1,216 bytes each instead of 32, so it is 2 x 1,184 bytes larger
/// plus two longer length prefixes.
#[test]
fn a_pq_key_package_is_two_xwing_keys_larger() {
    let bob = MlsMember::new(&BOB).unwrap();
    let classic = bob.fresh_key_package().unwrap();
    // Owner decision round 4: a PQ package also carries an ML-DSA-65 trailer; compare the MLS
    // bytes (both packages carry the same ML-DSA key in their leaf).
    let signed = bob.fresh_key_package_for(Suite::Pq).unwrap();
    assert_eq!(signed.len() - comms_core::pq_sig::TRAILER_LEN, comms_core::pq_sig::split(&signed).unwrap().body.len());
    let pq = comms_core::pq_sig::split(&signed).unwrap().body.to_vec();
    let extra = pq.len() as i64 - classic.len() as i64;
    assert!(
        (2368..=2372).contains(&extra),
        "two X-Wing keys instead of two X25519 keys: +{extra} bytes"
    );
    // Owner decision round 4 raised the budget from 4 KiB: every leaf now carries a 1,952-byte
    // ML-DSA-65 key and the package a 3,322-byte signature trailer. Signed, it stays under 8 KiB.
    assert!(
        signed.len() < 8192,
        "a signed PQ KeyPackage stays under 8 KiB: {}",
        signed.len()
    );
}

#[test]
fn pq_keypackage_into_a_classic_group_is_refused_without_panic() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let mut classic = alice.create_group_owned(ALICE).unwrap();
    let pq_kp = bob.fresh_key_package_for(Suite::Pq).unwrap();
    assert!(classic.add(&alice, &pq_kp).is_err());
    // And the other way round.
    let mut pq = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let classic_kp = bob.fresh_key_package().unwrap();
    assert!(pq.add(&alice, &classic_kp).is_err());
    // Both groups are still usable afterwards.
    assert_eq!(classic.epoch(), 0);
    assert_eq!(pq.epoch(), 0);
}

#[test]
fn classic_group_unchanged_with_pq_compiled_in() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let mut ag = alice.create_group_owned(ALICE).unwrap();
    let add = ag.add(&alice, &bob.fresh_key_package().unwrap()).unwrap();
    let mut bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
    assert_eq!(bg.ciphersuite(), 0x0001);
    let ct = ag.send(&alice, b"classic").unwrap();
    assert_eq!(bg.receive(&bob, &ct).unwrap().plaintext, b"classic");
}

#[test]
fn a_pq_group_survives_snapshot_and_restore() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let add = ag
        .add(&alice, &bob.fresh_key_package_for(Suite::Pq).unwrap())
        .unwrap();
    let bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
    let gid = bg.group_id();
    let snap = bob.snapshot_storage().unwrap();
    let bob2 = MlsMember::restore(&BOB, &bob.sig_pubkey(), &snap).unwrap();
    let mut bg2 = bob2.load_group(&gid).unwrap();
    assert_eq!(bg2.ciphersuite(), 0x004E);
    let ct = ag.send(&alice, b"after restart").unwrap();
    assert_eq!(bg2.receive(&bob2, &ct).unwrap().plaintext, b"after restart");
}

#[test]
fn a_pq_group_can_be_joined_by_external_commit() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let gi = ag.export_group_info(&alice).unwrap();
    let (mut bg, commit) = bob.external_commit_join(&gi).unwrap();
    assert_eq!(bg.ciphersuite(), 0x004E);
    ag.process_commit(&alice, &commit).unwrap();
    let ct = bg.send(&bob, b"joined by invite").unwrap();
    assert_eq!(
        ag.receive(&alice, &ct).unwrap().plaintext,
        b"joined by invite"
    );
}

#[test]
fn a_real_key_package_header_names_its_suite() {
    let bob = MlsMember::new(&BOB).unwrap();
    let classic = bob.fresh_key_package().unwrap();
    let pq = bob.fresh_key_package_for(Suite::Pq).unwrap();
    assert_eq!(comms_core::kp_header::suite_of(&classic), Some(0x0001));
    assert_eq!(comms_core::kp_header::suite_of(&pq), Some(0x004E));
    assert_eq!(comms_core::kp_header::PQ_SUITE, Suite::Pq.codepoint());
}

#[test]
fn the_ietf_code_point_is_recognized_even_where_openmls_lacks_it() {
    use comms_core::suite_policy::{IETF_PQ_SUITE, PROVISIONAL_PQ_SUITE};
    // The wire code point of this build is one of the two PQ code points.
    let wire = Suite::Pq.codepoint();
    assert!(
        wire == IETF_PQ_SUITE || wire == PROVISIONAL_PQ_SUITE,
        "{wire:#06x}"
    );
    assert_eq!(comms_core::kp_header::PQ_SUITE, wire);
    // The other PQ code point is recognized (not "unsupported"), but this build cannot run it.
    let other = if wire == IETF_PQ_SUITE {
        PROVISIONAL_PQ_SUITE
    } else {
        IETF_PQ_SUITE
    };
    match mls_suite::from_codepoint(other) {
        Err(MlsError::SuiteNotInThisBuild(v)) => assert_eq!(v, other),
        r => panic!("{other:#06x} must be recognized but not built, got {r:?}"),
    }
}
