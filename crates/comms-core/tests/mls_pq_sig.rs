//! Owner decision round 4 on real MLS groups: in a post-quantum group every KeyPackage, Commit and
//! Welcome carries a REQUIRED ML-DSA-65 signature next to the MLS Ed25519 one, and receivers refuse
//! anything without a valid one. Classic groups are unchanged (they end at the cutoff).
#![cfg(feature = "mls")]

use comms_core::mls::{MlsError, MlsMember};
use comms_core::mls_suite::Suite;
use comms_core::pq_sig::{self, attach, split, Label, PqSigner, TRAILER_LEN};

const ALICE: [u8; 20] = [0xa1; 20];
const BOB: [u8; 20] = [0xb0; 20];
const CAROL: [u8; 20] = [0xc0; 20];

fn strip(bytes: &[u8]) -> Vec<u8> {
    split(bytes).expect("signed").body.to_vec()
}

fn is_pq_refusal<T>(r: Result<T, MlsError>) -> bool {
    matches!(r, Err(MlsError::PqSig(_)))
}

#[test]
fn a_pq_group_signs_and_verifies_every_keypackage_commit_and_welcome() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let carol = MlsMember::new(&CAROL).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    assert!(ag.requires_pq_sig());

    let bob_kp = bob.fresh_key_package_for(Suite::Pq).unwrap();
    let m = split(&bob_kp).expect("a PQ KeyPackage is signed");
    pq_sig::verify(&bob.pq_public_key().unwrap(), Label::KeyPackage, b"", &m).unwrap();

    let add = ag.add(&alice, &bob_kp).unwrap();
    assert!(split(&add.commit).is_ok() && split(&add.welcome).is_ok());
    let mut bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();

    // Alice adds Carol; Bob verifies Alice's commit, then Carol's Welcome works too.
    let add2 = ag.add(&alice, &carol.fresh_key_package_for(Suite::Pq).unwrap()).unwrap();
    bg.process_commit(&bob, &add2.commit).unwrap();
    assert_eq!(bg.epoch(), ag.epoch());
    let mut cg = carol.join(&add2.welcome, &add2.ratchet_tree).unwrap();

    // A remove by Alice verifies at Bob and Carol.
    let carol_leaf = ag.member_index_by_sig(&carol.sig_pubkey()).unwrap();
    let rm = ag.remove(&alice, carol_leaf).unwrap();
    bg.process_commit(&bob, &rm.commit).unwrap();
    assert_eq!(bg.epoch(), ag.epoch());
    let _ = &mut cg;

    // Messages still flow (application messages carry no extra signature).
    let ct = ag.send(&alice, b"hi").unwrap();
    assert_eq!(bg.receive(&bob, &ct).unwrap().plaintext, b"hi");
}

#[test]
fn a_commit_without_its_ml_dsa_signature_is_refused_and_nothing_is_merged() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let carol = MlsMember::new(&CAROL).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let add = ag.add(&alice, &bob.fresh_key_package_for(Suite::Pq).unwrap()).unwrap();
    let mut bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
    let before = bg.epoch();
    let add2 = ag.add(&alice, &carol.fresh_key_package_for(Suite::Pq).unwrap()).unwrap();

    // Stripped (an Ed25519-only commit, as a client without this change would send).
    assert!(is_pq_refusal(bg.process_commit(&bob, &strip(&add2.commit))));
    // Re-signed by someone else's ML-DSA key (a key the committer's leaf does not carry).
    let alice_leaf = split(&add2.commit).unwrap().signer;
    let forged = attach(
        &PqSigner::generate().unwrap(),
        Label::Commit,
        alice_leaf,
        &ag.group_id(),
        &strip(&add2.commit),
    )
    .unwrap();
    assert!(is_pq_refusal(bg.process_commit(&bob, &forged)));
    // Alice's genuine signature but naming Bob's leaf as the signer.
    let bob_leaf = ag.member_index_by_sig(&bob.sig_pubkey()).unwrap();
    let mut renamed = add2.commit.clone();
    let at = renamed.len() - TRAILER_LEN;
    renamed[at..at + 4].copy_from_slice(&bob_leaf.to_be_bytes());
    assert!(is_pq_refusal(bg.process_commit(&bob, &renamed)));
    // Alice's own signature, but labelled for another purpose, would not verify either: a
    // Welcome trailer moved onto the commit.
    let mut moved = strip(&add2.commit);
    moved.extend_from_slice(&add2.welcome[add2.welcome.len() - TRAILER_LEN..]);
    assert!(is_pq_refusal(bg.process_commit(&bob, &moved)));
    assert_eq!(bg.epoch(), before, "nothing was merged");
    // The genuine one still applies.
    bg.process_commit(&bob, &add2.commit).unwrap();
    assert_eq!(bg.epoch(), ag.epoch());
}

#[test]
fn a_welcome_without_a_valid_ml_dsa_signature_is_refused() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let add = ag.add(&alice, &bob.fresh_key_package_for(Suite::Pq).unwrap()).unwrap();
    assert!(is_pq_refusal(bob.join(&strip(&add.welcome), &add.ratchet_tree)));
    let forged = attach(
        &PqSigner::generate().unwrap(),
        Label::Welcome,
        0,
        &ag.group_id(),
        &strip(&add.welcome),
    )
    .unwrap();
    assert!(is_pq_refusal(bob.join(&forged, &add.ratchet_tree)));
}

#[test]
fn a_pq_keypackage_without_a_valid_ml_dsa_signature_is_refused() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let kp = bob.fresh_key_package_for(Suite::Pq).unwrap();
    // A pre-change PQ KeyPackage (L9-WP09 daemons published them bare).
    assert!(is_pq_refusal(ag.add(&alice, &strip(&kp))));
    // Signed by a key that is not the one in its own leaf.
    let forged =
        attach(&PqSigner::generate().unwrap(), Label::KeyPackage, 0, b"", &strip(&kp)).unwrap();
    assert!(is_pq_refusal(ag.add(&alice, &forged)));
    assert!(is_pq_refusal(ag.add_many(&alice, &[forged])));
    assert_eq!(ag.epoch(), 0, "no commit was made");
    ag.add(&alice, &kp).unwrap();
}

#[test]
fn an_external_commit_into_a_pq_group_is_signed_by_the_joiner() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let gi = ag.export_group_info(&alice).unwrap();
    let (bg, commit) = bob.external_commit_join(&gi).unwrap();
    assert!(split(&commit).is_ok());
    assert!(is_pq_refusal(ag.process_commit(&alice, &strip(&commit))));
    ag.process_commit(&alice, &commit).unwrap();
    assert_eq!(ag.epoch(), bg.epoch());
}

#[test]
fn classic_groups_are_unchanged() {
    // Classic groups (refused from the cutoff on) keep bare MLS bytes, so a classic admin from
    // before this change still parses a current member's classic KeyPackage.
    let alice = MlsMember::new(&ALICE).unwrap();
    let bob = MlsMember::new(&BOB).unwrap();
    let carol = MlsMember::new(&CAROL).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Classic).unwrap();
    assert!(!ag.requires_pq_sig());
    let kp = bob.fresh_key_package_for(Suite::Classic).unwrap();
    assert!(split(&kp).is_err(), "a classic KeyPackage is bare");
    let add = ag.add(&alice, &kp).unwrap();
    assert!(split(&add.commit).is_err() && split(&add.welcome).is_err());
    let mut bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
    let add2 = ag.add(&alice, &carol.fresh_key_package_for(Suite::Classic).unwrap()).unwrap();
    bg.process_commit(&bob, &add2.commit).unwrap();
}

#[test]
fn the_ml_dsa_key_survives_a_keystore_snapshot() {
    let alice = MlsMember::new(&ALICE).unwrap();
    let pk = alice.pq_public_key().unwrap();
    let snap = alice.snapshot_storage().unwrap();
    let back = MlsMember::restore(&ALICE, &alice.sig_pubkey(), &snap).unwrap();
    assert_eq!(back.pq_public_key().unwrap(), pk);
    // A restored member keeps signing in its existing PQ group with the key its leaf carries.
    let bob = MlsMember::new(&BOB).unwrap();
    let mut ag = alice.create_group_owned_with(ALICE, Suite::Pq).unwrap();
    let add = ag.add(&alice, &bob.fresh_key_package_for(Suite::Pq).unwrap()).unwrap();
    let mut bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
    let snap = alice.snapshot_storage().unwrap();
    let alice2 = MlsMember::restore(&ALICE, &alice.sig_pubkey(), &snap).unwrap();
    let mut ag2 = alice2.load_group(&ag.group_id()).unwrap();
    let carol = MlsMember::new(&CAROL).unwrap();
    let add2 = ag2.add(&alice2, &carol.fresh_key_package_for(Suite::Pq).unwrap()).unwrap();
    bg.process_commit(&bob, &add2.commit).unwrap();
}
