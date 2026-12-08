//! Owner decision round 4 (2026-12-08): until OpenMLS ships an ML-DSA MLS suite (0x0021), every
//! post-quantum group's KeyPackages, Commits and Welcomes carry a REQUIRED ML-DSA-65 signature
//! (FIPS 204) next to the MLS Ed25519 one. Both are required: a classical signature alone is
//! refused. This file pins the format and the refusals; `mls_pq_sig.rs` drives real groups.
#![cfg(feature = "mls")]

use comms_core::pq_sig::{
    self, attach, split, Label, PqSigError, PqSigner, CONTEXT, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    PQ_SIG_EXTENSION_TYPE, TRAILER_LEN, TRAILER_MAGIC,
};

const GID: &[u8] = b"group-1";

#[test]
fn format_constants_are_frozen() {
    assert_eq!(CONTEXT, b"citrate-comms/mls-pq-sig/v1");
    assert_eq!(MLDSA65_PK_LEN, 1952);
    assert_eq!(MLDSA65_SIG_LEN, 3309);
    assert_eq!(TRAILER_MAGIC, *b"CTMLDSA1");
    assert_eq!(TRAILER_LEN, 4 + 3309 + 1 + 8);
    // Private-use range (RFC 9420 section 17.3), next to the GC-2 owner extension 0xF0C1.
    assert_eq!(PQ_SIG_EXTENSION_TYPE, 0xF0C2);
    assert_eq!(Label::KeyPackage as u8, 1);
    assert_eq!(Label::Commit as u8, 2);
    assert_eq!(Label::Welcome as u8, 3);
}

#[test]
fn sign_attach_split_verify_round_trip() {
    let s = PqSigner::generate().unwrap();
    let pk = s.public_key().unwrap();
    assert_eq!(pk.len(), MLDSA65_PK_LEN);
    let mls = b"an mls message".to_vec();
    let signed = attach(&s, Label::Commit, 7, GID, &mls).unwrap();
    assert_eq!(signed.len(), mls.len() + TRAILER_LEN);
    let m = split(&signed).unwrap();
    assert_eq!((m.body, m.signer), (&mls[..], 7));
    pq_sig::verify(&pk, Label::Commit, GID, &m).unwrap();
}

#[test]
fn the_signature_is_bound_to_label_group_and_bytes() {
    let s = PqSigner::generate().unwrap();
    let pk = s.public_key().unwrap();
    let signed = attach(&s, Label::Commit, 2, GID, b"m").unwrap();
    let m = split(&signed).unwrap();
    // Another label (a Commit signature replayed as a Welcome or KeyPackage) is refused.
    for l in [Label::KeyPackage, Label::Welcome] {
        assert_eq!(pq_sig::verify(&pk, l, GID, &m), Err(PqSigError::Invalid));
    }
    // Another group, other bytes, another signer index, another key.
    assert_eq!(pq_sig::verify(&pk, Label::Commit, b"group-2", &m), Err(PqSigError::Invalid));
    let other_body = pq_sig::Signed { body: b"n", ..m };
    assert_eq!(pq_sig::verify(&pk, Label::Commit, GID, &other_body), Err(PqSigError::Invalid));
    let other_signer = pq_sig::Signed { signer: 3, ..m };
    assert_eq!(pq_sig::verify(&pk, Label::Commit, GID, &other_signer), Err(PqSigError::Invalid));
    let other = PqSigner::generate().unwrap().public_key().unwrap();
    assert_eq!(pq_sig::verify(&other, Label::Commit, GID, &m), Err(PqSigError::Invalid));
    // Length-prefixed fields: moving a byte between group id and body changes the message.
    let signed2 = attach(&s, Label::Commit, 0, b"ab", b"c").unwrap();
    let m2 = split(&signed2).unwrap();
    let shifted = pq_sig::Signed { body: b"bc", ..m2 };
    assert_eq!(pq_sig::verify(&pk, Label::Commit, b"a", &shifted), Err(PqSigError::Invalid));
    pq_sig::verify(&pk, Label::Commit, b"ab", &m2).unwrap();
}

#[test]
fn a_missing_or_malformed_trailer_is_refused() {
    assert_eq!(split(b"plain mls bytes"), Err(PqSigError::Missing));
    assert_eq!(split(&[]), Err(PqSigError::Missing));
    let s = PqSigner::generate().unwrap();
    let mut signed = attach(&s, Label::Welcome, 0, GID, b"w").unwrap();
    // Unknown algorithm byte.
    let alg_at = signed.len() - 9;
    signed[alg_at] = 0x02;
    assert_eq!(split(&signed), Err(PqSigError::Malformed));
    // Exactly a trailer and no body.
    let only = attach(&s, Label::Welcome, 0, GID, b"").unwrap();
    assert_eq!(split(&only), Err(PqSigError::Malformed));
}

#[test]
fn bad_public_keys_and_flipped_signatures_are_refused() {
    let s = PqSigner::generate().unwrap();
    let pk = s.public_key().unwrap();
    let signed = attach(&s, Label::KeyPackage, 0, b"", b"kp").unwrap();
    let m = split(&signed).unwrap();
    assert_eq!(pq_sig::verify(&pk[..100], Label::KeyPackage, b"", &m), Err(PqSigError::BadKey));
    assert_eq!(pq_sig::verify(&[], Label::KeyPackage, b"", &m), Err(PqSigError::BadKey));
    for i in [0usize, 1000, MLDSA65_SIG_LEN - 1] {
        let mut bad = m.sig.to_vec();
        bad[i] ^= 1;
        let b = pq_sig::Signed { sig: &bad, ..m };
        assert_eq!(pq_sig::verify(&pk, Label::KeyPackage, b"", &b), Err(PqSigError::Invalid), "byte {i}");
    }
    let short = pq_sig::Signed { sig: &m.sig[1..], ..m };
    assert_eq!(pq_sig::verify(&pk, Label::KeyPackage, b"", &short), Err(PqSigError::Invalid));
}

#[test]
fn the_seed_round_trips_and_derives_the_same_key() {
    let s = PqSigner::generate().unwrap();
    let seed = s.export_seed();
    let t = PqSigner::from_seed(&seed).unwrap();
    assert_eq!(s.public_key().unwrap(), t.public_key().unwrap());
    assert!(PqSigner::from_seed(&[0u8; 31]).is_err());
    // Two fresh signers differ.
    assert_ne!(s.public_key().unwrap(), PqSigner::generate().unwrap().public_key().unwrap());
}

#[test]
fn signing_is_hedged() {
    // FIPS 204 hedged signing: two signatures over the same message differ, both verify.
    let s = PqSigner::generate().unwrap();
    let pk = s.public_key().unwrap();
    let a = attach(&s, Label::Commit, 0, GID, b"m").unwrap();
    let b = attach(&s, Label::Commit, 0, GID, b"m").unwrap();
    assert_ne!(a, b);
    for x in [&a, &b] {
        pq_sig::verify(&pk, Label::Commit, GID, &split(x).unwrap()).unwrap();
    }
}
