//! Wycheproof ML-DSA-65 verification vectors through the exact verifier `pq_sig` uses.
//!
//! `tests/vectors/wycheproof/mldsa_65_verify_test.json` is verbatim from C2SP/wycheproof
//! `testvectors_v1/mldsa_65_verify_test.json` at 65ca494727a52944c204441c860b039e6786b99b, sha256
//! 1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034 (Apache-2.0), the same copy
//! citrate-pqc vendors (vectors/SOURCES.md). Every case runs: valid ones verify, invalid ones
//! (wrong key length, zero key, bad hints, infinity norm, wrong length, modified signature,
//! over-long context) are refused without a panic.
#![cfg(feature = "mls")]

use comms_core::pq_sig::mldsa65_verify;

#[test]
fn wycheproof_mldsa_65_verify() {
    let raw = include_str!("vectors/wycheproof/mldsa_65_verify_test.json");
    let v: serde_json::Value = serde_json::from_str(raw).expect("json");
    let (mut valid, mut invalid) = (0, 0);
    for g in v["testGroups"].as_array().expect("groups") {
        let pk = hex::decode(g["publicKey"].as_str().expect("pk")).expect("pk hex");
        for t in g["tests"].as_array().expect("tests") {
            let id = t["tcId"].as_u64().expect("id");
            let msg = hex::decode(t["msg"].as_str().expect("msg")).expect("msg hex");
            let sig = hex::decode(t["sig"].as_str().expect("sig")).expect("sig hex");
            let ctx = t["ctx"]
                .as_str()
                .map(|c| hex::decode(c).expect("ctx hex"))
                .unwrap_or_default();
            let ok = mldsa65_verify(&pk, &msg, &ctx, &sig);
            match t["result"].as_str().expect("result") {
                "valid" => {
                    assert!(ok, "tcId {id} must verify");
                    valid += 1;
                }
                "invalid" => {
                    assert!(!ok, "tcId {id} must be refused");
                    invalid += 1;
                }
                other => panic!("tcId {id}: unexpected result {other}"),
            }
        }
    }
    assert_eq!((valid, invalid), (79, 131), "every vector ran");
}
