//! Owner decision 8 (2026-12-08): the PQ MLS suite is the default for new groups, it is
//! identified by the IETF code point 0x0011 (draft-ietf-mls-pq-ciphersuites-08) with the
//! provisional 0x004E still recognized, classic groups move to the PQ suite on their next member
//! update, and classic-only groups are refused after a cutoff date.
//!
//! `suite_policy` links no OpenMLS, so the relay (server-blind) and the member daemon share one
//! definition of which code points are post-quantum.

use comms_core::suite_policy::{
    self, classify, is_pq, parse_cutoff, PolicyRefusal, SuiteKind, SuitePolicy, CLASSIC_SUITE,
    DEFAULT_CLASSIC_CUTOFF, IETF_PQ_SUITE, PROVISIONAL_PQ_SUITE,
};

/// 2027-03-31T00:00:00Z in ms.
const DEFAULT_CUTOFF_MS: u64 = 1_806_451_200_000;
const DAY_MS: u64 = 86_400_000;

#[test]
fn code_points_match_the_ietf_draft_and_the_provisional_one() {
    assert_eq!(CLASSIC_SUITE, 0x0001);
    // draft-ietf-mls-pq-ciphersuites-08 section 3: MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519.
    assert_eq!(IETF_PQ_SUITE, 0x0011);
    // OpenMLS 0.9 and citrate-comms L9-WP09 used this provisional value for the same suite.
    assert_eq!(PROVISIONAL_PQ_SUITE, 0x004E);
}

#[test]
fn classify_recognizes_both_pq_code_points_and_nothing_else() {
    assert_eq!(classify(0x0001), Some(SuiteKind::Classic));
    assert_eq!(classify(0x0011), Some(SuiteKind::Pq { ietf: true }));
    assert_eq!(classify(0x004E), Some(SuiteKind::Pq { ietf: false }));
    // Neighbours and other drafts' suites are not ours: X-Wing/ChaCha20 (0x004D), the
    // AES-128 X-Wing suite (0x0010 / 0x004F), ML-DSA suites, GREASE, private use, zero.
    for other in [
        0x0000u16, 0x0002, 0x0003, 0x0007, 0x0010, 0x0012, 0x0020, 0x0021, 0x004D, 0x004F, 0x0A0A,
        0xF042, 0xFFFF,
    ] {
        assert_eq!(classify(other), None, "{other:#06x}");
        assert!(!is_pq(other), "{other:#06x}");
    }
    assert!(is_pq(0x0011) && is_pq(0x004E) && !is_pq(0x0001));
}

#[test]
fn cutoff_parses_dates_and_utc_timestamps_strictly() {
    assert_eq!(parse_cutoff("2027-03-31"), Ok(DEFAULT_CUTOFF_MS));
    assert_eq!(parse_cutoff("2027-03-31T00:00:00Z"), Ok(DEFAULT_CUTOFF_MS));
    assert_eq!(
        parse_cutoff("2027-03-30T12:00:00Z"),
        Ok(DEFAULT_CUTOFF_MS - DAY_MS / 2)
    );
    assert_eq!(parse_cutoff("1970-01-01"), Ok(0));
    assert_eq!(parse_cutoff(DEFAULT_CLASSIC_CUTOFF), Ok(DEFAULT_CUTOFF_MS));
    for bad in [
        "",
        "never",
        "0",
        "2027-3-31",
        "2027-02-30",
        "2027-13-01",
        "2027-03-31T00:00:00",
        "2027-03-31T00:00:00+02:00",
        "2027-03-31 00:00:00Z",
        "2027-03-31T24:00:00Z",
        " 2027-03-31",
    ] {
        assert!(parse_cutoff(bad).is_err(), "{bad:?} must be refused");
    }
}

#[test]
fn pq_is_the_default_and_the_cutoff_is_the_compiled_one() {
    let p = SuitePolicy::from_env_values(None, None).unwrap();
    assert!(p.pq_default);
    assert_eq!(p.classic_cutoff_ms, DEFAULT_CUTOFF_MS);
    assert_eq!(SuitePolicy::default(), p);
    // An empty value is the same as unset: still PQ by default.
    assert!(
        SuitePolicy::from_env_values(Some(""), Some(""))
            .unwrap()
            .pq_default
    );
}

#[test]
fn the_pq_flag_is_strict() {
    for on in ["1", "true", "on", " ON "] {
        assert!(
            SuitePolicy::from_env_values(Some(on), None)
                .unwrap()
                .pq_default,
            "{on}"
        );
    }
    // The off values are recognized, and refused by a release build (see
    // tests/suite_policy_release.rs); only the dev feature turns them into an opt-out.
    for off in ["0", "false", "off"] {
        let got = SuitePolicy::from_env_values(Some(off), None);
        #[cfg(feature = "dev-classic-opt-out")]
        assert!(!got.unwrap().pq_default, "{off}");
        #[cfg(not(feature = "dev-classic-opt-out"))]
        assert!(got.unwrap_err().contains(suite_policy::PQ_MLS_ENV), "{off}");
    }
    let e = SuitePolicy::from_env_values(Some("yes"), None).unwrap_err();
    assert!(e.contains(suite_policy::PQ_MLS_ENV), "{e}");
}

#[test]
fn the_cutoff_can_be_brought_forward_but_never_pushed_back() {
    let p = SuitePolicy::from_env_values(None, Some("2027-01-01")).unwrap();
    assert_eq!(p.classic_cutoff_ms, parse_cutoff("2027-01-01").unwrap());
    // A later cutoff (or a far-future one used as "never") is refused, with the env name.
    for later in ["2027-04-01", "2099-01-01"] {
        let e = SuitePolicy::from_env_values(None, Some(later)).unwrap_err();
        assert!(e.contains(suite_policy::CLASSIC_CUTOFF_ENV), "{e}");
    }
    let e = SuitePolicy::from_env_values(None, Some("soon")).unwrap_err();
    assert!(e.contains(suite_policy::CLASSIC_CUTOFF_ENV), "{e}");
}

#[test]
fn new_groups_are_pq_unless_opted_out_before_the_cutoff() {
    let pq = SuitePolicy::default();
    let opt_out = SuitePolicy {
        pq_default: false,
        ..SuitePolicy::default()
    };
    let before = DEFAULT_CUTOFF_MS - 1;
    let at = DEFAULT_CUTOFF_MS;
    assert!(pq.new_group_is_pq(before) && pq.new_group_is_pq(at));
    assert!(!opt_out.new_group_is_pq(before));
    // The opt-out ends at the cutoff: from then on every new group is PQ.
    assert!(opt_out.new_group_is_pq(at));
}

#[test]
fn classic_groups_are_refused_from_the_cutoff_on() {
    let p = SuitePolicy::default();
    let before = DEFAULT_CUTOFF_MS - 1;
    let at = DEFAULT_CUTOFF_MS;
    assert_eq!(p.check_group(0x0001, before), Ok(SuiteKind::Classic));
    assert_eq!(
        p.check_group(0x0001, at),
        Err(PolicyRefusal::ClassicAfterCutoff {
            cutoff_ms: DEFAULT_CUTOFF_MS
        })
    );
    // PQ groups on either code point are fine at any time.
    for cp in [0x0011, 0x004E] {
        assert!(p.check_group(cp, before).is_ok() && p.check_group(cp, at + 365 * DAY_MS).is_ok());
    }
    assert_eq!(
        p.check_group(0x004D, before),
        Err(PolicyRefusal::Unsupported(0x004D))
    );
    // Classic KeyPackages are published only while a classic group can still be used.
    assert!(p.publish_classic_key_package(before));
    assert!(!p.publish_classic_key_package(at));
}

#[test]
fn refusals_say_what_to_do() {
    let e = PolicyRefusal::ClassicAfterCutoff {
        cutoff_ms: DEFAULT_CUTOFF_MS,
    }
    .to_string();
    assert!(
        e.contains("2027-03-31") && e.contains("post-quantum"),
        "{e}"
    );
    let e = PolicyRefusal::Unsupported(0x004D).to_string();
    assert!(e.contains("0x004d"), "{e}");
}

#[test]
fn migration_on_next_update_targets_classic_and_provisional_groups() {
    let p = SuitePolicy::default();
    let opt_out = SuitePolicy {
        pq_default: false,
        ..SuitePolicy::default()
    };
    let now = DEFAULT_CUTOFF_MS - 10 * DAY_MS;
    // Linked wire code point 0x004E (OpenMLS 0.9): classic groups migrate, PQ groups stay.
    assert!(p.migrate_on_update(0x0001, 0x004E, now));
    assert!(!p.migrate_on_update(0x004E, 0x004E, now));
    // Linked wire code point 0x0011 (draft-08 OpenMLS): provisional PQ groups move too.
    assert!(p.migrate_on_update(0x004E, 0x0011, now));
    assert!(!p.migrate_on_update(0x0011, 0x0011, now));
    // An opted-out daemon keeps classic groups classic until the cutoff, then migrates.
    assert!(!opt_out.migrate_on_update(0x0001, 0x004E, now));
    assert!(opt_out.migrate_on_update(0x0001, 0x004E, DEFAULT_CUTOFF_MS));
    // Never "migrate" to or from a suite we do not recognize.
    assert!(!p.migrate_on_update(0x004D, 0x004E, now));
}
