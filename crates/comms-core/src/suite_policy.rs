//! `suite_policy`: which MLS ciphersuites a citrate-comms group may use, and when.
//!
//! Owner decision 8 (2026-12-08):
//!
//! * New groups use the post-quantum suite `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`
//!   (X-Wing hybrid KEM: ML-KEM-768 + X25519, AES-256-GCM, SHA-384, Ed25519 signatures) by default.
//! * Its code point is the IETF one, [`IETF_PQ_SUITE`] = 0x0011
//!   (draft-ietf-mls-pq-ciphersuites-08, section 3). The provisional [`PROVISIONAL_PQ_SUITE`]
//!   = 0x004E that OpenMLS 0.9 puts on the wire for the same suite stays recognized, so groups and
//!   KeyPackages made with it are never mistaken for an unknown suite.
//! * A classic (0x0001) group moves to the PQ suite on its next member update.
//! * From the cutoff date on, classic-only groups are refused: no new classic group, no join,
//!   no add, no send. The cutoff is configurable, but only EARLIER than the compiled
//!   [`DEFAULT_CLASSIC_CUTOFF`]; moving it later is a code change that gets reviewed.
//!
//! This module links no OpenMLS. The relay (server-blind, no MLS) uses [`is_pq`] to keep
//! KeyPackages of each suite apart; the member daemon uses [`SuitePolicy`] for every decision.

/// RFC 9420 `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`: classical only.
pub const CLASSIC_SUITE: u16 = 0x0001;

/// draft-ietf-mls-pq-ciphersuites-08: `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`.
pub const IETF_PQ_SUITE: u16 = 0x0011;

/// The provisional code point of the same suite (OpenMLS 0.9, citrate-comms L9-WP09).
pub const PROVISIONAL_PQ_SUITE: u16 = 0x004E;

/// The daemon env flag for PQ groups. Unset, empty, `1`, `true`, `on`: on (the default, and the
/// only setting a release build accepts). `0`, `false`, `off`: refused at start-up (owner decision
/// 2026-12-14: a release build always creates post-quantum groups); with the dev feature
/// `dev-classic-opt-out` (tests only, never a shipped binary) they keep new groups classic until
/// the cutoff. Anything else is refused.
pub const PQ_MLS_ENV: &str = "CITRATE_COMMS_PQ_MLS";

/// The daemon env value for the classic cutoff: `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ` (UTC),
/// no later than [`DEFAULT_CLASSIC_CUTOFF`].
pub const CLASSIC_CUTOFF_ENV: &str = "CITRATE_COMMS_CLASSIC_MLS_CUTOFF";

/// From this instant (UTC midnight) classic-only groups are refused. It matches the end of the
/// federation's TLS fallback soak window (X-TLS-FALLBACK, 2027-03-31).
pub const DEFAULT_CLASSIC_CUTOFF: &str = "2027-03-31";

/// What a recognized code point is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteKind {
    /// 0x0001.
    Classic,
    /// The X-Wing / AES-256-GCM / SHA-384 suite; `ietf` is true for 0x0011, false for 0x004E.
    Pq { ietf: bool },
}

/// The kind of `codepoint`, or `None` for every suite citrate-comms does not use.
pub fn classify(codepoint: u16) -> Option<SuiteKind> {
    match codepoint {
        CLASSIC_SUITE => Some(SuiteKind::Classic),
        IETF_PQ_SUITE => Some(SuiteKind::Pq { ietf: true }),
        PROVISIONAL_PQ_SUITE => Some(SuiteKind::Pq { ietf: false }),
        _ => None,
    }
}

/// Whether `codepoint` is one of the two PQ code points.
pub fn is_pq(codepoint: u16) -> bool {
    matches!(classify(codepoint), Some(SuiteKind::Pq { .. }))
}

/// Why the policy refuses a group.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyRefusal {
    #[error(
        "classic MLS groups are refused since {} (UTC); this group must move to the post-quantum suite",
        format_date(*cutoff_ms)
    )]
    ClassicAfterCutoff { cutoff_ms: u64 },
    #[error("mls ciphersuite {0:#06x} is not accepted")]
    Unsupported(u16),
}

/// The suite policy of one member daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuitePolicy {
    /// New groups are PQ (the default). False only in tests and dev builds (feature
    /// `dev-classic-opt-out`), and only until the cutoff; a release build never reads false
    /// from its environment.
    pub pq_default: bool,
    /// Unix ms from which classic groups are refused.
    pub classic_cutoff_ms: u64,
}

impl Default for SuitePolicy {
    fn default() -> Self {
        SuitePolicy {
            pq_default: true,
            classic_cutoff_ms: default_cutoff_ms(),
        }
    }
}

fn default_cutoff_ms() -> u64 {
    // The constant is a valid date (unit-tested). If a future edit ever breaks it, fail closed:
    // a cutoff of 0 means the cutoff has already passed.
    parse_cutoff(DEFAULT_CLASSIC_CUTOFF).unwrap_or_default()
}

impl SuitePolicy {
    /// The policy from the raw values of [`PQ_MLS_ENV`] and [`CLASSIC_CUTOFF_ENV`].
    pub fn from_env_values(pq: Option<&str>, cutoff: Option<&str>) -> Result<Self, String> {
        let pq_default = match pq.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("1") | Some("true") | Some("on") => true,
            Some("0") | Some("false") | Some("off") => {
                if !cfg!(feature = "dev-classic-opt-out") {
                    return Err(format!(
                        "{PQ_MLS_ENV}: the classic opt-out is not available in this build; new groups are always post-quantum. Unset {PQ_MLS_ENV} (or set it to 1)"
                    ));
                }
                false
            }
            Some(other) => return Err(format!("{PQ_MLS_ENV} must be 1 or 0, got {other:?}")),
        };
        let max = default_cutoff_ms();
        let classic_cutoff_ms = match cutoff {
            None | Some("") => max,
            Some(raw) => {
                let ms = parse_cutoff(raw).map_err(|e| format!("{CLASSIC_CUTOFF_ENV}: {e}"))?;
                if ms > max {
                    return Err(format!(
                        "{CLASSIC_CUTOFF_ENV} may only bring the cutoff forward; {raw:?} is after {DEFAULT_CLASSIC_CUTOFF}"
                    ));
                }
                ms
            }
        };
        Ok(SuitePolicy {
            pq_default,
            classic_cutoff_ms,
        })
    }

    /// The policy from this process's environment.
    pub fn from_env() -> Result<Self, String> {
        Self::from_env_values(
            std::env::var(PQ_MLS_ENV).ok().as_deref(),
            std::env::var(CLASSIC_CUTOFF_ENV).ok().as_deref(),
        )
    }

    /// Whether a classic group may still be used at `now_ms`.
    pub fn classic_allowed(&self, now_ms: u64) -> bool {
        now_ms < self.classic_cutoff_ms
    }

    /// Whether a group created at `now_ms` uses the PQ suite.
    pub fn new_group_is_pq(&self, now_ms: u64) -> bool {
        self.pq_default || !self.classic_allowed(now_ms)
    }

    /// Whether this member should keep a classic KeyPackage published at `now_ms` (so a classic
    /// admin that has not moved yet can still add it).
    pub fn publish_classic_key_package(&self, now_ms: u64) -> bool {
        self.classic_allowed(now_ms)
    }

    /// Whether a group on `codepoint` may be created, joined, added to or sent on at `now_ms`.
    pub fn check_group(&self, codepoint: u16, now_ms: u64) -> Result<SuiteKind, PolicyRefusal> {
        match classify(codepoint) {
            None => Err(PolicyRefusal::Unsupported(codepoint)),
            Some(SuiteKind::Classic) if !self.classic_allowed(now_ms) => {
                Err(PolicyRefusal::ClassicAfterCutoff {
                    cutoff_ms: self.classic_cutoff_ms,
                })
            }
            Some(k) => Ok(k),
        }
    }

    /// Whether a group on `group_codepoint` moves to the PQ suite at its next member update, given
    /// the PQ code point this build puts on the wire (`linked_pq_codepoint`).
    pub fn migrate_on_update(
        &self,
        group_codepoint: u16,
        linked_pq_codepoint: u16,
        now_ms: u64,
    ) -> bool {
        match classify(group_codepoint) {
            Some(SuiteKind::Classic) => self.new_group_is_pq(now_ms),
            Some(SuiteKind::Pq { .. }) => {
                is_pq(linked_pq_codepoint) && group_codepoint != linked_pq_codepoint
            }
            None => false,
        }
    }
}

/// Parse a UTC cutoff: `YYYY-MM-DD` (midnight) or `YYYY-MM-DDTHH:MM:SSZ`, to Unix ms. Strict:
/// no offsets, no spaces, no out-of-range fields.
pub fn parse_cutoff(s: &str) -> Result<u64, String> {
    let bad = || format!("{s:?} is not YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC)");
    let b = s.as_bytes();
    let (date, time) = match b.len() {
        10 => (b, None),
        20 if b[10] == b'T' && b[19] == b'Z' => (&b[..10], Some(&b[11..19])),
        _ => return Err(bad()),
    };
    if date[4] != b'-' || date[7] != b'-' {
        return Err(bad());
    }
    let num = |x: &[u8]| -> Result<u64, String> {
        if x.is_empty() || !x.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        Ok(x.iter().fold(0u64, |a, d| a * 10 + u64::from(d - b'0')))
    };
    let (y, m, d) = (num(&date[..4])?, num(&date[5..7])?, num(&date[8..10])?);
    if y < 1970 || !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return Err(bad());
    }
    let secs_of_day = match time {
        None => 0,
        Some(t) => {
            if t[2] != b':' || t[5] != b':' {
                return Err(bad());
            }
            let (hh, mm, ss) = (num(&t[..2])?, num(&t[3..5])?, num(&t[6..8])?);
            if hh > 23 || mm > 59 || ss > 59 {
                return Err(bad());
            }
            hh * 3600 + mm * 60 + ss
        }
    };
    Ok((days_from_civil(y, m, d) * 86_400 + secs_of_day) * 1000)
}

fn is_leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn days_in_month(y: u64, m: u64) -> u64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a date on or after it.
fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let years: u64 = (1970..y)
        .map(|yy| if is_leap(yy) { 366 } else { 365 })
        .sum();
    let months: u64 = (1..m).map(|mm| days_in_month(y, mm)).sum();
    years + months + d - 1
}

/// `YYYY-MM-DD` (UTC) of a Unix-ms instant, for messages.
fn format_date(ms: u64) -> String {
    let mut days = ms / 86_400_000;
    let mut y = 1970;
    loop {
        let n = if is_leap(y) { 366 } else { 365 };
        if days < n {
            break;
        }
        days -= n;
        y += 1;
    }
    let mut m = 1;
    while days >= days_in_month(y, m) {
        days -= days_in_month(y, m);
        m += 1;
    }
    format!("{y:04}-{m:02}-{:02}", days + 1)
}
