//! L4-WP05: durable roster names, as MLS application messages.
//!
//! A member names itself (a self name) and the owner or an admin names someone else (a
//! nickname). Either is a [`NameAssertion`] signed with the issuer's comms key, carried in an
//! ordinary encrypted group message whose UTF-8 body is [`NAME_PREFIX`] followed by the lowercase
//! hex of its canonical encoding (ASCII on purpose, like `grants.rs`: an older daemon decodes it
//! as text instead of failing the poll). The relay sees only the MLS ciphertext.
//!
//! Every receiver applies an assertion only when the authenticated MLS sender is its issuer, the
//! signature recovers to that issuer, the value obeys [`normalize_name`], and the issuer's role
//! allows it (a self name only for oneself; a nickname per [`can_nick`]). A nickname shows only
//! while its issuer still holds a role that may set it.

use comms_core::identity::{self, EthWallet};
use comms_proto::{canonical, GroupId, Role, WalletAddress};
use serde::{Deserialize, Serialize};

/// Body prefix of a name message. Starts with NUL so no typed chat text matches it.
pub const NAME_PREFIX: &str = "\u{0}citrate:name:v1:";

/// Signature domain of a name assertion (distinct from role assertions).
const NAME_DOMAIN: &[u8] = b"citrate-comms/name-assertion/v1";

/// The longest name, in characters after NFC.
pub const NAME_MAX_CHARS: usize = 40;

/// #69: how far past the receiver's clock an assertion's `issued_at_ms` may be. Beyond it the
/// assertion is refused, so a forged far-future time cannot freeze a name.
///
/// The bound is checked against each daemon's own clock. A receiver whose clock runs fast accepts
/// (and keeps) a stamp a correct clock would refuse, which is acceptable for display names. The
/// sender applies the same bound, less [`NAME_SEND_MARGIN_MS`], before it sends, so its own row
/// never shows a value the group refuses because of a stamp it had seen; a sender whose own clock
/// runs more than the bound fast cannot see that from its clock alone.
pub const NAME_MAX_FUTURE_MS: u64 = 10 * 60 * 1000;

/// #69 (review of #74): the sender refuses a stamp within this much of [`NAME_MAX_FUTURE_MS`], so
/// small clock differences between members do not make receivers refuse what the sender applied.
pub const NAME_SEND_MARGIN_MS: u64 = 30 * 1000;

/// #69: when, and by whom, the name a roster row shows was issued. Names apply in this order
/// (issue time, then issuer address for a tie), never in arrival order, so every receiver ends
/// on the same value whatever order the assertions reach it in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameStamp {
    pub at: u64,
    pub by: WalletAddress,
}

impl NameStamp {
    pub fn of(a: &NameAssertion) -> Self {
        Self {
            at: a.issued_at_ms,
            by: a.issuer,
        }
    }

    /// True when `self` comes after `current` (none yet: always). Equal stamps are the same
    /// assertion again (a re-send), which changes nothing.
    pub fn supersedes(self, current: Option<NameStamp>) -> bool {
        current.is_none_or(|c| (self.at, self.by) > (c.at, c.by))
    }
}

/// What a name assertion sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NameKind {
    /// The subject's own name; the issuer must be the subject.
    SelfName,
    /// A nickname set by the owner or an admin.
    Nick,
}

/// A signed name for `subject` in `group`. `value: None` clears it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameAssertion {
    pub group: GroupId,
    pub subject: WalletAddress,
    pub kind: NameKind,
    pub value: Option<String>,
    pub issued_at_ms: u64,
    pub issuer: WalletAddress,
    /// secp256k1 signature by `issuer` over the canonical encoding of the fields above.
    pub signature: Vec<u8>,
}

/// The exact bytes the signature covers (everything but the signature).
#[derive(Serialize)]
struct NameCore<'a> {
    group: GroupId,
    subject: WalletAddress,
    kind: NameKind,
    value: &'a Option<String>,
    issued_at_ms: u64,
    issuer: WalletAddress,
}

fn core_blob(a: &NameCore<'_>) -> Result<Vec<u8>, String> {
    canonical::to_vec(a).map_err(|e| format!("name assertion does not encode: {e}"))
}

/// Characters a name may not hold beyond the control characters. This is a wire rule (every
/// receiver checks it in [`verify_name_assertion`]), so it is the whole Unicode
/// Default_Ignorable_Code_Point set (Unicode 16, including its reserved ranges, so a later
/// assignment there is already refused) plus the visible-blank fillers and separators that are not
/// in that set. Default-ignorables render as nothing: tag characters (U+E0000..U+E007F) spell
/// hidden ASCII behind a normal-looking name, a channel toward the group agent; variation
/// selectors and fillers make look-alike or blank names; direction marks reorder what is shown.
fn is_hidden_format(c: char) -> bool {
    matches!(
        c,
        // Default_Ignorable_Code_Point (DerivedCoreProperties.txt).
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
            // Not default-ignorable but invisible inside a name: line and paragraph separators,
            // and the braille blank, which shows as empty space.
            | '\u{2028}'..='\u{2029}'
            | '\u{2800}'
    )
}

/// The name rules: NFC, surrounding whitespace removed, 1 to [`NAME_MAX_CHARS`] characters, no
/// control characters (so no control-message prefix such as U+0001 can hide in a name) and no
/// default-ignorable, blank-filler or direction-changing characters (see `is_hidden_format`).
/// Returns the canonical form.
pub fn normalize_name(raw: &str) -> Result<String, String> {
    let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(raw);
    let name = nfc.trim();
    let n = name.chars().count();
    if n == 0 {
        return Err("a name needs at least one character".into());
    }
    if n > NAME_MAX_CHARS {
        return Err(format!("a name is at most {NAME_MAX_CHARS} characters"));
    }
    if name.chars().any(|c| c.is_control() || is_hidden_format(c)) {
        return Err("a name may not hold control or invisible characters".into());
    }
    Ok(name.to_string())
}

/// May an issuer holding `issuer` set a nickname on a member holding `target`? The owner names
/// anyone but itself; an admin names roles below admin; nobody else sets nicknames.
pub fn can_nick(issuer: Role, target: Role) -> bool {
    match issuer {
        Role::Owner => target != Role::Owner,
        Role::Admin => matches!(
            target,
            Role::Member | Role::Partner | Role::Guest | Role::Agent
        ),
        _ => false,
    }
}

/// Sign a name assertion with `wallet` (the comms key). The value is put in canonical form first
/// and refused when it breaks the name rules. Role rules are the caller's and every receiver's.
pub fn sign_name_assertion(
    wallet: &EthWallet,
    group: GroupId,
    subject: WalletAddress,
    kind: NameKind,
    value: Option<&str>,
    issued_at_ms: u64,
) -> Result<NameAssertion, String> {
    let value = value.map(normalize_name).transpose()?;
    let issuer = wallet.address();
    let blob = core_blob(&NameCore {
        group,
        subject,
        kind,
        value: &value,
        issued_at_ms,
        issuer,
    })?;
    let signature = wallet.sign_blob(NAME_DOMAIN, &blob).to_vec();
    Ok(NameAssertion {
        group,
        subject,
        kind,
        value,
        issued_at_ms,
        issuer,
        signature,
    })
}

/// Check the signature recovers to the named issuer and the value is a canonical name.
pub fn verify_name_assertion(a: &NameAssertion) -> Result<(), String> {
    let sig: &[u8; 65] = a
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "name signature has the wrong length".to_string())?;
    let blob = core_blob(&NameCore {
        group: a.group,
        subject: a.subject,
        kind: a.kind,
        value: &a.value,
        issued_at_ms: a.issued_at_ms,
        issuer: a.issuer,
    })?;
    let signer = identity::recover_blob_signer(NAME_DOMAIN, &blob, sig)
        .map_err(|e| format!("name signature does not verify: {e}"))?;
    if signer != a.issuer {
        return Err("name signature is not the issuer's".into());
    }
    if let Some(v) = &a.value {
        if normalize_name(v)? != *v {
            return Err("name is not in canonical form".into());
        }
    }
    Ok(())
}

/// Encode a signed name assertion as a message body.
pub fn encode_name_message(a: &NameAssertion) -> String {
    // A NameAssertion is plain data; canonical encoding cannot fail for it.
    let bytes = canonical::to_vec(a).unwrap_or_default();
    format!("{NAME_PREFIX}{}", hex::encode(bytes))
}

/// `None`: not a name message. `Some(Err)`: has the prefix but does not decode.
pub fn decode_name_message(body: &str) -> Option<Result<NameAssertion, String>> {
    let rest = body.strip_prefix(NAME_PREFIX)?;
    Some(
        hex::decode(rest)
            .map_err(|_| "name message is not hex".to_string())
            .and_then(|b| {
                canonical::from_slice(&b).map_err(|e| format!("name message does not decode: {e}"))
            }),
    )
}

#[cfg(test)]
mod names_tests {
    include!("names_tests.rs");
}
