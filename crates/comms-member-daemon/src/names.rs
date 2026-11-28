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

/// Characters a name may not hold beyond the control characters: invisible and
/// direction-changing format characters, which make look-alike names.
fn is_hidden_format(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// The name rules: NFC, surrounding whitespace removed, 1 to [`NAME_MAX_CHARS`] characters, no
/// control characters (so no control-message prefix such as U+0001 can hide in a name) and no
/// invisible or direction-changing characters. Returns the canonical form.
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
