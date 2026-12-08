//! Owner decision 8 / L9-WP10: a group's move to the post-quantum MLS suite.
//!
//! An MLS group keeps its ciphersuite for life (RFC 9420), so a classic group moves by
//! successor: the owner creates a PQ group with the same roster and roles, Welcomes every member
//! into it, and then posts a pointer in the OLD group. The pointer travels inside an ordinary
//! encrypted message of the old group whose UTF-8 body is [`SUCCESSOR_PREFIX`] followed by the
//! lowercase hex of the successor's group id, `:`, and its ciphersuite code point as 4 hex digits.
//!
//! The pointer carries no signature of its own: receivers accept it only when the MLS-authenticated
//! sender is the group's owner recorded in the group context (GC-2), which is the same
//! authentication every other message gets. A daemon from before this change shows the body as
//! text and still joins the successor from its Welcome.

use comms_proto::GroupId;

/// Body prefix of a successor pointer. Starts with NUL so no typed chat text matches it.
pub const SUCCESSOR_PREFIX: &str = "\u{0}citrate:successor:v1:";

/// A decoded successor pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuccessorPointer {
    pub group: GroupId,
    pub ciphersuite: u16,
}

/// Encode a pointer as a message body.
pub fn encode(p: &SuccessorPointer) -> String {
    format!(
        "{SUCCESSOR_PREFIX}{}:{:04x}",
        hex::encode(p.group.0),
        p.ciphersuite
    )
}

/// `None`: not a pointer. `Some(Err)`: has the prefix but does not decode, or names a suite
/// that is not post-quantum.
pub fn decode(body: &str) -> Option<Result<SuccessorPointer, String>> {
    let rest = body.strip_prefix(SUCCESSOR_PREFIX)?;
    Some(parse(rest))
}

fn parse(rest: &str) -> Result<SuccessorPointer, String> {
    let (gid_hex, suite_hex) = rest
        .split_once(':')
        .ok_or_else(|| "successor pointer has no suite".to_string())?;
    let gid: [u8; 32] = hex::decode(gid_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "successor group id is not 32 hex bytes".to_string())?;
    if suite_hex.len() != 4 {
        return Err("successor suite is not 4 hex digits".into());
    }
    let ciphersuite =
        u16::from_str_radix(suite_hex, 16).map_err(|_| "successor suite is not hex".to_string())?;
    if !comms_core::suite_policy::is_pq(ciphersuite) {
        return Err(format!(
            "successor suite {ciphersuite:#06x} is not post-quantum"
        ));
    }
    Ok(SuccessorPointer {
        group: GroupId(gid),
        ciphersuite,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let p = SuccessorPointer {
            group: GroupId([0xab; 32]),
            ciphersuite: 0x0011,
        };
        assert_eq!(decode(&encode(&p)), Some(Ok(p)));
        let p = SuccessorPointer {
            group: GroupId([1; 32]),
            ciphersuite: 0x004E,
        };
        assert_eq!(decode(&encode(&p)), Some(Ok(p)));
    }

    #[test]
    fn chat_is_not_a_pointer() {
        assert_eq!(decode("citrate:successor:v1:ab:0011"), None);
        assert_eq!(decode("hello"), None);
    }

    #[test]
    fn malformed_or_classic_pointers_are_refused() {
        let g = hex::encode([2u8; 32]);
        for bad in [
            String::new(),
            "zz:0011".to_string(),
            format!("{g}"),
            format!("{g}:11"),
            format!("{g}:00110"),
            format!("{g}:0001"),
            format!("{g}:004d"),
            format!("{}:0011", hex::encode([2u8; 31])),
        ] {
            let body = format!("{SUCCESSOR_PREFIX}{bad}");
            assert!(matches!(decode(&body), Some(Err(_))), "{bad:?}");
        }
    }
}
