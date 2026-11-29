//! L4-WP06: the sender's send time, carried inside the MLS plaintext.
//!
//! Data source (Rule 7): `sent_at_ms` is the sending daemon's wall clock at send, stamped inside
//! the encrypted MLS application plaintext; `received_at_ms` (on [`crate::Msg`]) is the receiving
//! daemon's wall clock when it decrypted the message. The relay sees only MLS ciphertext, so it
//! learns no time it did not already see (`Envelope` is unchanged).
//!
//! A framed message's UTF-8 body is [`FRAME_PREFIX`] followed by the lowercase hex of the
//! canonical encoding of a [`Frame`]. ASCII on purpose, like `grants.rs` and `names.rs`: a daemon
//! from before this change decodes it as text instead of failing the poll.
//!
//! The send time is a claim by the sender, not a fact: a receiver reports it as `sent_at_ms` and
//! never substitutes it for its own receive time (core applies its trust window, L4-WP04).
//!
//! Receive side only in this change. A sender frames only when every leaf in the group advertises
//! [`FRAME_CAPABILITY`]; the leaf capability list lives in `comms-core/src/mls.rs`, which this
//! lane does not edit this cycle, so until that list carries the capability every send stays
//! unframed, exactly as before.

use comms_proto::canonical;
use serde::{Deserialize, Serialize};

/// Body prefix of a framed message. Starts with NUL so no typed chat text matches it.
pub const FRAME_PREFIX: &str = "\u{0}citrate:frame:v1:";

/// The MLS leaf capability ("citrate.frame.v1", a private-use extension type) a daemon that
/// understands [`FRAME_PREFIX`] advertises.
pub const FRAME_CAPABILITY: u16 = 0xF0C1;

/// The largest send time a receiver reports: 2^53 - 1, the largest integer a JSON number keeps
/// exactly in the TypeScript client. A frame claiming a later time decodes, but its send time is
/// reported as unknown rather than as a value the UI would round.
pub const MAX_SENT_AT_MS: u64 = (1 << 53) - 1;

/// An application message with its sender's send time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// The sender's wall clock at send, in milliseconds since the Unix epoch (a sender claim).
    pub sent_at_ms: u64,
    /// The chat text.
    pub body: String,
}

/// Encode a frame as a message body.
pub fn encode_frame_message(f: &Frame) -> Result<String, String> {
    let bytes = canonical::to_vec(f).map_err(|e| format!("frame does not encode: {e}"))?;
    Ok(format!("{FRAME_PREFIX}{}", hex::encode(bytes)))
}

/// `None`: not a framed message. `Some(Err)`: has the prefix but does not decode. Only the
/// lowercase hex the encoder emits is accepted, so one frame has exactly one spelling.
pub fn decode_frame_message(body: &str) -> Option<Result<Frame, String>> {
    let rest = body.strip_prefix(FRAME_PREFIX)?;
    if !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Some(Err("frame is not lowercase hex".to_string()));
    }
    Some(
        hex::decode(rest)
            .map_err(|_| "frame is not hex".to_string())
            .and_then(|b| {
                canonical::from_slice(&b).map_err(|e| format!("frame does not decode: {e}"))
            }),
    )
}

/// What a receiver shows for a decrypted body: the chat text and the sender's send time. An
/// unframed body is returned as is with no send time. A body that has the prefix but does not
/// decode is also returned as the text it is (shown, never dropped) with no send time, and so is
/// a send time above [`MAX_SENT_AT_MS`].
pub fn unwrap_frame(body: String) -> (String, Option<u64>) {
    match decode_frame_message(&body) {
        Some(Ok(f)) => {
            let sent_at = (f.sent_at_ms <= MAX_SENT_AT_MS).then_some(f.sent_at_ms);
            (f.body, sent_at)
        }
        Some(Err(_)) | None => (body, None),
    }
}

#[cfg(test)]
mod frame_tests {
    include!("frame_tests.rs");
}
