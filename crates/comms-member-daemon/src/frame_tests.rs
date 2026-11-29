// L4-WP06: the send-time frame codec. Pure codec tests; the MLS path is in daemon_tests.rs.

use crate::frame::{
    decode_frame_message, encode_frame_message, unwrap_frame, Frame, FRAME_PREFIX, MAX_SENT_AT_MS,
};

/// A small deterministic generator (xorshift64*) so the property sweep is reproducible
/// without a new dev-dependency.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A body drawn from characters that stress the codec: NUL, the control prefixes'
    /// characters, ASCII, multi-byte UTF-8 and astral-plane characters.
    fn body(&mut self) -> String {
        const PIECES: &[&str] = &[
            "\u{0}", "citrate:", "frame:v1:", "role-grant:v1:", "name:v1:", "a", "Z", " ", "\n",
            "é", "名", "\u{1F33F}", "\u{FEFF}", "00", "ff", "\u{1}",
        ];
        let len = (self.next() % 24) as usize;
        (0..len)
            .map(|_| PIECES[(self.next() % PIECES.len() as u64) as usize])
            .collect()
    }
}

#[test]
fn frame_round_trip() {
    let f = Frame {
        sent_at_ms: 1_764_340_265_000,
        body: "hello".into(),
    };
    let wire = encode_frame_message(&f).expect("encodes");
    assert!(wire.starts_with(FRAME_PREFIX));
    assert!(wire.starts_with('\u{0}'), "no typed chat text starts with NUL");
    assert!(wire.is_ascii(), "an older daemon decodes it as UTF-8 text, not a failed poll");
    assert_eq!(decode_frame_message(&wire).expect("is a frame").expect("decodes"), f);
    assert_eq!(unwrap_frame(wire), ("hello".to_string(), Some(1_764_340_265_000)));

    // Property sweep: every (time, body) survives encode -> decode -> unwrap unchanged.
    let mut g = Gen(0x9E37_79B9_7F4A_7C15);
    for i in 0..2000u64 {
        let sent_at_ms = match i {
            0 => 0,
            1 => u64::MAX,
            2 => MAX_SENT_AT_MS,
            3 => MAX_SENT_AT_MS + 1,
            _ if i % 2 == 0 => g.next() >> 11, // within the JSON-safe range
            _ => g.next(),
        };
        let f = Frame {
            sent_at_ms,
            body: g.body(),
        };
        let wire = encode_frame_message(&f).expect("encodes");
        assert!(wire.is_ascii());
        assert_eq!(decode_frame_message(&wire).expect("frame").expect("decodes"), f);
        let shown = (sent_at_ms <= MAX_SENT_AT_MS).then_some(sent_at_ms);
        assert_eq!(unwrap_frame(wire), (f.body.clone(), shown));
    }
}

#[test]
fn unframed_body_passes_through_with_null_sent_at() {
    for body in [
        "hello",
        "",
        "\u{0}citrate:role-grant:v1:00",
        "\u{0}citrate:name:v1:00",
        "citrate:frame:v1:00", // no leading NUL: typed text, not a frame
        " \u{0}citrate:frame:v1:00",
    ] {
        assert!(decode_frame_message(body).is_none(), "{body:?} is not a frame");
        assert_eq!(unwrap_frame(body.to_string()), (body.to_string(), None));
    }
}

#[test]
fn malformed_frame_shown_as_text_not_dropped() {
    let good = encode_frame_message(&Frame {
        sent_at_ms: 7,
        body: "x".into(),
    })
    .expect("encodes");
    let cases = [
        FRAME_PREFIX.to_string(),
        format!("{FRAME_PREFIX}zz"),
        format!("{FRAME_PREFIX}0"),
        format!("{FRAME_PREFIX}{}", hex::encode(b"\xff\xff\xff")),
        // A valid frame with trailing bytes is two byte strings for one value: refused.
        format!("{good}00"),
        // Upper-case hex is not the canonical spelling the encoder emits.
        format!("{FRAME_PREFIX}{}", good[FRAME_PREFIX.len()..].to_uppercase()),
    ];
    for raw in cases {
        assert!(
            decode_frame_message(&raw).expect("has the prefix").is_err(),
            "{raw:?} must not decode"
        );
        assert_eq!(unwrap_frame(raw.clone()), (raw, None), "shown as the text it is");
    }
}

#[test]
fn frame_capability_is_the_frozen_private_use_type() {
    // Frozen in lanes/L4_CONVERSATIONS.md section 3.1; the MLS leaf advertisement uses it.
    assert_eq!(crate::frame::FRAME_CAPABILITY, 0xF0C1);
    assert_eq!(FRAME_PREFIX, "\u{0}citrate:frame:v1:");
}

#[test]
fn sent_at_beyond_the_json_safe_range_is_reported_null() {
    // A sender's claim the TypeScript client cannot hold exactly is unknown, not rounded.
    assert_eq!(MAX_SENT_AT_MS, 9_007_199_254_740_991);
    for (t, shown) in [
        (MAX_SENT_AT_MS, Some(MAX_SENT_AT_MS)),
        (MAX_SENT_AT_MS + 1, None),
        (u64::MAX, None),
    ] {
        let wire = encode_frame_message(&Frame {
            sent_at_ms: t,
            body: "late".into(),
        })
        .expect("encodes");
        assert_eq!(unwrap_frame(wire), ("late".to_string(), shown));
    }
}
