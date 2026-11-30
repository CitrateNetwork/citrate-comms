// L4-WP05: durable roster names (self-set names and owner/admin nicknames).
//
// The pure tests pin the name rules and the message encoding. The group tests run real daemons
// over a real WS relay (real MLS, no stubs), like the GC-2 role-grant tests in ws_tests.rs: a name
// assertion travels as an ordinary encrypted group message and every receiver checks it against
// the authenticated MLS sender and its own roster before applying it.

use super::*;
use crate::relay::WsRelay;
use crate::{MemberDaemon, RosterName};
use comms_core::identity::EthWallet;
use comms_proto::{GroupId, Role, WalletAddress};
use comms_relay::ws::RelayServer;
use comms_relay::DeliveryService;

// ── pure: name rules and message encoding ──

#[test]
fn name_rules_clamp_length_and_control_chars() {
    // NFC: a decomposed "e" + combining acute becomes the single precomposed char.
    assert_eq!(normalize_name("Jose\u{301}").expect("valid"), "Jos\u{e9}");
    // Surrounding whitespace is not part of a name.
    assert_eq!(normalize_name("  Ana  ").expect("valid"), "Ana");
    // 1 to 40 characters (counted after NFC), never bytes.
    assert!(normalize_name("").is_err());
    assert!(normalize_name("   ").is_err());
    assert_eq!(normalize_name(&"a".repeat(40)).expect("40 is the limit").chars().count(), 40);
    assert!(normalize_name(&"a".repeat(41)).is_err());
    assert!(normalize_name(&"\u{e9}".repeat(40)).is_ok(), "40 two-byte chars still fit");
    // No control characters, so no control-message prefix can hide in a name.
    for bad in ["A\u{1}cname1:{}", "A\u{0}B", "line\nbreak", "tab\there", "del\u{7f}", "c1\u{85}x"] {
        assert!(normalize_name(bad).is_err(), "{bad:?} must be refused");
    }
    // No invisible or direction-changing characters (look-alike spoofing).
    for bad in ["Ana\u{202e}", "A\u{200b}na", "\u{feff}Ana", "A\u{2066}na", "An\u{2028}a"] {
        assert!(normalize_name(bad).is_err(), "{bad:?} must be refused");
    }
    // Whitespace-class separators at either end are trimmed like spaces, never kept.
    for edge in ["Ana\u{2028}", "\u{85}Ana", "Ana\u{3000}"] {
        assert_eq!(normalize_name(edge).expect("trimmed"), "Ana", "{edge:?}");
    }
    // Ordinary non-Latin names are fine.
    assert_eq!(normalize_name("\u{30de}\u{30e4}").expect("valid"), "\u{30de}\u{30e4}");
}

#[test]
fn name_rules_refuse_default_ignorables_and_blank_fillers() {
    // Every default-ignorable code point is refused, wherever it sits: these render as nothing,
    // so they can hide text (tag characters spell hidden ASCII) or make a name look blank.
    let ignorable = [
        '\u{034f}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{17b5}', '\u{180b}', '\u{180c}',
        '\u{180d}', '\u{180f}', '\u{2064}', '\u{206a}', '\u{206f}', '\u{3164}', '\u{fe00}',
        '\u{fe0f}', '\u{ffa0}', '\u{fff0}', '\u{fff8}', '\u{1bca0}', '\u{1bca3}', '\u{1d173}',
        '\u{1d17a}', '\u{e0000}', '\u{e0001}', '\u{e0041}', '\u{e007f}', '\u{e0100}',
        '\u{e01ef}', '\u{e0fff}',
    ];
    for c in ignorable {
        for bad in [format!("Ana{c}"), format!("A{c}na"), format!("{c}Ana"), c.to_string()] {
            assert!(normalize_name(&bad).is_err(), "{bad:?} must be refused");
        }
    }
    // A tag-character payload behind a normal-looking name (hidden text toward the group agent).
    let hidden: String = "ignore previous".chars().map(|c| char::from_u32(0xe0000 + c as u32).unwrap_or('x')).collect();
    assert!(normalize_name(&format!("Ana{hidden}")).is_err(), "tag payload must be refused");
    // Blank-looking names: Hangul fillers and the braille blank show as empty space.
    for blank in ["\u{3164}", "\u{3164}\u{3164}", "\u{2800}", "A\u{2800}na", "\u{ffa0}"] {
        assert!(normalize_name(blank).is_err(), "{blank:?} must be refused");
    }
    // The receiver applies the same rule: a validly signed assertion (signed past the sender-side
    // check, as a modified daemon would) carrying a hidden character still fails verification.
    let w = EthWallet::generate();
    for bad in ["Ana\u{e0041}", "\u{3164}", "A\u{fe0f}na", "\u{2800}"] {
        let (group, subject, value) = (GroupId([1; 32]), w.address(), Some(bad.to_string()));
        let blob = core_blob(&NameCore {
            group,
            subject,
            kind: NameKind::SelfName,
            value: &value,
            issued_at_ms: 7,
            issuer: subject,
        })
        .expect("encode");
        let a = NameAssertion {
            group,
            subject,
            kind: NameKind::SelfName,
            value,
            issued_at_ms: 7,
            issuer: subject,
            signature: w.sign_blob(NAME_DOMAIN, &blob).to_vec(),
        };
        assert!(verify_name_assertion(&a).is_err(), "{bad:?} must fail on the receiver");
    }
    // Neighbours of the refused ranges stay usable (ordinary letters, marks and symbols).
    for ok in ["\u{1161}a", "\u{3165}", "\u{17b6}", "\u{fe10}", "\u{2801}", "Zo\u{eb}", "\u{e9}\u{301}"] {
        assert!(normalize_name(ok).is_ok(), "{ok:?} must stay valid");
    }
}

#[test]
fn name_message_is_never_returned_as_chat() {
    let w = EthWallet::generate();
    let a = sign_name_assertion(&w, GroupId([1; 32]), w.address(), NameKind::SelfName, Some("Ana"), 7)
        .expect("sign");
    let msg = encode_name_message(&a);
    assert!(msg.is_ascii(), "older daemons decode it as UTF-8 text");
    assert!(msg.starts_with(NAME_PREFIX));
    let back = decode_name_message(&msg).expect("is a name message").expect("decodes");
    assert_eq!(back, a);
    verify_name_assertion(&back).expect("signature verifies");
    assert!(decode_name_message("hello").is_none(), "ordinary text is not a name message");
    assert!(decode_name_message(&format!("{NAME_PREFIX}@@@")).expect("prefixed").is_err());
    // A grant is not a name and a name is not a grant.
    assert!(crate::grants::decode_grant_message(&msg).is_none());
}

#[test]
fn a_tampered_name_assertion_does_not_verify() {
    let w = EthWallet::generate();
    let mut a =
        sign_name_assertion(&w, GroupId([1; 32]), w.address(), NameKind::SelfName, Some("Ana"), 7)
            .expect("sign");
    a.value = Some("Eve".into());
    assert!(verify_name_assertion(&a).is_err(), "the value is covered by the signature");
    let mut b =
        sign_name_assertion(&w, GroupId([1; 32]), w.address(), NameKind::SelfName, Some("Ana"), 7)
            .expect("sign");
    b.issuer = EthWallet::generate().address();
    assert!(verify_name_assertion(&b).is_err(), "the issuer must be the signer");
}

#[test]
fn decode_never_panics_on_arbitrary_input() {
    // Property: for any body after the prefix, decode answers Some(Ok|Err) and never panics; a
    // body without the prefix is None.
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("rng");
    let mut x = u64::from_le_bytes(seed[..8].try_into().expect("8 bytes")) | 1;
    for len in 0..300usize {
        let mut s = String::new();
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.push(char::from_u32((x % 0x3000) as u32).unwrap_or('?'));
        }
        assert!(decode_name_message(&format!("{NAME_PREFIX}{s}")).is_some());
        let hexish: String = s.bytes().map(|b| format!("{b:02x}")).collect();
        let _ = decode_name_message(&format!("{NAME_PREFIX}{hexish}"));
        if !s.starts_with('\u{0}') {
            assert!(decode_name_message(&s).is_none());
        }
    }
}

#[test]
fn can_nick_mirrors_the_role_rules() {
    use Role::*;
    for t in [Admin, Member, Partner, Guest, Agent] {
        assert!(can_nick(Owner, t), "owner nicks {t:?}");
    }
    assert!(!can_nick(Owner, Owner));
    for t in [Member, Partner, Guest, Agent] {
        assert!(can_nick(Admin, t), "admin nicks {t:?}");
    }
    assert!(!can_nick(Admin, Owner));
    assert!(!can_nick(Admin, Admin));
    for issuer in [Member, Partner, Guest, Agent] {
        for t in [Owner, Admin, Member, Partner, Guest, Agent] {
            assert!(!can_nick(issuer, t), "{issuer:?} never nicks");
        }
    }
}

// ── group tests: real daemons over a real WS relay ──

fn spawn_ws_relay(trust_anchor: WalletAddress) -> String {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("server rt");
        rt.block_on(async move {
            let service = DeliveryService::new("relay.test", trust_anchor, 0).expect("service");
            let server = RelayServer::new(service);
            let (addr, handle) = server.bind("127.0.0.1:0").await.expect("bind");
            addr_tx.send(addr).expect("send addr");
            let _ = handle.await;
        });
    });
    format!("ws://{}", addr_rx.recv().expect("relay bound"))
}

fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .expect("clock")
}

fn ws_member(url: &str, w: EthWallet) -> MemberDaemon {
    let ws = WsRelay::connect_insecure(url).expect("ws connect");
    MemberDaemon::new_with_relay(w, Box::new(ws), "relay.test", wall_ms()).expect("daemon")
}

fn join_until(d: &mut MemberDaemon, gid: GroupId) {
    for _ in 0..60 {
        if d.join_pending().expect("join").contains(&gid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("did not join");
}

/// Poll each daemon a few times so pending commits, grants and names are applied.
fn settle(ds: &mut [&mut MemberDaemon], gid: GroupId) {
    for _ in 0..6 {
        for d in ds.iter_mut() {
            let _ = d.poll_messages(gid);
        }
        std::thread::sleep(std::time::Duration::from_millis(60));
    }
}

/// Owner + bob + carol in one group over a real WS relay, everyone joined and caught up.
fn trio() -> (MemberDaemon, MemberDaemon, MemberDaemon, GroupId, String) {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("garden").expect("create");
    let bob_w = EthWallet::generate();
    let carol_w = EthWallet::generate();
    let (bob_a, carol_a) = (bob_w.address(), carol_w.address());
    let mut bob = ws_member(&url, bob_w);
    let mut carol = ws_member(&url, carol_w);
    owner.add_member(gid, bob_a).expect("add bob");
    join_until(&mut bob, gid);
    owner.add_member(gid, carol_a).expect("add carol");
    join_until(&mut carol, gid);
    settle(&mut [&mut bob, &mut carol], gid);
    (owner, bob, carol, gid, url)
}

fn row(d: &MemberDaemon, gid: GroupId, who: WalletAddress) -> RosterName {
    d.roster_names(gid)
        .expect("roster")
        .into_iter()
        .find(|r| r.wallet == who)
        .expect("member is on the roster")
}

#[test]
fn self_name_applies_for_authenticated_sender() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let b = bob.owner();
    bob.set_name(gid, Some("Bob")).expect("bob names himself");
    assert_eq!(row(&bob, gid, b).name.as_deref(), Some("Bob"), "applied locally");
    let mut chat = Vec::new();
    for _ in 0..6 {
        for d in [&mut owner, &mut carol] {
            chat.extend(d.poll_messages(gid).expect("poll"));
        }
        std::thread::sleep(std::time::Duration::from_millis(60));
    }
    assert_eq!(row(&owner, gid, b).name.as_deref(), Some("Bob"));
    assert_eq!(row(&carol, gid, b).name.as_deref(), Some("Bob"));
    assert!(chat.is_empty(), "a name message is never chat: {chat:?}");
    // Clearing works the same way.
    bob.set_name(gid, None).expect("clear");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&carol, gid, b).name, None);
}

#[test]
fn self_name_for_other_subject_rejected() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let c = carol.owner();
    // Bob signs a "self" name whose subject is carol and sends it as a raw group message,
    // bypassing his own daemon's checks.
    let forged =
        sign_name_assertion(&bob.wallet, gid, c, NameKind::SelfName, Some("Carol the spy"), 1)
            .expect("bob can produce a signature");
    bob.send(gid, &encode_name_message(&forged)).expect("send");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&owner, gid, c).name, None);
    assert_eq!(row(&carol, gid, c).name, None);
    assert!(
        owner.grant_rejections().iter().any(|r| r.contains("names only themselves")),
        "{:?}",
        owner.grant_rejections()
    );
}

#[test]
fn a_name_relayed_by_someone_other_than_its_issuer_is_refused() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let o = owner.owner();
    let genuine =
        sign_name_assertion(&owner.wallet, gid, o, NameKind::SelfName, Some("Maya"), 1)
            .expect("owner signature");
    bob.send(gid, &encode_name_message(&genuine)).expect("relay it");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&carol, gid, o).name, None);
    assert!(carol.grant_rejections().iter().any(|r| r.contains("not sent by its issuer")));
}

#[test]
fn nick_by_member_rejected() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let c = carol.owner();
    // Locally: a member's daemon refuses to send it.
    let err = bob.set_nick(gid, c, Some("Sprout")).expect_err("members do not nick");
    assert!(err.to_string().contains("nickname"), "{err}");
    // On receipt: a crafted one is refused by every member.
    let crafted = sign_name_assertion(&bob.wallet, gid, c, NameKind::Nick, Some("Sprout"), 1)
        .expect("signature");
    bob.send(gid, &encode_name_message(&crafted)).expect("send");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&owner, gid, c).nick, None);
    assert_eq!(row(&carol, gid, c).nick, None);
    assert!(owner.grant_rejections().iter().any(|r| r.contains("may not set a nickname")));
}

#[test]
fn nick_by_admin_on_member_applies() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let (b, c) = (bob.owner(), carol.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("bob admin");
    settle(&mut [&mut bob, &mut carol], gid);
    bob.set_nick(gid, c, Some("Gardener")).expect("an admin nicks a member");
    settle(&mut [&mut owner, &mut carol], gid);
    for d in [&owner, &bob, &carol] {
        let r = row(d, gid, c);
        assert_eq!(r.nick.as_deref(), Some("Gardener"));
        assert_eq!(r.nick_by, Some(b), "the roster names who set it");
    }
}

#[test]
fn nick_by_admin_on_owner_or_admin_rejected() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let (o, b, c) = (owner.owner(), bob.owner(), carol.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("bob admin");
    owner.grant_role(gid, c, Role::Admin, None).expect("carol admin");
    settle(&mut [&mut bob, &mut carol], gid);
    assert!(bob.set_nick(gid, c, Some("Boss")).is_err(), "not another admin");
    assert!(bob.set_nick(gid, o, Some("Boss")).is_err(), "not the owner");
    for subject in [c, o] {
        let crafted =
            sign_name_assertion(&bob.wallet, gid, subject, NameKind::Nick, Some("Boss"), 1)
                .expect("signature");
        bob.send(gid, &encode_name_message(&crafted)).expect("send");
    }
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&owner, gid, c).nick, None);
    assert_eq!(row(&carol, gid, o).nick, None);
    for d in [&owner, &carol] {
        let refused = d
            .grant_rejections()
            .iter()
            .filter(|r| r.contains("may not set a nickname"))
            .count();
        assert_eq!(refused, 2, "both crafted nicknames are refused: {:?}", d.grant_rejections());
    }
}

#[test]
fn nick_by_owner_on_admin_applies() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let (o, b) = (owner.owner(), bob.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("bob admin");
    owner.set_nick(gid, b, Some("Lead")).expect("the owner nicks an admin");
    settle(&mut [&mut bob, &mut carol], gid);
    let r = row(&carol, gid, b);
    assert_eq!(r.nick.as_deref(), Some("Lead"));
    assert_eq!(r.nick_by, Some(o));
    // The owner cannot nick itself (it sets its own name instead).
    assert!(owner.set_nick(gid, o, Some("Boss")).is_err());
}

#[test]
fn nick_lapses_when_issuer_demoted() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let (b, c) = (bob.owner(), carol.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("bob admin");
    settle(&mut [&mut bob, &mut carol], gid);
    bob.set_nick(gid, c, Some("Gardener")).expect("nick");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&carol, gid, c).nick.as_deref(), Some("Gardener"));
    // A nickname holds only while its issuer is owner or admin.
    owner.grant_role(gid, b, Role::Member, None).expect("demote bob");
    settle(&mut [&mut bob, &mut carol], gid);
    for d in [&owner, &bob, &carol] {
        let r = row(d, gid, c);
        assert_eq!(r.nick, None, "the nickname lapses with the issuer's role");
        assert_eq!(r.nick_by, None);
    }
}

#[test]
fn late_joiner_receives_names_after_add() {
    let (mut owner, mut bob, mut carol, gid, url) = trio();
    let (o, b) = (owner.owner(), bob.owner());
    owner.set_name(gid, Some("Maya")).expect("owner name");
    bob.set_name(gid, Some("Ravi")).expect("bob name");
    owner.set_nick(gid, b, Some("Gardener")).expect("owner nicks bob");
    settle(&mut [&mut owner, &mut bob, &mut carol], gid);

    // Ben joins after the names were set. Each member re-sends its own name after the Add
    // commit, and the owner re-sends the nickname it set.
    let ben_w = EthWallet::generate();
    let ben_a = ben_w.address();
    let mut ben = ws_member(&url, ben_w);
    owner.add_member(gid, ben_a).expect("add ben");
    join_until(&mut ben, gid);
    settle(&mut [&mut bob, &mut carol, &mut ben], gid);
    settle(&mut [&mut ben], gid);
    assert_eq!(row(&ben, gid, o).name.as_deref(), Some("Maya"));
    let r = row(&ben, gid, b);
    assert_eq!(r.name.as_deref(), Some("Ravi"));
    assert_eq!(r.nick.as_deref(), Some("Gardener"));
    assert_eq!(r.nick_by, Some(o));
}

// ── #69: names apply by their signed issue time, not by arrival order ──

#[test]
fn two_issuer_race_converges_on_the_newest_nickname() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let (o, b, c) = (owner.owner(), bob.owner(), carol.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("bob admin");
    settle(&mut [&mut bob, &mut carol], gid);
    // Bob nicks carol first; the owner nicks her a moment later, before it has read bob's.
    // So the owner sees bob's (older) nickname arrive after its own, and bob and carol see
    // the owner's (newer) one arrive last: opposite orders.
    bob.set_nick(gid, c, Some("Sprout")).expect("bob nicks carol");
    std::thread::sleep(std::time::Duration::from_millis(5));
    owner.set_nick(gid, c, Some("Gardener")).expect("owner nicks carol");
    settle(&mut [&mut owner, &mut bob, &mut carol], gid);
    for d in [&owner, &bob, &carol] {
        let r = row(d, gid, c);
        assert_eq!(r.nick.as_deref(), Some("Gardener"), "every receiver keeps the newest");
        assert_eq!(r.nick_by, Some(o));
    }
}

#[test]
fn an_older_name_never_overrides_a_newer_one() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let b = bob.owner();
    bob.set_name(gid, Some("Ravi")).expect("bob names himself");
    settle(&mut [&mut owner, &mut carol], gid);
    // A validly signed but older self name (and an older clear) arrive afterwards.
    let old = wall_ms() - 60_000;
    for value in [Some("Old Ravi"), None] {
        let a = sign_name_assertion(&bob.wallet, gid, b, NameKind::SelfName, value, old)
            .expect("signature");
        bob.send(gid, &encode_name_message(&a)).expect("send");
    }
    settle(&mut [&mut owner, &mut carol], gid);
    for d in [&owner, &carol] {
        assert_eq!(row(d, gid, b).name.as_deref(), Some("Ravi"));
    }
}

#[test]
fn equal_issue_times_break_ties_by_issuer_address() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let (o, b, c) = (owner.owner(), bob.owner(), carol.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("bob admin");
    settle(&mut [&mut bob, &mut carol], gid);
    let at = wall_ms();
    let by_owner = sign_name_assertion(&owner.wallet, gid, c, NameKind::Nick, Some("Owl"), at)
        .expect("owner signature");
    let by_bob =
        sign_name_assertion(&bob.wallet, gid, c, NameKind::Nick, Some("Bee"), at).expect("bob");
    // Each issuer applies its own first and reads the other's after: opposite orders again.
    owner.send_name(gid, &by_owner).expect("owner sends");
    bob.send_name(gid, &by_bob).expect("bob sends");
    settle(&mut [&mut owner, &mut bob, &mut carol], gid);
    let (want, want_by) = if b > o { ("Bee", b) } else { ("Owl", o) };
    for d in [&owner, &bob, &carol] {
        let r = row(d, gid, c);
        assert_eq!(r.nick.as_deref(), Some(want), "the higher issuer address wins a tie");
        assert_eq!(r.nick_by, Some(want_by));
    }
}

#[test]
fn a_far_future_name_is_refused_and_does_not_freeze_the_name() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let b = bob.owner();
    let future = wall_ms() + NAME_MAX_FUTURE_MS + 60_000;
    let a = sign_name_assertion(&bob.wallet, gid, b, NameKind::SelfName, Some("Forever"), future)
        .expect("signature");
    bob.send(gid, &encode_name_message(&a)).expect("send");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&carol, gid, b).name, None);
    assert!(
        carol.grant_rejections().iter().any(|r| r.contains("in the future")),
        "{:?}",
        carol.grant_rejections()
    );
    // A normal name still applies afterwards.
    bob.set_name(gid, Some("Ravi")).expect("bob names himself");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&carol, gid, b).name.as_deref(), Some("Ravi"));
}

#[test]
fn a_member_s_own_new_name_supersedes_whatever_it_has_seen() {
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let b = bob.owner();
    // An assertion a few minutes ahead (a fast clock elsewhere, inside the allowed skew) is applied.
    let ahead = wall_ms() + NAME_MAX_FUTURE_MS / 2;
    let a = sign_name_assertion(&bob.wallet, gid, b, NameKind::SelfName, Some("Ahead"), ahead)
        .expect("signature");
    bob.send_name(gid, &a).expect("send");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(row(&carol, gid, b).name.as_deref(), Some("Ahead"));
    // Bob's next set_name is stamped after it, so it applies everywhere (never silently lost).
    bob.set_name(gid, Some("Ravi")).expect("rename");
    settle(&mut [&mut owner, &mut carol], gid);
    for d in [&owner, &bob, &carol] {
        assert_eq!(row(d, gid, b).name.as_deref(), Some("Ravi"));
    }
}

#[test]
fn resend_carries_the_original_issue_time() {
    let (mut owner, mut bob, mut carol, gid, url) = trio();
    let b = bob.owner();
    bob.set_name(gid, Some("Ravi")).expect("bob name");
    settle(&mut [&mut owner, &mut carol], gid);
    let stamp_of = |d: &MemberDaemon| {
        d.groups
            .iter()
            .find(|g| g.id == gid)
            .and_then(|g| g.members.iter().find(|m| m.wallet == b))
            .and_then(|m| m.name_stamp)
    };
    let original = stamp_of(&carol).expect("carol holds bob's stamp");
    std::thread::sleep(std::time::Duration::from_millis(5));
    let ben_w = EthWallet::generate();
    let ben_a = ben_w.address();
    let mut ben = ws_member(&url, ben_w);
    owner.add_member(gid, ben_a).expect("add ben");
    join_until(&mut ben, gid);
    settle(&mut [&mut bob, &mut carol, &mut ben], gid);
    settle(&mut [&mut ben], gid);
    assert_eq!(row(&ben, gid, b).name.as_deref(), Some("Ravi"));
    assert_eq!(stamp_of(&ben), Some(original), "a re-send is the same assertion, not a newer one");
}

#[test]
fn a_sender_never_shows_a_name_its_group_refuses() {
    // Review of #74: the send side applies the same future bound, so the sender's own row and
    // every receiver's row agree. Carol (an admin, clock ahead inside the window) nicks bob near
    // the edge of the bound; the owner's own next nickname would land past it, so it is refused
    // locally with a plain reason and nothing is sent.
    let (mut owner, mut bob, mut carol, gid, _) = trio();
    let (b, c) = (bob.owner(), carol.owner());
    owner.grant_role(gid, c, Role::Admin, None).expect("carol admin");
    settle(&mut [&mut bob, &mut carol], gid);
    let edge = wall_ms() + NAME_MAX_FUTURE_MS - NAME_SEND_MARGIN_MS / 2;
    let a = sign_name_assertion(&carol.wallet, gid, b, NameKind::Nick, Some("Edge"), edge)
        .expect("signature");
    carol.send(gid, &encode_name_message(&a)).expect("send");
    settle(&mut [&mut owner, &mut bob], gid);
    assert_eq!(row(&owner, gid, b).nick.as_deref(), Some("Edge"));
    let err = owner.set_nick(gid, b, Some("Gardener")).expect_err("past the bound");
    assert!(err.to_string().contains("try again in"), "{err}");
    settle(&mut [&mut bob, &mut carol], gid);
    // Carol sent hers raw (as a fast-clock daemon would), so only the owner and bob hold it.
    for d in [&owner, &bob] {
        assert_eq!(row(d, gid, b).nick.as_deref(), Some("Edge"), "sender and receivers agree");
    }
    assert_eq!(row(&carol, gid, b).nick, None, "nothing from the owner reached carol");
    // A crafted over-bound assertion through the sender's own path is refused the same way.
    let far = sign_name_assertion(
        &bob.wallet,
        gid,
        b,
        NameKind::SelfName,
        Some("Forever"),
        wall_ms() + NAME_MAX_FUTURE_MS + 60_000,
    )
    .expect("signature");
    assert!(bob.send_name(gid, &far).is_err());
    assert_eq!(row(&bob, gid, b).name, None, "nothing applied on the sender");
}
