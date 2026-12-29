// comms-member-daemon — WsRelay integration test. A REAL relay WS server + a daemon connecting
// over ws://, proving the networked transport (login + publish_kp + register_group over WS).

use super::*;
use crate::MemberDaemon;
use comms_core::identity::EthWallet;
use comms_relay::ws::RelayServer;

#[test]
fn ws_daemon_connects_and_creates_a_group() {
    let owner_w = EthWallet::generate();
    let owner_addr = owner_w.address();

    // Spawn the relay's WS server on a dedicated runtime/thread (ephemeral port). Kept separate
    // from WsRelay's own runtime so the two block_on contexts never nest.
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("server rt");
        rt.block_on(async move {
            let service = DeliveryService::new("relay.test", owner_addr, 0).expect("service");
            let server = RelayServer::new(service);
            let (addr, handle) = server.bind("127.0.0.1:0").await.expect("bind");
            addr_tx.send(addr).expect("send addr");
            let _ = handle.await; // serve until the process exits
        });
    });
    let addr = addr_rx.recv().expect("relay bound");
    let url = format!("ws://{addr}");

    // The daemon connects over WS and comes up (SIWE login + key-package publish over WS), then
    // creates a group (register_group over WS). The relay verifies SIWE against its REAL clock, so
    // the daemon must seed a real wall-clock timestamp (the binary does the same).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .expect("clock");
    let ws = WsRelay::connect_insecure(&url).expect("ws connect");
    let mut daemon =
        MemberDaemon::new_with_relay(owner_w, Box::new(ws), "relay.test", now).expect("daemon/WS");
    let gid = daemon.create_group("deals").expect("create over WS");
    assert_eq!(daemon.list_groups().len(), 1);
    assert_eq!(daemon.list_groups()[0].0, gid);
}

// The real cross-node round-trip: TWO daemons, ONE shared relay, over ws://. The owner creates a
// group and adds a joiner (a second node); the joiner fetches its welcome/tree over WS and joins;
// then encrypted messages flow BOTH ways and each side decrypts the other's. If the WS transport,
// the JOIN, or the MLS were wrong, the plaintext would not come back.
#[test]
fn two_daemons_over_one_relay_exchange_encrypted_messages() {
    let owner_w = EthWallet::generate();
    let owner_addr = owner_w.address();
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("server rt");
        rt.block_on(async move {
            let service = DeliveryService::new("relay.test", owner_addr, 0).expect("service");
            let server = RelayServer::new(service);
            let (addr, handle) = server.bind("127.0.0.1:0").await.expect("bind");
            addr_tx.send(addr).expect("send addr");
            let _ = handle.await;
        });
    });
    let addr = addr_rx.recv().expect("relay bound");
    let url = format!("ws://{addr}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .expect("clock");

    // Owner (node 1) creates the group over the shared relay.
    let owner_ws = WsRelay::connect_insecure(&url).expect("owner ws");
    let mut owner =
        MemberDaemon::new_with_relay(owner_w, Box::new(owner_ws), "relay.test", now).expect("owner");
    let gid = owner.create_group("deals").expect("create");

    // Joiner (node 2) comes up on the SAME relay (its startup publishes its key package).
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let bob_ws = WsRelay::connect_insecure(&url).expect("bob ws");
    let mut bob =
        MemberDaemon::new_with_relay(bob_w, Box::new(bob_ws), "relay.test", now).expect("bob");

    // Owner adds bob → the relay delivers bob's Welcome to bob's mailbox.
    owner.add_member(gid, bob_addr).expect("add bob");

    // Bob joins from the relay (welcome + tree over WS). Retry until the pushed welcome arrives.
    let mut joined = false;
    for _ in 0..60 {
        if bob.join_group(gid, "deals").is_ok() {
            joined = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(joined, "bob should join once his welcome is delivered");

    // Owner -> bob (encrypted; bob decrypts).
    owner.send(gid, "hello bob").expect("owner send");
    let mut got_owner_msg = false;
    for _ in 0..40 {
        if bob.poll_messages(gid).unwrap().iter().any(|m| m.body == "hello bob") {
            got_owner_msg = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(got_owner_msg, "bob must decrypt the owner's message");

    // Bob -> owner (encrypted; owner decrypts).
    bob.send(gid, "hi owner").expect("bob send");
    let mut got_bob_msg = false;
    for _ in 0..40 {
        if owner.poll_messages(gid).unwrap().iter().any(|m| m.body == "hi owner") {
            got_bob_msg = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(got_bob_msg, "owner must decrypt bob's message");
}

// INVITE-S2 end-to-end: token-authorized SELF-ADMIT with the owner offline after mint. The owner
// creates a group and mints ONE invite (export_group_info → publish). A SECOND daemon (fresh
// identity the owner never added) redeems the token, self-admits by MLS external commit, and then
// encrypted messages flow BOTH ways — WITHOUT the owner ever calling add_member. The owner only
// polls (passive receive) to merge the incoming external commit. If the external-commit path, the
// token gate, or the MLS were wrong, the plaintext would not come back.
#[test]
fn two_daemons_self_admit_via_invite_no_owner_add() {
    let owner_w = EthWallet::generate();
    let owner_addr = owner_w.address();
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("server rt");
        rt.block_on(async move {
            let service = DeliveryService::new("relay.test", owner_addr, 0).expect("service");
            let server = RelayServer::new(service);
            let (addr, handle) = server.bind("127.0.0.1:0").await.expect("bind");
            addr_tx.send(addr).expect("send addr");
            let _ = handle.await;
        });
    });
    let addr = addr_rx.recv().expect("relay bound");
    let url = format!("ws://{addr}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .expect("clock");

    // Owner creates the group and mints ONE invite, then does NOTHING else to admit anyone.
    let owner_ws = WsRelay::connect_insecure(&url).expect("owner ws");
    let mut owner =
        MemberDaemon::new_with_relay(owner_w, Box::new(owner_ws), "relay.test", now).expect("owner");
    let gid = owner.create_group("deals").expect("create");

    let token = b"self-admit-token-xyz".to_vec();
    let token_hash = *blake3::hash(&token).as_bytes();
    owner
        .publish_invite(gid, token_hash, now + 600_000)
        .expect("owner mints an invite");

    // A fresh, never-added invitee comes up on the SAME relay and SELF-ADMITS with the token.
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let bob_ws = WsRelay::connect_insecure(&url).expect("bob ws");
    let mut bob =
        MemberDaemon::new_with_relay(bob_w, Box::new(bob_ws), "relay.test", now).expect("bob");
    bob.redeem_invite(gid, token.clone(), "deals")
        .expect("bob self-admits by external commit");

    // The owner merely POLLS (passive) until it has merged bob's external commit — no add_member.
    let mut owner_saw_bob = false;
    for _ in 0..60 {
        let _ = owner.poll_messages(gid).expect("owner poll");
        if owner
            .roster(gid)
            .unwrap()
            .iter()
            .any(|(w, _r)| *w == bob_addr)
        {
            owner_saw_bob = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        owner_saw_bob,
        "owner must merge the self-admit commit and see bob in the roster (no add_member)"
    );

    // Owner -> bob (encrypted at the shared post-commit epoch; bob decrypts).
    owner.send(gid, "welcome, self-admitted bob").expect("owner send");
    let mut got_owner_msg = false;
    for _ in 0..40 {
        if bob
            .poll_messages(gid)
            .unwrap()
            .iter()
            .any(|m| m.body == "welcome, self-admitted bob")
        {
            got_owner_msg = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(got_owner_msg, "bob must decrypt the owner's message after self-admit");

    // Bob -> owner (encrypted; owner decrypts). Full bidirectional proof.
    bob.send(gid, "thanks for the invite").expect("bob send");
    let mut got_bob_msg = false;
    for _ in 0..40 {
        if owner
            .poll_messages(gid)
            .unwrap()
            .iter()
            .any(|m| m.body == "thanks for the invite")
        {
            got_bob_msg = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(got_bob_msg, "owner must decrypt the self-admitted member's message");
}

// ---------------------------------------------------------------------------------------------
// Headless member (ops bot) paths — `comms-send` relies on these.
// ---------------------------------------------------------------------------------------------

/// Spawn a real relay WS server (ephemeral port) and return its `ws://` URL.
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

/// Poll `d` on `gid` until a message with `body` arrives (or give up).
fn await_body(d: &mut MemberDaemon, gid: GroupId, body: &str) -> bool {
    for _ in 0..60 {
        if let Ok(msgs) = d.poll_messages(gid) {
            if msgs.iter().any(|m| m.body == body) {
                return true;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

// The add-by-address path for a member that is never told the group id: the owner adds the bot
// by address, the bot calls `join_pending` and is in — then its alert decrypts on the owner side.
#[test]
fn a_headless_member_added_by_address_joins_pending_and_posts() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("ops").expect("create");

    let bot_w = EthWallet::generate();
    let bot_addr = bot_w.address();
    let mut bot = ws_member(&url, bot_w);
    // Not invited yet: nothing to join, and no group.
    assert!(bot.join_pending().expect("nothing pending").is_empty());
    assert!(bot.list_groups().is_empty());

    owner.add_member(gid, bot_addr).expect("owner adds the bot by address");

    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bot.join_pending().expect("join pending");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![gid], "the bot joins exactly the group it was added to");
    assert_eq!(bot.list_groups().len(), 1);

    bot.send(gid, "[CRIT] rpc-1 disk 93%").expect("bot send");
    assert!(
        await_body(&mut owner, gid, "[CRIT] rpc-1 disk 93%"),
        "the owner must decrypt the bot's alert"
    );
}

// Red→green for the drained-mailbox bug: `fetch` DRAINS the relay session, so polling group B
// used to throw away group A's traffic. Bob is in TWO groups (A by address, B by invite); a
// message in A must survive a poll of B.
#[test]
fn polling_one_group_does_not_drop_another_groups_messages() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let ga = owner.create_group("a").expect("ga");
    let gb = owner.create_group("b").expect("gb");

    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let mut bob = ws_member(&url, bob_w);

    // A: by address (uses bob's startup KeyPackage).
    owner.add_member(ga, bob_addr).expect("add to a");
    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bob.join_pending().expect("join");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![ga]);

    // B: by invite (self-admit; carries its own fresh KeyPackage). Owner merges the commit.
    let token = b"two-groups-token".to_vec();
    owner
        .publish_invite(gb, *blake3::hash(&token).as_bytes(), wall_ms() + 600_000)
        .expect("mint");
    bob.redeem_invite(gb, token, "b").expect("redeem b");
    for _ in 0..40 {
        let _ = owner.poll_messages(gb);
        if owner.roster(gb).map(|r| r.len()).unwrap_or(0) == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    owner.send(ga, "for group a").expect("send a");
    // Let the relay push it into bob's session, then poll the OTHER group first.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let in_b = bob.poll_messages(gb).expect("poll b");
    assert!(in_b.iter().all(|m| m.body != "for group a"));
    assert!(
        await_body(&mut bob, ga, "for group a"),
        "group a's message must survive a poll of group b"
    );
}

// The invite-link path with a link EXACTLY as citrate-core mints it (base64url token, owner
// publishes BLAKE3 of the token string's bytes), parsed by `comms-send`'s link parser and redeemed
// through the IPC dispatcher. Proves the token encoding end to end against a real relay.
#[test]
fn a_core_minted_invite_link_redeems_through_the_ipc() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("ops").expect("create");
    let token = "Zm9vYmFyLWNvcmUtbWludGVkLXRva2VuLTAxMjM0NTY3"; // base64url, like random_state() gitleaks:allow (test fixture)
    owner
        .publish_invite(gid, *blake3::hash(token.as_bytes()).as_bytes(), wall_ms() + 600_000)
        .expect("mint");
    let link = format!("citrate://invite?g={}&t={token}&k=02aa", hex::encode(gid.0));

    let mut bot = ws_member(&url, EthWallet::generate());
    let inv = crate::client::parse_invite_link(&link).expect("link");
    let resp = crate::ipc::handle_request(
        &mut bot,
        serde_json::from_value(serde_json::json!({
            "op": "redeemInvite", "group": inv.group, "token": inv.token_hex, "name": "ops"
        }))
        .expect("request"),
    );
    assert_eq!(resp, crate::ipc::Response::Ok);

    // The owner merges the external commit, then reads the bot's alert.
    for _ in 0..40 {
        let _ = owner.poll_messages(gid);
        if owner.roster(gid).map(|r| r.len()).unwrap_or(0) == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    bot.send(gid, "[RECOVERED] chain tip advancing").expect("bot send");
    assert!(await_body(&mut owner, gid, "[RECOVERED] chain tip advancing"));
}

// Revoking through the IPC with `report_used` against a real relay: a redeemed invite comes back
// as "invite already used" (the app refuses a claim approval on it); an unused invite closes; a
// request without the field (an older app) keeps the original acknowledgement.
#[test]
fn ipc_revoke_reports_an_already_redeemed_invite() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("ops").expect("create");
    let used = b"fxsec-used-token-0001".to_vec();
    let unused = b"fxsec-unused-token-0002".to_vec();
    for t in [&used, &unused] {
        owner
            .publish_invite(gid, *blake3::hash(t).as_bytes(), wall_ms() + 600_000)
            .expect("mint");
    }
    let mut bob = ws_member(&url, EthWallet::generate());
    bob.redeem_invite(gid, used.clone(), "ops")
        .expect("bob redeems the first invite");

    let revoke = |d: &mut MemberDaemon, token: &[u8], report: Option<bool>| {
        let mut req = serde_json::json!({
            "op": "revokeInvite",
            "token_hash": hex::encode(blake3::hash(token).as_bytes()),
        });
        if let Some(r) = report {
            req["report_used"] = serde_json::Value::Bool(r);
        }
        crate::ipc::handle_request(d, serde_json::from_value(req).expect("request"))
    };

    match revoke(&mut owner, &used, Some(true)) {
        crate::ipc::Response::Error { message } => assert!(
            message.contains(comms_wire::frames::INVITE_ALREADY_USED),
            "unexpected message: {message}"
        ),
        other => panic!("a redeemed invite must not revoke as OK when asked: {other:?}"),
    }
    // An older app (no field) gets the original answer.
    assert_eq!(revoke(&mut owner, &used, None), crate::ipc::Response::Ok);
    // An unused invite closes, and can no longer be redeemed.
    assert_eq!(
        revoke(&mut owner, &unused, Some(true)),
        crate::ipc::Response::Ok
    );
    let mut carol = ws_member(&url, EthWallet::generate());
    assert!(
        carol.redeem_invite(gid, unused, "ops").is_err(),
        "a closed invite can't be redeemed"
    );
}

// ── GC-1 / comms#3 close: a persistent member restarted mid-conversation ──

fn ws_persistent(url: &str, seed: &[u8; 32], dir: &std::path::Path) -> MemberDaemon {
    let w = EthWallet::from_secret_key(seed).expect("wallet from seed");
    let ws = WsRelay::connect_insecure(url).expect("ws connect");
    MemberDaemon::new_with_relay_persistent(
        w,
        Box::new(ws),
        "relay.test",
        wall_ms(),
        dir.to_path_buf(),
        seed,
    )
    .expect("persistent daemon")
}

// The acceptance for comms#3 beyond "list_groups survives": after a full restart the restored MLS
// state is USABLE in both directions over the same relay. If the epoch secrets, the sender ratchet
// or the leaf were restored wrongly, one of the two plaintexts would not come back.
#[test]
fn a_restarted_persistent_member_keeps_talking_in_both_directions() {
    let owner_w = EthWallet::generate();
    let seed = owner_w.secret_bytes();
    let url = spawn_ws_relay(owner_w.address());
    let tmp = tempfile::tempdir().expect("tmp");
    let state = tmp.path().join("state");

    let mut owner = ws_persistent(&url, &seed, &state);
    let gid = owner.create_group("deals").expect("create");
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let mut bob = ws_member(&url, bob_w);
    owner.add_member(gid, bob_addr).expect("add bob");
    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bob.join_pending().expect("join");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![gid]);
    owner.send(gid, "before restart").expect("send 1");
    assert!(await_body(&mut bob, gid, "before restart"));
    bob.send(gid, "ack 1").expect("bob send 1");
    assert!(await_body(&mut owner, gid, "ack 1"));

    drop(owner); // full shutdown: process gone, socket closed
    let mut owner = ws_persistent(&url, &seed, &state);
    assert_eq!(owner.list_groups().len(), 1);

    owner.send(gid, "after restart").expect("send 2");
    assert!(
        await_body(&mut bob, gid, "after restart"),
        "the peer must decrypt what the restored member sends"
    );
    bob.send(gid, "welcome back").expect("bob send 2");
    assert!(
        await_body(&mut owner, gid, "welcome back"),
        "the restored member must decrypt what the peer sends"
    );
}

// Red→green: `fetch` drains the relay, so mail for group A that a poll of group B fetched lives
// only in the daemon's inbox. It must survive a daemon restart, or it is lost for good (the relay
// already handed it over).
#[test]
fn mail_fetched_for_another_group_survives_a_daemon_restart() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let ga = owner.create_group("a").expect("ga");
    let gb = owner.create_group("b").expect("gb");

    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let seed = bob_w.secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let state = tmp.path().join("state");
    let mut bob = ws_persistent(&url, &seed, &state);

    owner.add_member(ga, bob_addr).expect("add to a");
    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bob.join_pending().expect("join a");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![ga]);
    let token = b"restart-two-groups".to_vec();
    owner
        .publish_invite(gb, *blake3::hash(&token).as_bytes(), wall_ms() + 600_000)
        .expect("mint");
    bob.redeem_invite(gb, token, "b").expect("redeem b");
    for _ in 0..40 {
        let _ = owner.poll_messages(gb);
        if owner.roster(gb).map(|r| r.len()).unwrap_or(0) == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    owner.send(ga, "for group a").expect("send a");
    std::thread::sleep(std::time::Duration::from_millis(300));
    // Polling B fetches A's message from the relay and keeps it in the inbox.
    let in_b = bob.poll_messages(gb).expect("poll b");
    assert!(in_b.iter().all(|m| m.body != "for group a"));

    drop(bob); // restart before group A is polled
    let mut bob = ws_persistent(&url, &seed, &state);
    assert!(
        await_body(&mut bob, ga, "for group a"),
        "group a's fetched message must survive the daemon restart"
    );
}

// ── GC-2: signed role grants, chained from the owner in the group context ──

use comms_core::rbac;
use comms_proto::Role;

/// Owner + bob + carol in one group over a real WS relay, everyone joined and caught up.
fn trio() -> (MemberDaemon, MemberDaemon, MemberDaemon, GroupId) {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let bob_w = EthWallet::generate();
    let carol_w = EthWallet::generate();
    let (bob_a, carol_a) = (bob_w.address(), carol_w.address());
    let mut bob = ws_member(&url, bob_w);
    let mut carol = ws_member(&url, carol_w);
    owner.add_member(gid, bob_a).expect("add bob");
    join_until(&mut bob, gid);
    owner.add_member(gid, carol_a).expect("add carol");
    join_until(&mut carol, gid);
    // Bob merges the commit that added carol.
    settle(&mut [&mut bob, &mut carol], gid);
    (owner, bob, carol, gid)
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

/// Poll each daemon a few times so pending commits and grants are applied.
fn settle(ds: &mut [&mut MemberDaemon], gid: GroupId) {
    for _ in 0..6 {
        for d in ds.iter_mut() {
            let _ = d.poll_messages(gid);
        }
        std::thread::sleep(std::time::Duration::from_millis(60));
    }
}

fn role_of(d: &MemberDaemon, gid: GroupId, who: WalletAddress) -> Option<Role> {
    d.roster(gid).ok()?.into_iter().find(|(w, _)| *w == who).map(|(_, r)| r)
}

#[test]
fn every_member_sees_the_owner_from_the_group_context() {
    let (owner, bob, carol, gid) = trio();
    let o = owner.owner();
    assert_eq!(owner.group_owner(gid), Some(o));
    assert_eq!(bob.group_owner(gid), Some(o));
    assert_eq!(carol.group_owner(gid), Some(o));
}

#[test]
fn an_owner_grant_is_verified_and_applied_by_every_member() {
    let (mut owner, mut bob, mut carol, gid) = trio();
    let b = bob.owner();
    owner.grant_role(gid, b, Role::Admin, None).expect("owner grants admin");
    assert_eq!(role_of(&owner, gid, b), Some(Role::Admin));
    settle(&mut [&mut bob, &mut carol], gid);
    assert_eq!(role_of(&bob, gid, b), Some(Role::Admin), "bob sees himself as admin");
    assert_eq!(role_of(&carol, gid, b), Some(Role::Admin), "carol sees bob as admin");
    // The grant is not shown as a chat message.
    owner.send(gid, "plain text still flows").expect("send");
    assert!(await_body(&mut carol, gid, "plain text still flows"));

    // The chain: an admin may grant member-level roles, not admin.
    let c = carol.owner();
    bob.grant_role(gid, c, Role::Guest, None).expect("admin grants guest");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(role_of(&owner, gid, c), Some(Role::Guest));
    assert_eq!(role_of(&carol, gid, c), Some(Role::Guest));
    let err = bob.grant_role(gid, c, Role::Admin, None).expect_err("anti-escalation");
    assert!(err.to_string().contains("only the owner grants Admin"), "{err}");
}

#[test]
fn forged_role_grant_rejected() {
    // Bob is a plain member. He signs a grant making himself admin and sends it as an
    // ordinary group message, bypassing his own daemon's check.
    let (mut owner, mut bob, mut carol, gid) = trio();
    let b = bob.owner();
    let forged = crate::grants::encode_grant_message(
        &rbac::sign_role_assertion(&bob.wallet, Role::Owner, b, Role::Admin, Some(gid), None)
            .expect("bob can produce a signature"),
    );
    bob.send(gid, &forged).expect("send the forged grant");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(role_of(&owner, gid, b), Some(Role::Member), "owner keeps bob as member");
    assert_eq!(role_of(&carol, gid, b), Some(Role::Member), "carol keeps bob as member");
    assert!(
        owner.grant_rejections().iter().any(|r| r.contains("role grant from non-admin")),
        "{:?}",
        owner.grant_rejections()
    );
}

#[test]
fn a_grant_relayed_by_someone_other_than_its_issuer_is_refused() {
    // The owner's genuine grant, re-sent by bob, must not be applied: a grant is accepted
    // only from its issuer's own MLS credential.
    let (owner, mut bob, mut carol, gid) = trio();
    let c = carol.owner();
    let genuine = rbac::sign_role_assertion(&owner.wallet, Role::Owner, c, Role::Admin, Some(gid), None)
        .expect("owner signature");
    bob.send(gid, &crate::grants::encode_grant_message(&genuine)).expect("relay it");
    settle(&mut [&mut carol], gid);
    assert_eq!(role_of(&carol, gid, c), Some(Role::Member));
    assert!(carol.grant_rejections().iter().any(|r| r.contains("not sent by its issuer")));
}

#[test]
fn ownership_transfers_by_the_owner_only() {
    let (mut owner, mut bob, mut carol, gid) = trio();
    let (o, b) = (owner.owner(), bob.owner());
    let err = bob.transfer_ownership(gid, b).expect_err("a member cannot take the group");
    assert!(err.to_string().contains("owner"), "{err}");
    owner.transfer_ownership(gid, b).expect("owner hands over");
    settle(&mut [&mut bob, &mut carol], gid);
    for d in [&owner, &bob, &carol] {
        assert_eq!(d.group_owner(gid), Some(b), "everyone follows the transfer");
    }
    assert_eq!(role_of(&carol, gid, b), Some(Role::Owner));
    assert_eq!(role_of(&carol, gid, o), Some(Role::Admin), "the old owner stays as admin");
    // The new owner's grants are now the anchor.
    let c = carol.owner();
    bob.grant_role(gid, c, Role::Admin, None).expect("new owner grants admin");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(role_of(&owner, gid, c), Some(Role::Admin));
}

#[test]
fn only_the_owner_can_make_an_admin_even_through_a_crafted_grant() {
    // #49 review P2: Admin gates money-adjacent surfaces (group FL offers), so an Admin grant
    // must come from the owner. Bob is an admin; he signs an Admin grant for carol claiming the
    // Owner role to his own signer, bypassing his daemon's check. Receivers refuse it.
    let (mut owner, mut bob, mut carol, gid) = trio();
    let (b, c) = (bob.owner(), carol.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("owner makes bob admin");
    settle(&mut [&mut bob, &mut carol], gid);
    assert_eq!(role_of(&carol, gid, b), Some(Role::Admin));
    let crafted =
        rbac::sign_role_assertion(&bob.wallet, Role::Owner, c, Role::Admin, Some(gid), None)
            .expect("bob can produce the signature");
    bob.send(gid, &crate::grants::encode_grant_message(&crafted))
        .expect("send it");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(role_of(&owner, gid, c), Some(Role::Member));
    assert_eq!(role_of(&carol, gid, c), Some(Role::Member));
    assert!(
        owner
            .grant_rejections()
            .iter()
            .any(|r| r.contains("only the owner grants Admin")),
        "{:?}",
        owner.grant_rejections()
    );
}

#[test]
fn only_the_owner_can_demote_an_admin() {
    // comms #51 item 3 (lead decision): returning an Admin to a lower role is owner-only, the
    // same as granting Admin, because Admin gates money-adjacent surfaces (group FL offers).
    let (mut owner, mut bob, mut carol, gid) = trio();
    let (b, c) = (bob.owner(), carol.owner());
    owner.grant_role(gid, b, Role::Admin, None).expect("bob admin");
    owner.grant_role(gid, c, Role::Admin, None).expect("carol admin");
    settle(&mut [&mut bob, &mut carol], gid);
    assert_eq!(role_of(&bob, gid, c), Some(Role::Admin));

    // Locally: bob (an admin) cannot demote carol (an admin).
    let err = bob.grant_role(gid, c, Role::Member, None).expect_err("refused locally");
    assert!(err.to_string().contains("only the owner demotes an Admin"), "{err}");

    // On receipt: bob crafts the demotion anyway; every member refuses it.
    let crafted =
        rbac::sign_role_assertion(&bob.wallet, Role::Admin, c, Role::Member, Some(gid), None)
            .expect("an admin may sign a member-level grant");
    bob.send(gid, &crate::grants::encode_grant_message(&crafted))
        .expect("send it");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(role_of(&owner, gid, c), Some(Role::Admin), "owner keeps carol as admin");
    assert_eq!(role_of(&carol, gid, c), Some(Role::Admin), "carol keeps herself as admin");
    assert!(
        owner
            .grant_rejections()
            .iter()
            .any(|r| r.contains("only the owner demotes an Admin")),
        "{:?}",
        owner.grant_rejections()
    );

    // The owner can.
    owner.grant_role(gid, c, Role::Member, None).expect("owner demotes");
    settle(&mut [&mut bob, &mut carol], gid);
    assert_eq!(role_of(&bob, gid, c), Some(Role::Member));
    assert_eq!(role_of(&carol, gid, c), Some(Role::Member));
}


// ── comms #51 item 1: a resent envelope is dropped, not decrypted twice ──

/// Wraps a relay and hands every fetched batch out a second time on the next fetch.
struct ResendRelay {
    inner: Box<dyn Relay>,
    last: Vec<Envelope>,
    resend: bool,
}

impl Relay for ResendRelay {
    fn issue_challenge(&mut self, now: u64) -> Result<String, String> {
        self.inner.issue_challenge(now)
    }
    fn authenticate(
        &mut self,
        msg: &comms_core::identity::SiweMessage,
        sig: &[u8; 65],
        now: u64,
    ) -> Result<(), String> {
        self.inner.authenticate(msg, sig, now)
    }
    fn publish_key_package(
        &mut self,
        pubn: comms_proto::KeyPackagePublication,
        now: u64,
    ) -> Result<(), String> {
        self.inner.publish_key_package(pubn, now)
    }
    fn take_key_package(
        &mut self,
        wallet: &WalletAddress,
    ) -> Result<Option<comms_proto::KeyPackagePublication>, String> {
        self.inner.take_key_package(wallet)
    }
    fn submit_claim(
        &mut self,
        submitter: WalletAddress,
        submission: comms_proto::ClaimSubmission,
    ) -> Result<(), String> {
        self.inner.submit_claim(submitter, submission)
    }
    fn poll_claims(
        &mut self,
        poller: WalletAddress,
        token_hash: [u8; 32],
    ) -> Result<Vec<comms_proto::ClaimSubmission>, String> {
        self.inner.poll_claims(poller, token_hash)
    }
    fn register_group(&mut self, gid: GroupId, owner: WalletAddress, now: u64) -> Result<(), String> {
        self.inner.register_group(gid, owner, now)
    }
    fn submit_as(&mut self, sender: WalletAddress, env: Envelope, now: u64) -> Result<u64, String> {
        self.inner.submit_as(sender, env, now)
    }
    fn onboard(
        &mut self,
        gid: GroupId,
        admin: WalletAddress,
        joiner: WalletAddress,
        welcome: Envelope,
        ratchet_tree: Vec<u8>,
        now: u64,
    ) -> Result<(), String> {
        self.inner.onboard(gid, admin, joiner, welcome, ratchet_tree, now)
    }
    fn fetch(&mut self, wallet: &WalletAddress) -> Vec<Envelope> {
        // The relay sends the last batch again, as it does when the daemon persisted it but the
        // ack was lost (or the socket dropped before the ack).
        let fresh = self.inner.fetch(wallet);
        let mut out = std::mem::take(&mut self.last);
        out.extend(fresh.iter().cloned());
        self.last = if self.resend { fresh } else { Vec::new() };
        out
    }
    fn ack_delivered(&mut self) -> Result<(), String> {
        self.inner.ack_delivered()
    }
    fn publish_invite(
        &mut self,
        inviter: WalletAddress,
        gid: GroupId,
        token_hash: [u8; 32],
        group_info: Vec<u8>,
        expires_at: u64,
    ) -> Result<(), String> {
        self.inner.publish_invite(inviter, gid, token_hash, group_info, expires_at)
    }
    fn revoke_invite(
        &mut self,
        caller: WalletAddress,
        token_hash: [u8; 32],
        report_used: bool,
    ) -> Result<(), String> {
        self.inner.revoke_invite(caller, token_hash, report_used)
    }
    fn redeem_invite(
        &mut self,
        joiner: WalletAddress,
        gid: GroupId,
        token: Vec<u8>,
        key_package: Vec<u8>,
        now: u64,
    ) -> Result<(Vec<u8>, u64), String> {
        self.inner.redeem_invite(joiner, gid, token, key_package, now)
    }
    fn ratchet_tree(&mut self, gid: GroupId) -> Result<Option<Vec<u8>>, String> {
        self.inner.ratchet_tree(gid)
    }
    fn group_members(&mut self, gid: GroupId) -> Result<Option<Vec<WalletAddress>>, String> {
        self.inner.group_members(gid)
    }
    fn offboard(
        &mut self,
        gid: GroupId,
        admin: WalletAddress,
        removed: WalletAddress,
        remove_commit: Envelope,
        ratchet_tree: Vec<u8>,
        now: u64,
    ) -> Result<u64, String> {
        self.inner.offboard(gid, admin, removed, remove_commit, ratchet_tree, now)
    }
}

#[test]
fn a_resent_envelope_is_dropped_once_consumed() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("dup").expect("create");
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let relay = ResendRelay {
        inner: Box::new(WsRelay::connect_insecure(&url).expect("ws")),
        last: Vec::new(),
        resend: true,
    };
    let mut bob = MemberDaemon::new_with_relay(bob_w, Box::new(relay), "relay.test", wall_ms())
        .expect("bob");
    owner.add_member(gid, bob_addr).expect("add bob");
    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bob.join_pending().expect("join");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![gid]);

    owner.send(gid, "once").expect("send");
    let mut seen = Vec::new();
    for _ in 0..20 {
        let msgs = bob.poll_messages(gid).expect("a resend never fails the poll");
        seen.extend(msgs.into_iter().map(|m| m.body));
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(seen, vec!["once".to_string()], "delivered exactly once");
    let drops = bob.delivery_drops();
    assert!(drops.copies > 0, "the resent copy is counted as a copy: {drops:?}");
    assert_eq!(drops.unreadable, 0, "nothing was unreadable: {drops:?}");
    owner.send(gid, "twice").expect("send 2");
    assert!(await_body(&mut bob, gid, "twice"), "later mail still flows");
}


/// Hands envelopes through, but after `shift` is set reports every `group_seq` lowered by that
/// much, as a relay whose log was reset or moved would number new mail from a lower start.
struct SeqResetRelay {
    inner: Box<dyn Relay>,
    shift: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Relay for SeqResetRelay {
    fn issue_challenge(&mut self, now: u64) -> Result<String, String> {
        self.inner.issue_challenge(now)
    }
    fn authenticate(
        &mut self,
        msg: &comms_core::identity::SiweMessage,
        sig: &[u8; 65],
        now: u64,
    ) -> Result<(), String> {
        self.inner.authenticate(msg, sig, now)
    }
    fn publish_key_package(
        &mut self,
        pubn: comms_proto::KeyPackagePublication,
        now: u64,
    ) -> Result<(), String> {
        self.inner.publish_key_package(pubn, now)
    }
    fn take_key_package(
        &mut self,
        wallet: &WalletAddress,
    ) -> Result<Option<comms_proto::KeyPackagePublication>, String> {
        self.inner.take_key_package(wallet)
    }
    fn submit_claim(
        &mut self,
        submitter: WalletAddress,
        submission: comms_proto::ClaimSubmission,
    ) -> Result<(), String> {
        self.inner.submit_claim(submitter, submission)
    }
    fn poll_claims(
        &mut self,
        poller: WalletAddress,
        token_hash: [u8; 32],
    ) -> Result<Vec<comms_proto::ClaimSubmission>, String> {
        self.inner.poll_claims(poller, token_hash)
    }
    fn register_group(&mut self, gid: GroupId, owner: WalletAddress, now: u64) -> Result<(), String> {
        self.inner.register_group(gid, owner, now)
    }
    fn submit_as(&mut self, sender: WalletAddress, env: Envelope, now: u64) -> Result<u64, String> {
        self.inner.submit_as(sender, env, now)
    }
    fn onboard(
        &mut self,
        gid: GroupId,
        admin: WalletAddress,
        joiner: WalletAddress,
        welcome: Envelope,
        ratchet_tree: Vec<u8>,
        now: u64,
    ) -> Result<(), String> {
        self.inner.onboard(gid, admin, joiner, welcome, ratchet_tree, now)
    }
    fn fetch(&mut self, wallet: &WalletAddress) -> Vec<Envelope> {
        let d = self.shift.load(std::sync::atomic::Ordering::SeqCst);
        self.inner
            .fetch(wallet)
            .into_iter()
            .map(|mut e| {
                e.group_seq = e.group_seq.map(|q| q.saturating_sub(d));
                e
            })
            .collect()
    }
    fn ack_delivered(&mut self) -> Result<(), String> {
        self.inner.ack_delivered()
    }
    fn publish_invite(
        &mut self,
        inviter: WalletAddress,
        gid: GroupId,
        token_hash: [u8; 32],
        group_info: Vec<u8>,
        expires_at: u64,
    ) -> Result<(), String> {
        self.inner.publish_invite(inviter, gid, token_hash, group_info, expires_at)
    }
    fn revoke_invite(
        &mut self,
        caller: WalletAddress,
        token_hash: [u8; 32],
        report_used: bool,
    ) -> Result<(), String> {
        self.inner.revoke_invite(caller, token_hash, report_used)
    }
    fn redeem_invite(
        &mut self,
        joiner: WalletAddress,
        gid: GroupId,
        token: Vec<u8>,
        key_package: Vec<u8>,
        now: u64,
    ) -> Result<(Vec<u8>, u64), String> {
        self.inner.redeem_invite(joiner, gid, token, key_package, now)
    }
    fn ratchet_tree(&mut self, gid: GroupId) -> Result<Option<Vec<u8>>, String> {
        self.inner.ratchet_tree(gid)
    }
    fn group_members(&mut self, gid: GroupId) -> Result<Option<Vec<WalletAddress>>, String> {
        self.inner.group_members(gid)
    }
    fn offboard(
        &mut self,
        gid: GroupId,
        admin: WalletAddress,
        removed: WalletAddress,
        remove_commit: Envelope,
        ratchet_tree: Vec<u8>,
        now: u64,
    ) -> Result<u64, String> {
        self.inner.offboard(gid, admin, removed, remove_commit, ratchet_tree, now)
    }
}

#[test]
fn new_mail_numbered_below_the_mark_after_a_relay_reset_is_still_delivered() {
    // #55 review P2: a pure high-water mark would drop (and ack) real mail if the relay's
    // numbering goes backwards (a store reset or a relay move). Only an exact copy (same seq and
    // same ciphertext) may be dropped.
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("reset").expect("create");
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let shift = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let relay = SeqResetRelay {
        inner: Box::new(WsRelay::connect_insecure(&url).expect("ws")),
        shift: shift.clone(),
    };
    let mut bob = MemberDaemon::new_with_relay(bob_w, Box::new(relay), "relay.test", wall_ms())
        .expect("bob");
    owner.add_member(gid, bob_addr).expect("add bob");
    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bob.join_pending().expect("join");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![gid]);
    for body in ["a", "b", "c"] {
        owner.send(gid, body).expect("send");
        assert!(await_body(&mut bob, gid, body), "{body}");
    }
    // From now on the relay numbers mail 3 lower: the next message reuses an old number.
    shift.store(3, std::sync::atomic::Ordering::SeqCst);
    owner.send(gid, "after the reset").expect("send");
    assert!(
        await_body(&mut bob, gid, "after the reset"),
        "new mail under an old number is delivered, not dropped as a copy"
    );
}

// ---------------------------------------------------------------------------------------------
// Relay link resilience: liveness without challenges, keepalive, background redial + sign-in,
// growing full-jitter backoff, status that never waits, a timed-out link never reused.
// ---------------------------------------------------------------------------------------------

use std::time::{Duration, Instant};

/// Short timings so the resilience tests run in about a second.
fn fast() -> WsTiming {
    WsTiming {
        keepalive: Duration::from_secs(20),
        reconnect_min: Duration::from_millis(20),
        reconnect_max: Duration::from_millis(640),
        connect_timeout: Duration::from_secs(1),
        op_timeout: Duration::from_secs(1),
        supervise_tick: Duration::from_millis(5),
    }
}

fn ws_member_with(url: &str, w: EthWallet, timing: WsTiming) -> MemberDaemon {
    let ws = WsRelay::connect_insecure_with(url, timing).expect("ws connect");
    MemberDaemon::new_with_relay(w, Box::new(ws), "relay.test", wall_ms()).expect("daemon")
}

/// A relay on `bind` (e.g. `127.0.0.1:0`) for SIWE `domain` that can be killed: sending on the
/// returned channel shuts its runtime down, which closes every socket it holds (what a relay
/// restart looks like to a client).
fn spawn_killable_relay(
    trust_anchor: WalletAddress,
    bind: &str,
    domain: &str,
) -> (std::net::SocketAddr, std::sync::mpsc::Sender<()>) {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (kill_tx, kill_rx) = std::sync::mpsc::channel::<()>();
    let (bind, domain) = (bind.to_string(), domain.to_string());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("server rt");
        let addr = rt.block_on(async move {
            let service = DeliveryService::new(&domain, trust_anchor, 0).expect("service");
            let server = RelayServer::new(service);
            let (addr, _handle) = server.bind(&bind).await.expect("bind");
            addr
        });
        addr_tx.send(addr).expect("send addr");
        let _ = kill_rx.recv();
        rt.shutdown_background();
    });
    (addr_rx.recv().expect("relay bound"), kill_tx)
}

struct Status {
    connected: bool,
    retry: Option<u64>,
    why: Option<String>,
    failures: u32,
}

fn relay_status(d: &mut MemberDaemon) -> Status {
    match crate::ipc::handle_request(d, crate::ipc::Request::RelayStatus) {
        crate::ipc::Response::RelayStatus {
            connected,
            retry_in_secs,
            last_error,
            failures,
        } => Status {
            connected,
            retry: retry_in_secs,
            why: last_error,
            failures,
        },
        other => panic!("unexpected {other:?}"),
    }
}

/// Wait until `cond` holds (or give up after ~5 s).
fn eventually(mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

// The owner's report: "the relays constantly degrade". The relay caps `Challenge` frames per
// connection (CM2-B-B009, 32) and the status probe used to send one per call, so after ~29 polls of
// the app's relay chip (every 5 s) the link read "degraded" on a healthy socket, and every later
// sign-in nonce came back empty. Probing must cost the relay nothing.
#[test]
fn relay_status_probes_never_use_up_the_relays_challenges() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    for i in 0..64 {
        assert!(relay_status(&mut owner).connected, "probe {i} reads the healthy link as down");
    }
    let nonce = owner.relay_mut().issue_challenge(0).expect("a nonce");
    assert!(!nonce.is_empty(), "the probes used up the relay's challenges");
    owner.create_group("after many probes").expect("relayed op still works");
}

// An idle link stays up: the client pings and the relay's pongs keep it counted alive, well past
// the window in which a silent link is declared dead.
#[test]
fn an_idle_link_stays_alive_on_keepalive() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let timing = WsTiming {
        keepalive: Duration::from_millis(100),
        ..fast()
    };
    let owner = ws_member_with(&url, owner_w, timing);
    std::thread::sleep(Duration::from_millis(1200));
    assert!(owner.relay_connected(), "pongs keep an idle link alive");
}

// A relay restart: the link drops, the status says it is redialing, relayed ops fail at once, and
// once the relay is back the daemon's background supervisor redials and signs in again by itself;
// the next op republishes the KeyPackage and works, with no app restart.
#[test]
fn the_daemon_redials_and_signs_in_again_after_the_relay_restarts() {
    let owner_w = EthWallet::generate();
    let anchor = owner_w.address();
    let (addr, kill) = spawn_killable_relay(anchor, "127.0.0.1:0", "relay.test");
    let url = format!("ws://{addr}");
    let mut owner = ws_member_with(&url, owner_w, fast());
    owner.create_group("before").expect("create before the restart");
    assert!(relay_status(&mut owner).connected);

    kill.send(()).expect("kill relay");
    assert!(eventually(|| !owner.relay_connected()), "a closed socket reads as down");
    let st = relay_status(&mut owner);
    assert!(!st.connected);
    assert!(st.retry.is_some(), "a down link always says it is redialing");
    let t = Instant::now();
    assert!(owner.create_group("while down").is_err(), "relayed ops fail honestly while down");
    assert!(t.elapsed() < Duration::from_millis(300), "and at once, never waiting on a redial");

    let (_addr2, _kill2) = spawn_killable_relay(anchor, &addr.to_string(), "relay.test");
    assert!(
        eventually(|| relay_status(&mut owner).connected),
        "the supervisor redials and signs in by itself"
    );
    owner
        .create_group("after")
        .expect("signed in again: a relayed op works after the restart");
    let st = relay_status(&mut owner);
    assert!(st.connected && st.failures == 0 && st.why.is_none(), "fully up again");
}

// Review P2-1: a relay that takes the socket but refuses the sign-in (a domain change, clock skew)
// must make every client back off further and further, not redial and re-sign-in every second
// forever. The backoff only starts again from its minimum once a session is fully up.
#[test]
fn a_relay_that_refuses_sign_in_is_backed_off_more_and_more() {
    let owner_w = EthWallet::generate();
    let anchor = owner_w.address();
    let (addr, kill) = spawn_killable_relay(anchor, "127.0.0.1:0", "relay.test");
    let url = format!("ws://{addr}");
    let mut owner = ws_member_with(&url, owner_w, fast());
    kill.send(()).expect("kill relay");
    assert!(eventually(|| !owner.relay_connected()));
    // Back on the same address, but under another SIWE domain: every sign-in is refused.
    let (_a, _k) = spawn_killable_relay(anchor, &addr.to_string(), "elsewhere.test");

    let window = Instant::now() + Duration::from_millis(2500);
    let mut seen = Vec::new();
    while Instant::now() < window {
        let st = relay_status(&mut owner);
        assert!(!st.connected, "a refused sign-in never reads as up");
        seen.push(st.failures);
        std::thread::sleep(Duration::from_millis(10));
    }
    let st = relay_status(&mut owner);
    assert!(
        st.why.as_deref().is_some_and(|w| w.contains("sign-in")),
        "the real cause is reported: {:?}",
        st.why
    );
    assert!(seen.windows(2).all(|w| w[1] >= w[0]), "failures never reset while refused");
    // Doubling from 20 ms (cap 640 ms) allows about a dozen tries in 2.5 s; a backoff that restarts
    // at its minimum after every dial would try every ~15 ms, well over a hundred times.
    assert!(st.failures >= 3, "it keeps trying: {}", st.failures);
    assert!(st.failures <= 40, "the backoff grows: {} tries in 2.5 s", st.failures);
}

// Review P3-1: a redial that hangs (the relay's port takes the TCP connection and never answers)
// runs in the background; `relayStatus` and relayed ops answer at once from the current state.
#[test]
fn relay_status_answers_at_once_while_a_redial_hangs() {
    let owner_w = EthWallet::generate();
    let anchor = owner_w.address();
    let (addr, kill) = spawn_killable_relay(anchor, "127.0.0.1:0", "relay.test");
    let timing = WsTiming {
        connect_timeout: Duration::from_secs(3),
        ..fast()
    };
    let mut owner = ws_member_with(&format!("ws://{addr}"), owner_w, timing);
    kill.send(()).expect("kill relay");
    assert!(eventually(|| !owner.relay_connected()));
    // A black hole on the relay's address: accepts, holds, never speaks WebSocket.
    let (up_tx, up_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async move {
            let sock = tokio::net::TcpSocket::new_v4().expect("socket");
            sock.set_reuseaddr(true).expect("reuseaddr");
            sock.bind(addr).expect("bind black hole");
            let l = sock.listen(16).expect("listen");
            up_tx.send(()).expect("up");
            let mut held = Vec::new();
            while let Ok((s, _)) = l.accept().await {
                held.push(s);
            }
        });
    });
    up_rx.recv().expect("black hole up");
    for _ in 0..30 {
        let t = Instant::now();
        let st = relay_status(&mut owner);
        assert!(t.elapsed() < Duration::from_millis(100), "status waited {:?}", t.elapsed());
        assert!(!st.connected && st.retry.is_some());
        let t = Instant::now();
        assert!(owner.create_group("x").is_err());
        assert!(t.elapsed() < Duration::from_millis(100), "an op waited {:?}", t.elapsed());
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// A scripted relay: connection `n` opens with `Challenge{"c<n>-0"}`, answers every `Challenge`
/// with `"c<n>-<k>"`, and refuses tracked delivery. On connection 1 the first requested challenge
/// is answered late (after `late`), as a relay behind a stalled link would.
fn spawn_late_reply_relay(late: Duration) -> String {
    use comms_proto::canonical;
    use comms_wire::frames::{ClientFrame, ServerFrame};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            addr_tx.send(l.local_addr().expect("addr")).expect("send");
            let mut n = 0u32;
            loop {
                let Ok((tcp, _)) = l.accept().await else { return };
                n += 1;
                let conn = n;
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                    let (mut tx, mut rx) = ws.split();
                    let send = |f: ServerFrame| Message::Binary(canonical::to_vec(&f).expect("enc"));
                    let first = ServerFrame::Challenge { nonce: format!("c{conn}-0") };
                    if tx.send(send(first)).await.is_err() {
                        return;
                    }
                    let mut k = 0u32;
                    while let Some(Ok(Message::Binary(b))) = rx.next().await {
                        let reply = match canonical::from_slice::<ClientFrame>(&b) {
                            Ok(ClientFrame::Challenge) => {
                                k += 1;
                                if conn == 1 && k == 1 {
                                    tokio::time::sleep(late).await;
                                }
                                ServerFrame::Challenge { nonce: format!("c{conn}-{k}") }
                            }
                            _ => ServerFrame::Error { message: "unsupported".into() },
                        };
                        if tx.send(send(reply)).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
    });
    format!("ws://{}", addr_rx.recv().expect("bound"))
}

// Review P3-3: an op that times out retires its link, so the answer that arrives late is never
// handed to the next request as its reply (no request ids on the wire).
#[test]
fn a_late_reply_after_a_timeout_is_never_read_as_the_next_reply() {
    let url = spawn_late_reply_relay(Duration::from_millis(600));
    let timing = WsTiming {
        op_timeout: Duration::from_millis(200),
        ..fast()
    };
    let mut relay = WsRelay::connect_insecure_with(&url, timing).expect("connect");
    let e = relay.issue_challenge(0).expect_err("the first answer is late");
    assert!(e.contains("did not answer"), "{e}");
    assert!(!relay.is_connected(), "the timed-out link is retired");
    let end = Instant::now() + Duration::from_secs(3);
    let mut fresh = None;
    while Instant::now() < end {
        match relay.issue_challenge(0) {
            Ok(n) => {
                assert_ne!(n, "c1-1", "the late reply leaked into the next request");
                assert!(n.starts_with("c2-"), "answered on a new link: {n}");
                fresh = Some(n);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    assert!(fresh.is_some(), "the supervisor redialed");
}

// Review P2-2: full jitter. Every wait is in [0, ceiling], and the whole range is reachable.
#[test]
fn backoff_waits_are_full_jitter_under_the_ceiling() {
    let c = Duration::from_millis(640);
    for r in [0u64, 1, 639, 640, 641, u64::MAX, 123_456_789] {
        assert!(jittered(c, r) <= c, "{r}");
    }
    assert_eq!(jittered(c, 0), Duration::ZERO);
    assert_eq!(jittered(c, 640), c);
    assert_eq!(jittered(Duration::ZERO, 99), Duration::ZERO);
}

// comms #60 (P2-1, P2-2, P2-3):
// 1. A slow relay timing out an op sets a jittered redial backoff rather than redialing at once.
// 2. Ratchet-tree ops (`publish_invite` / `onboard`) get a longer timeout than regular ops.
// 3. A relay that accepts sign-in but refuses KeyPackage republish keeps backing off.
#[test]
fn ratchet_tree_ops_get_a_longer_timeout_than_regular_ops() {
    // Relay answers every request after 180 ms (past 100 ms op_timeout, well under 4x large_op_timeout).
    use comms_wire::{ClientFrame, ServerFrame};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as M;
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let delay = Duration::from_millis(180);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            addr_tx.send(l.local_addr().expect("addr")).expect("send");
            while let Ok((stream, _)) = l.accept().await {
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return };
                    let _ = ws
                        .send(M::Binary(
                            comms_proto::canonical::to_vec(&ServerFrame::Challenge {
                                nonce: "init".into(),
                            })
                            .expect("enc"),
                        ))
                        .await;
                    while let Some(Ok(M::Binary(bytes))) = ws.next().await {
                        let Ok(frame) = comms_proto::canonical::from_slice::<ClientFrame>(&bytes)
                        else {
                            continue;
                        };
                        let resp = match frame {
                            ClientFrame::EnableDeliveryAcks => ServerFrame::Ack { seq: None },
                            ClientFrame::PublishInvite { .. } => {
                                tokio::time::sleep(delay).await;
                                ServerFrame::Ack { seq: None }
                            }
                            ClientFrame::Challenge => {
                                tokio::time::sleep(delay).await;
                                ServerFrame::Challenge { nonce: "slow".into() }
                            }
                            _ => ServerFrame::Ack { seq: None },
                        };
                        let _ = ws
                            .send(M::Binary(comms_proto::canonical::to_vec(&resp).expect("enc")))
                            .await;
                    }
                });
            }
        });
    });
    let url = format!("ws://{}", addr_rx.recv().expect("bound"));
    let timing = WsTiming {
        op_timeout: Duration::from_millis(100),
        ..fast()
    };
    let mut relay = WsRelay::connect_insecure_with(&url, timing).expect("connect");
    let me = EthWallet::generate().address();
    // Ratchet-tree carrying PublishInvite succeeds despite exceeding regular op_timeout (100 ms).
    relay
        .publish_invite(me, GroupId([0x60; 32]), [0x11; 32], vec![0u8; 64], 9_999_999)
        .expect("publish_invite must get a longer timeout than op_timeout");
    // Regular Challenge still respects op_timeout (100 ms) and retires with backoff.
    let err = relay.issue_challenge(0).expect_err("regular op times out");
    assert!(err.contains("did not answer"), "{err}");
    assert!(
        relay.link_status().failures >= 1,
        "op timeout must record a failure and engage jittered backoff"
    );
}

#[test]
fn a_relay_that_accepts_sign_in_but_refuses_keypackage_republish_keeps_backing_off() {
    use comms_wire::{ClientFrame, ServerFrame};
    use futures_util::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio_tungstenite::tungstenite::Message as M;
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let w = EthWallet::generate();
    let w_addr = w.address();
    let kp_calls = Arc::new(AtomicUsize::new(0));
    let kp_calls_srv = Arc::clone(&kp_calls);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            addr_tx.send(l.local_addr().expect("addr")).expect("send");
            while let Ok((stream, _)) = l.accept().await {
                let kp_calls = Arc::clone(&kp_calls_srv);
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return };
                    let _ = ws
                        .send(M::Binary(
                            comms_proto::canonical::to_vec(&ServerFrame::Challenge {
                                nonce: "n0".into(),
                            })
                            .expect("enc"),
                        ))
                        .await;
                    while let Some(Ok(M::Binary(bytes))) = ws.next().await {
                        let Ok(frame) = comms_proto::canonical::from_slice::<ClientFrame>(&bytes)
                        else {
                            continue;
                        };
                        let resp = match frame {
                            ClientFrame::Challenge => {
                                ServerFrame::Challenge { nonce: "n1".into() }
                            }
                            ClientFrame::Authenticate { .. } => {
                                ServerFrame::Authenticated { address: w_addr }
                            }
                            ClientFrame::PublishKeyPackage(_) => {
                                // Startup publishes PQ + classic KPs (2 calls); refuse republish after reconnect.
                                if kp_calls.fetch_add(1, Ordering::Relaxed) < 2 {
                                    ServerFrame::Ack { seq: None }
                                } else {
                                    ServerFrame::Error {
                                        message: "key package directory unavailable".into(),
                                    }
                                }
                            }
                            _ => ServerFrame::Ack { seq: None },
                        };
                        let _ = ws
                            .send(M::Binary(comms_proto::canonical::to_vec(&resp).expect("enc")))
                            .await;
                    }
                });
            }
        });
    });
    let url = format!("ws://{}", addr_rx.recv().expect("bound"));
    let timing = WsTiming {
        reconnect_min: Duration::from_millis(80),
        reconnect_max: Duration::from_millis(640),
        ..fast()
    };
    let relay = WsRelay::connect_insecure_with(&url, timing).expect("connect");
    let mut d = MemberDaemon::new_with_relay(w, Box::new(relay), "relay.citrate.ai", 1_000)
        .expect("new");
    // Drop the link so the supervisor redials and signs in, then republish is refused.
    d.relay.mark_down("dropped");
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !d.relay.is_connected() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(d.relay.is_connected(), "supervisor redialed and signed in");
    // Next daemon op runs `ensure_relay()` to republish KeyPackages; relay refuses -> daemon
    // marks link down and increments failure backoff instead of calling session_ready.
    d.ensure_relay();
    let st = d.relay.link_status();
    assert!(!d.relay.is_connected(), "failed republish must retire the link");
    assert!(st.failures >= 2, "failure count must keep growing: {st:?}");
    assert!(
        st.last_error.as_deref().unwrap_or("").contains("key package"),
        "expected republish error, got: {:?}",
        st.last_error
    );
}

// ── Owner decision 8: PQ by default, classic refused after the cutoff, mixed versions ──

#[test]
fn two_default_daemons_talk_on_the_pq_suite() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    let gid = owner.create_group("deals").expect("create");
    assert_eq!(owner.group_ciphersuite(gid), Some(comms_core::kp_header::PQ_SUITE));
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let mut bob = ws_member(&url, bob_w);
    owner.add_member(gid, bob_addr).expect("add bob by his PQ package");
    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bob.join_pending().expect("join");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![gid]);
    assert_eq!(bob.group_ciphersuite(gid), Some(comms_core::kp_header::PQ_SUITE));
    owner.send(gid, "pq hello").expect("send");
    assert!(await_body(&mut bob, gid, "pq hello"));
}

#[test]
fn an_older_admin_can_still_add_a_current_member_to_a_classic_group_before_the_cutoff() {
    // Mixed versions: the admin has not moved to PQ yet (opted out); the member is current and
    // publishes both packages, so the admin's classic take finds the classic one.
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    owner
        .set_suite_policy(comms_core::suite_policy::SuitePolicy {
            pq_default: false,
            ..Default::default()
        })
        .expect("opt out");
    let gid = owner.create_group("old").expect("create");
    assert_eq!(owner.group_ciphersuite(gid), Some(0x0001));
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let mut bob = ws_member(&url, bob_w);
    owner.add_member(gid, bob_addr).expect("classic add");
    let mut joined = Vec::new();
    for _ in 0..60 {
        joined = bob.join_pending().expect("join");
        if !joined.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(joined, vec![gid]);
    assert_eq!(bob.group_ciphersuite(gid), Some(0x0001));
}

#[test]
fn after_the_cutoff_a_member_refuses_to_join_a_classic_group() {
    let owner_w = EthWallet::generate();
    let url = spawn_ws_relay(owner_w.address());
    let mut owner = ws_member(&url, owner_w);
    owner
        .set_suite_policy(comms_core::suite_policy::SuitePolicy {
            pq_default: false,
            ..Default::default()
        })
        .expect("opt out");
    let gid = owner.create_group("old").expect("create");
    let bob_w = EthWallet::generate();
    let bob_addr = bob_w.address();
    let mut bob = ws_member(&url, bob_w);
    // Bob's clock has passed the cutoff (the admin's has not).
    bob.set_suite_policy(comms_core::suite_policy::SuitePolicy {
        pq_default: true,
        classic_cutoff_ms: 0,
    })
    .expect("cutoff passed");
    owner.add_member(gid, bob_addr).expect("the admin still adds");
    let mut refused = None;
    for _ in 0..60 {
        match bob.join_pending() {
            Err(e) => {
                refused = Some(e);
                break;
            }
            Ok(j) => assert!(j.is_empty(), "bob must not join a classic group: {j:?}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    match refused {
        Some(crate::DaemonError::SuitePolicy(
            comms_core::suite_policy::PolicyRefusal::ClassicAfterCutoff { .. },
        )) => {}
        other => panic!("expected a cutoff refusal, got {other:?}"),
    }
    assert!(bob.list_groups().is_empty());
}

#[test]
fn full_directory_preserves_existing_groups_across_restarts() {
    let wallet = EthWallet::generate();
    let seed = wallet.secret_bytes();
    let url = spawn_ws_relay(wallet.address());
    let tmp = tempfile::tempdir().expect("state");
    let dir = tmp.path().join("member");
    let mut owner = ws_persistent(&url, &seed, &dir);
    let gid = owner.create_group("existing").expect("create");
    let peer = EthWallet::generate();
    let addr = peer.address();
    let mut bob = ws_member(&url, peer);
    owner.add_member(gid, addr).expect("add");
    for _ in 0..60 {
        if bob.join_pending().expect("join").contains(&gid) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(bob.list_groups().len(), 1);
    // Fill a real authenticated directory independently of the active suite policy.
    let mut full = false;
    for i in 0..=64 {
        // Match normal launches. The relay separately limits challenges per connection.
        if i == 20 || i == 40 || i == 56 {
            owner.persist_state().expect("checkpoint");
            drop(owner);
            owner = ws_persistent(&url, &seed, &dir);
        }
        owner.now += 1;
        let result = crate::publish_kp_for(
            owner.relay.as_mut(), &owner.wallet, &owner.mls, &owner.domain,
            owner.now, crate::Suite::Pq,
        );
        if let Err(e) = result {
            assert!(e.to_string().contains("key package quota exceeded for wallet"), "{e}");
            full = true;
            break;
        }
    }
    assert!(full);
    owner.persist_state().expect("save");
    let size = owner.mls.snapshot_storage().expect("snapshot").len();
    drop(owner);
    for _ in 0..2 {
        let restored = ws_persistent(&url, &seed, &dir);
        assert_eq!(restored.mls.snapshot_storage().expect("restored").len(), size);
        assert_eq!(restored.list_groups().len(), 1);
    }
    let mut restored = ws_persistent(&url, &seed, &dir);
    restored.send(gid, "after quota").expect("send");
    assert!(await_body(&mut bob, gid, "after quota"));
    bob.send(gid, "reply").expect("reply");
    assert!(await_body(&mut restored, gid, "reply"));
}
