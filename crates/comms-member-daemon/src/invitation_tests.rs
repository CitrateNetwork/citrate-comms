// comms-member-daemon — invitations and leaving, over the IPC a client speaks: `listInvitations`,
// `acceptInvitation`, `dropInvitation`, `leaveGroup`. Every test runs against the real relay
// server over ws://, and every request goes in as the JSON object a client writes.

use super::*;
use crate::ipc::{handle_request, Request, Response};
use crate::relay::WsRelay;
use comms_relay::ws::RelayServer;
use comms_relay::DeliveryService;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc::{channel, Sender};
use std::time::Duration;

/// What a test asks of the running relay server.
enum Ask {
    /// How many audit records it holds. Every accepted envelope, KeyPackage and membership
    /// change adds one.
    AuditLen(Sender<usize>),
    /// Pause it, or let it go on.
    Pause(bool, Sender<usize>),
}

struct TestRelay {
    url: String,
    ask: tokio::sync::mpsc::UnboundedSender<Ask>,
}

impl TestRelay {
    fn spawn(trust_anchor: WalletAddress) -> Self {
        let (url_tx, url_rx) = channel();
        let (ask, mut asked) = tokio::sync::mpsc::unbounded_channel::<Ask>();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("server rt");
            rt.block_on(async move {
                let service = DeliveryService::new("relay.test", trust_anchor, 0).expect("service");
                let server = RelayServer::new(service);
                let (addr, _handle) = server.clone().bind("127.0.0.1:0").await.expect("bind");
                url_tx.send(format!("ws://{addr}")).expect("url");
                // Serves until the test drops its handle; the runtime then closes every socket.
                while let Some(ask) = asked.recv().await {
                    let reply = match ask {
                        Ask::AuditLen(reply) => reply,
                        Ask::Pause(on, reply) => {
                            server.set_paused(on);
                            reply
                        }
                    };
                    let _ = reply.send(server.snapshot().await.1);
                }
            });
            rt.shutdown_background();
        });
        TestRelay {
            url: url_rx.recv().expect("relay bound"),
            ask,
        }
    }

    fn audit_len(&self) -> usize {
        let (tx, rx) = channel();
        self.ask.send(Ask::AuditLen(tx)).expect("relay runs");
        rx.recv().expect("answer")
    }

    fn pause(&self, on: bool) {
        let (tx, rx) = channel();
        self.ask.send(Ask::Pause(on, tx)).expect("relay runs");
        rx.recv().expect("answer");
    }
}

fn member(relay: &TestRelay, w: EthWallet) -> MemberDaemon {
    let ws = WsRelay::connect_insecure(&relay.url).expect("ws connect");
    MemberDaemon::new_with_relay(w, Box::new(ws), "relay.test", wall_ms()).expect("daemon")
}

fn persistent(relay: &TestRelay, seed: &[u8; 32], dir: &Path) -> MemberDaemon {
    let w = EthWallet::from_secret_key(seed).expect("wallet from seed");
    let ws = WsRelay::connect_insecure(&relay.url).expect("ws connect");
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

/// One request as the socket server handles it, and its answer as the JSON a client reads.
fn call(d: &mut MemberDaemon, req: Value) -> Value {
    let resp = match serde_json::from_str::<Request>(&req.to_string()) {
        Ok(r) => handle_request(d, r),
        Err(e) => Response::Error {
            message: format!("bad request: {e}"),
        },
    };
    serde_json::to_value(resp).expect("answer")
}

fn ok() -> Value {
    json!({"type": "ok"})
}

fn is_error(v: &Value) -> bool {
    v["type"] == "error" && v["message"].is_string()
}

fn list(d: &mut MemberDaemon) -> Vec<Value> {
    let v = call(d, json!({"op": "listInvitations"}));
    assert_eq!(v["type"], "invitations", "{v}");
    v["invitations"].as_array().expect("a list").clone()
}

/// List until `n` invitations wait (pushes take a moment), and return them.
fn list_until(d: &mut MemberDaemon, n: usize) -> Vec<Value> {
    let mut got = Vec::new();
    for _ in 0..60 {
        got = list(d);
        if got.len() >= n {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(got.len(), n, "{got:?}");
    got
}

fn accept(d: &mut MemberDaemon, id: &Value) -> Value {
    call(d, json!({"op": "acceptInvitation", "id": id}))
}

fn drop_it(d: &mut MemberDaemon, id: &Value) -> Value {
    call(d, json!({"op": "dropInvitation", "id": id}))
}

fn leave(d: &mut MemberDaemon, gid: GroupId) -> Value {
    call(d, json!({"op": "leaveGroup", "group": hex::encode(gid.0)}))
}

fn await_body(d: &mut MemberDaemon, gid: GroupId, body: &str) -> bool {
    for _ in 0..60 {
        if let Ok(msgs) = d.poll_messages(gid) {
            if msgs.iter().any(|m| m.body == body) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Poll every daemon a few times, so what waits is applied.
fn settle(ds: &mut [&mut MemberDaemon], gid: GroupId) {
    for _ in 0..6 {
        for d in ds.iter_mut() {
            let _ = d.poll_messages(gid);
        }
        std::thread::sleep(Duration::from_millis(60));
    }
}

/// Add `d` to `owner`'s group and let it accept.
fn bring_in(owner: &mut MemberDaemon, gid: GroupId, d: &mut MemberDaemon) {
    owner.add_member(gid, d.owner()).expect("add");
    let inv = list_until(d, 1);
    assert_eq!(accept(d, &inv[0]["id"]), ok());
}

/// Everything in the member's MLS keystore, by key.
fn keystore(d: &MemberDaemon) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let snap = d.mls.snapshot_storage().expect("snapshot");
    let pairs: Vec<(Vec<u8>, Vec<u8>)> = ciborium::from_reader(&snap[..]).expect("pairs");
    pairs.into_iter().collect()
}

fn wallets(d: &MemberDaemon, gid: GroupId) -> Vec<WalletAddress> {
    d.roster(gid).expect("roster").into_iter().map(|(w, _)| w).collect()
}

fn mls_members(d: &MemberDaemon, gid: GroupId) -> Vec<Vec<u8>> {
    let g = d.groups.iter().find(|g| g.id == gid).expect("group");
    g.handle.member_identities()
}

/// A second program at the relay, driven by hand: signs in as `w` and invites with any bytes.
struct RawInviter {
    w: EthWallet,
    relay: WsRelay,
}

impl RawInviter {
    fn new(relay: &TestRelay) -> Self {
        let w = EthWallet::generate();
        let mut ws = WsRelay::connect_insecure(&relay.url).expect("ws connect");
        login(&mut ws, &w, "relay.test", wall_ms()).expect("sign in");
        RawInviter { w, relay: ws }
    }

    fn register(&mut self, gid: GroupId) {
        self.relay
            .register_group(gid, self.w.address(), wall_ms())
            .expect("register");
    }

    fn invite(&mut self, gid: GroupId, to: WalletAddress, welcome: Vec<u8>, tree: Vec<u8>) {
        onboard(
            &mut self.relay,
            gid,
            self.w.address(),
            to,
            1,
            welcome,
            tree,
            wall_ms(),
        )
        .expect("onboard");
    }

    /// A real Welcome for `to` from an MLS member whose credential names `credential`, in a
    /// group registered at the relay as `gid` (its own id if `None`).
    fn invite_as(
        &mut self,
        credential: WalletAddress,
        gid: Option<GroupId>,
        to: WalletAddress,
    ) -> GroupId {
        let mls = MlsMember::new(&credential.0).expect("mls");
        let mut g = mls
            .create_group_owned_with(credential.0, Suite::Pq)
            .expect("group");
        let gid = gid.unwrap_or(GroupId(*blake3::hash(&g.group_id()).as_bytes()));
        self.register(gid);
        let kp = self
            .relay
            .take_key_package_for(&to, Some(g.ciphersuite()))
            .expect("take")
            .expect("a published key package");
        let out = g.add(&mls, &kp.key_package).expect("add");
        self.invite(gid, to, out.welcome, out.ratchet_tree);
        gid
    }
}

#[test]
fn looking_at_an_invitation_joins_nothing_and_sends_nothing() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert!(list(&mut bob).is_empty(), "an empty list when none waits");

    let keys = keystore(&bob);
    let added = owner.add_member(gid, bob.owner()).expect("add bob");
    let sent = relay.audit_len();

    let first = list_until(&mut bob, 1);
    // The id is the SHA-256 of the group, the sender's address and the invitation's bytes.
    let mut h = Sha256::new();
    h.update(gid.0);
    h.update(owner.owner().0);
    h.update(&added.welcome);
    let want = json!({
        "id": hex::encode(h.finalize()),
        "group": hex::encode(gid.0),
        "from": format!("0x{}", hex::encode(owner.owner().0)),
    });
    assert_eq!(first, vec![want]);
    assert_eq!(list(&mut bob), first, "the same list when asked again");

    assert!(bob.list_groups().is_empty(), "nothing joined");
    assert!(keystore(&bob) == keys, "the key package is unused and no key was made");
    assert_eq!(relay.audit_len(), sent, "nothing reached the relay's log");

    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert_eq!(list(&mut bob), first, "kept, with the same id, over a restart");
    assert!(bob.list_groups().is_empty());

    // The untouched key package still opens it.
    assert_eq!(accept(&mut bob, &first[0]["id"]), ok());
    assert!(list(&mut bob).is_empty(), "a joined group's invitation is off the list");
    owner.send(gid, "hello bob").expect("send");
    assert!(await_body(&mut bob, gid, "hello bob"));
    bob.send(gid, "hello owner").expect("send");
    assert!(await_body(&mut owner, gid, "hello owner"));
}

#[test]
fn without_the_relay_the_list_is_answered_and_an_accept_keeps_the_invitation() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let mut bob = member(&relay, EthWallet::generate());
    owner.add_member(gid, bob.owner()).expect("add bob");
    let waiting = list_until(&mut bob, 1);

    drop(relay);
    for _ in 0..100 {
        if !bob.relay_connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!bob.relay_connected());
    assert_eq!(list(&mut bob), waiting);
    let no = accept(&mut bob, &waiting[0]["id"]);
    assert!(is_error(&no), "{no}");
    assert_eq!(list(&mut bob), waiting, "a failure that can pass keeps it");
    assert!(bob.list_groups().is_empty());
}

#[test]
fn of_two_invitations_to_one_group_exactly_the_accepted_one_is_joined() {
    // Two members invite bob to the same group: its creator, and the relay's trust anchor.
    let (creator_w, second_w) = (EthWallet::generate(), EthWallet::generate());
    let relay = TestRelay::spawn(second_w.address());
    let mut creator = member(&relay, creator_w);
    let mut second = member(&relay, second_w);
    let gid = creator.create_group("lab").expect("create");
    bring_in(&mut creator, gid, &mut second);

    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    creator.add_member(gid, bob.owner()).expect("first invitation");
    list_until(&mut bob, 1);
    // The first is taken back and the second member invites anew, with a new key package.
    creator.offboard(gid, bob.owner()).expect("taken back");
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    settle(&mut [&mut second], gid);
    second.add_member(gid, bob.owner()).expect("second invitation");

    let two = list_until(&mut bob, 2);
    let from = |d: &MemberDaemon| json!(format!("0x{}", hex::encode(d.owner().0)));
    assert_eq!(two[0]["from"], from(&creator), "the oldest first");
    assert_eq!(two[1]["from"], from(&second));
    assert_eq!(two[0]["group"], two[1]["group"]);
    assert_ne!(two[0]["id"], two[1]["id"]);

    assert_eq!(accept(&mut bob, &two[1]["id"]), ok());
    assert_eq!(bob.list_groups().len(), 1);
    assert_eq!(
        bob.mls_epoch(gid).expect("epoch"),
        second.mls_epoch(gid).expect("epoch"),
        "joined where the second invitation leads"
    );
    assert!(list(&mut bob).is_empty());
    assert!(is_error(&accept(&mut bob, &two[0]["id"])), "a yes to one is worth nothing for the other");
    second.send(gid, "you came by mine").expect("send");
    assert!(await_body(&mut bob, gid, "you came by mine"));
}

#[test]
fn an_invitation_whose_sender_or_group_is_false_is_refused_and_thrown_away() {
    let anchor = EthWallet::generate();
    let relay = TestRelay::spawn(anchor.address());
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());

    // Inside the encryption the invitation names somebody else than the relay does.
    let mut mallory = RawInviter::new(&relay);
    mallory.invite_as(EthWallet::generate().address(), None, bob.owner());
    let inv = list_until(&mut bob, 1);
    assert_eq!(inv[0]["from"], json!(format!("0x{}", hex::encode(mallory.w.address().0))));
    let no = accept(&mut bob, &inv[0]["id"]);
    assert!(is_error(&no), "{no}");
    assert!(bob.list_groups().is_empty(), "nothing joined");
    assert!(list(&mut bob).is_empty(), "thrown away");

    // The sender is right, but it is an invitation to another group than the one named.
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    let me = mallory.w.address();
    mallory.invite_as(me, Some(GroupId([9; 32])), bob.owner());
    let inv = list_until(&mut bob, 1);
    let no = accept(&mut bob, &inv[0]["id"]);
    assert!(is_error(&no), "{no}");
    assert!(bob.list_groups().is_empty());
    assert!(list(&mut bob).is_empty());

    // Bytes that are no invitation at all can never work either.
    mallory.register(GroupId([8; 32]));
    mallory.invite(GroupId([8; 32]), bob.owner(), b"junk".to_vec(), b"tree".to_vec());
    let inv = list_until(&mut bob, 1);
    assert!(is_error(&accept(&mut bob, &inv[0]["id"])));
    assert!(list(&mut bob).is_empty());

    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert!(list(&mut bob).is_empty(), "and after a restart");
    assert!(bob.list_groups().is_empty());
}

#[test]
fn accepting_again_answers_ok_again() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    owner.add_member(gid, bob.owner()).expect("add bob");
    let id = list_until(&mut bob, 1)[0]["id"].clone();
    assert_eq!(accept(&mut bob, &id), ok());
    assert_eq!(accept(&mut bob, &id), ok());
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert_eq!(bob.list_groups().len(), 1, "the group was on the disk before the answer");
    assert_eq!(accept(&mut bob, &id), ok());
    assert_eq!(bob.list_groups().len(), 1);
    // Dropping an invitation that was joined does not leave the group.
    assert_eq!(drop_it(&mut bob, &id), ok());
    assert_eq!(bob.list_groups().len(), 1);
}

#[test]
fn a_dropped_invitation_is_gone_for_good() {
    let anchor = EthWallet::generate();
    let relay = TestRelay::spawn(anchor.address());
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    let mut eve = RawInviter::new(&relay);
    let gid = GroupId([7; 32]);
    eve.register(gid);
    eve.invite(gid, bob.owner(), b"one".to_vec(), Vec::new());
    let id = list_until(&mut bob, 1)[0]["id"].clone();

    let sent = relay.audit_len();
    assert_eq!(drop_it(&mut bob, &id), ok());
    assert_eq!(relay.audit_len(), sent, "the sender is told nothing");
    assert!(list(&mut bob).is_empty());
    assert_eq!(drop_it(&mut bob, &id), ok(), "a number it does not know");
    assert_eq!(drop_it(&mut bob, &json!("0".repeat(64))), ok());
    assert!(is_error(&accept(&mut bob, &id)));

    // The same invitation sent once more stays away; a new one is a new one.
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert!(list(&mut bob).is_empty(), "gone after a restart");
    eve.invite(gid, bob.owner(), b"one".to_vec(), Vec::new());
    eve.invite(gid, bob.owner(), b"two".to_vec(), Vec::new());
    let left = list_until(&mut bob, 1);
    assert_ne!(left[0]["id"], id);
}

#[test]
fn up_to_256_invitations_wait_here_and_later_ones_wait_at_the_relay() {
    let anchor = EthWallet::generate();
    let relay = TestRelay::spawn(anchor.address());
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    let mut crowd = RawInviter::new(&relay);
    let gid_of = |n: u16| {
        let mut g = [0u8; 32];
        g[..2].copy_from_slice(&n.to_be_bytes());
        GroupId(g)
    };
    for n in 0..259u16 {
        crowd.register(gid_of(n));
        crowd.invite(gid_of(n), bob.owner(), n.to_be_bytes().to_vec(), Vec::new());
    }
    let groups = |l: &[Value]| -> Vec<String> {
        l.iter().map(|i| i["group"].as_str().unwrap().to_string()).collect()
    };
    let want = |r: std::ops::Range<u16>| -> Vec<String> {
        r.map(|n| hex::encode(gid_of(n).0)).collect()
    };
    let full = list_until(&mut bob, 256);
    assert_eq!(groups(&full), want(0..256), "the oldest stay, none is pushed out");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(list(&mut bob), full);

    // Every place that becomes free is taken by the next one, which waited at the relay.
    assert_eq!(drop_it(&mut bob, &full[0]["id"]), ok());
    assert_eq!(groups(&list_until(&mut bob, 256)), want(1..257));
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert_eq!(groups(&list(&mut bob)), want(1..257), "also after a restart");
    for i in &full[1..4] {
        assert_eq!(drop_it(&mut bob, &i["id"]), ok());
    }
    assert_eq!(groups(&list_until(&mut bob, 255)), want(4..259));
}

#[test]
fn what_happens_in_the_group_while_an_invitation_waits_reaches_the_one_who_accepts_later() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    let mut carol = member(&relay, EthWallet::generate());

    owner.add_member(gid, bob.owner()).expect("add bob");
    let id = list_until(&mut bob, 1)[0]["id"].clone();
    owner.send(gid, "while bob waits").expect("send");
    bring_in(&mut owner, gid, &mut carol);
    owner.send(gid, "with carol").expect("send");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(list(&mut bob).len(), 1);
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert_eq!(list(&mut bob).len(), 1);

    assert_eq!(accept(&mut bob, &id), ok());
    let mut got = Vec::new();
    for _ in 0..60 {
        got.extend(bob.poll_messages(gid).expect("poll").into_iter().map(|m| m.body));
        if got.len() >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(got, ["while bob waits", "with carol"]);
    assert_eq!(bob.mls_epoch(gid).unwrap(), owner.mls_epoch(gid).unwrap());
    bob.send(gid, "here now").expect("send");
    assert!(await_body(&mut carol, gid, "here now"));
}

#[test]
fn who_leaves_is_out_of_the_group_for_everybody() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let mut carol = member(&relay, EthWallet::generate());
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    let bob_a = bob.owner();
    let before = keystore(&bob);

    let gid = owner.create_group("lab").expect("create");
    bring_in(&mut owner, gid, &mut bob);
    bring_in(&mut owner, gid, &mut carol);
    settle(&mut [&mut bob, &mut carol], gid);
    let epoch = owner.mls_epoch(gid).expect("epoch");

    assert_eq!(leave(&mut bob, gid), ok());
    assert!(bob.list_groups().is_empty());
    assert!(is_error(&call(&mut bob, json!({"op": "send", "group": hex::encode(gid.0), "text": "x"}))));
    let left: Vec<String> = keystore(&bob)
        .into_keys()
        .filter(|k| !before.contains_key(k))
        .map(|k| String::from_utf8_lossy(&k).into_owned())
        .collect();
    assert_eq!(left, Vec::<String>::new(), "nothing of the group is left in the keystore");
    assert!(bob.inbox.is_empty() && !bob.consumed.contains_key(&gid));

    settle(&mut [&mut owner, &mut carol], gid);
    for d in [&owner, &carol] {
        assert!(!wallets(d, gid).contains(&bob_a), "no longer in the list");
        assert!(!mls_members(d, gid).contains(&bob_a.0.to_vec()), "holds no new key");
        assert_eq!(wallets(d, gid).len(), 2);
        assert!(d.mls_epoch(gid).unwrap() > epoch, "moved to new keys");
    }
    owner.send(gid, "without bob").expect("send");
    assert!(await_body(&mut carol, gid, "without bob"));
    carol.send(gid, "yes").expect("send");
    assert!(await_body(&mut owner, gid, "yes"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(bob.relay.fetch(&bob_a).is_empty(), "the relay sends nothing more");

    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert!(bob.list_groups().is_empty(), "gone from the disk");
    assert!(list(&mut bob).is_empty());

    // Who left can be invited again.
    bring_in(&mut owner, gid, &mut bob);
    owner.send(gid, "back again").expect("send");
    assert!(await_body(&mut bob, gid, "back again"));
    assert!(await_body(&mut carol, gid, "back again"));
    assert_eq!(wallets(&carol, gid).len(), 3);
}

#[test]
fn leaving_one_group_touches_no_other() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let (ga, gb) = (
        owner.create_group("a").expect("a"),
        owner.create_group("b").expect("b"),
    );
    let mut bob = member(&relay, EthWallet::generate());
    bring_in(&mut owner, ga, &mut bob);
    bob.enable_pq_mls().expect("another key package");
    bring_in(&mut owner, gb, &mut bob);
    owner.send(gb, "in b").expect("send");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(leave(&mut bob, ga), ok());
    settle(&mut [&mut owner], ga);
    assert!(await_body(&mut bob, gb, "in b"));
    bob.send(gb, "still here").expect("the session of who left goes on");
    assert!(await_body(&mut owner, gb, "still here"));
}

#[test]
fn an_owner_leaves_only_an_empty_group_or_after_handing_it_over() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let mut bob = member(&relay, EthWallet::generate());
    let alone = owner.create_group("alone").expect("create");
    assert_eq!(leave(&mut owner, alone), ok());
    assert!(owner.list_groups().is_empty());

    let gid = owner.create_group("lab").expect("create");
    bring_in(&mut owner, gid, &mut bob);
    let no = leave(&mut owner, gid);
    assert!(is_error(&no), "{no}");
    assert_eq!(owner.list_groups().len(), 1, "a no changes nothing");
    owner.send(gid, "still here").expect("send");
    assert!(await_body(&mut bob, gid, "still here"));

    owner.transfer_ownership(gid, bob.owner()).expect("hand over");
    assert_eq!(leave(&mut owner, gid), ok());
    settle(&mut [&mut bob], gid);
    assert_eq!(wallets(&bob, gid), vec![bob.owner()]);
    assert_eq!(mls_members(&bob, gid), vec![bob.owner().0.to_vec()]);
}

#[test]
fn a_leave_that_cannot_be_sent_says_no_and_changes_nothing() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let mut bob = member(&relay, EthWallet::generate());
    bring_in(&mut owner, gid, &mut bob);
    owner.send(gid, "unread").expect("send");
    std::thread::sleep(Duration::from_millis(200));
    list(&mut bob); // fetches it, without reading it
    drop(relay);
    std::thread::sleep(Duration::from_millis(300));
    let no = leave(&mut bob, gid);
    assert!(is_error(&no), "{no}");
    assert_eq!(bob.list_groups().len(), 1);
    assert!(await_body(&mut bob, gid, "unread"), "and loses no message");
}

#[test]
fn malformed_and_oversized_ids_are_refused_with_a_short_answer() {
    let w = EthWallet::generate();
    let mut d = MemberDaemon::new(w, "relay.test", 1000).expect("daemon");
    let gid = d.create_group("lab").expect("create");
    let good = "a".repeat(64);
    let bad = [
        json!(null),
        json!(7),
        json!(""),
        json!("a".repeat(63)),
        json!("a".repeat(66)),
        json!("g".repeat(64)),
        json!("A".repeat(64)),
        json!(format!("0x{}", "a".repeat(62))),
        json!("é".repeat(32)),
        json!("a".repeat(4 << 20)),
    ];
    for (op, field) in [
        ("acceptInvitation", "id"),
        ("dropInvitation", "id"),
        ("leaveGroup", "group"),
    ] {
        for b in &bad {
            let v = call(&mut d, json!({"op": op, field: b}));
            assert!(is_error(&v), "{op}");
            assert!(v.to_string().len() < 300, "{op} answers with the caller's bytes");
        }
        assert!(is_error(&call(&mut d, json!({ "op": op }))));
    }
    assert!(is_error(&accept(&mut d, &json!(good))), "unknown");
    assert!(is_error(&call(&mut d, json!({"op": "leaveGroup", "group": good}))), "unknown");
    assert_eq!(drop_it(&mut d, &json!(good)), ok());
    assert_eq!(d.list_groups()[0].0, gid);
}

/// Bob is in `gid` with the owner, carol and dave, and has just left; nobody has polled yet.
fn just_left() -> (TestRelay, MemberDaemon, MemberDaemon, MemberDaemon, GroupId, WalletAddress) {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let mut bob = member(&relay, EthWallet::generate());
    let mut carol = member(&relay, EthWallet::generate());
    let mut dave = member(&relay, EthWallet::generate());
    for d in [&mut bob, &mut carol, &mut dave] {
        bring_in(&mut owner, gid, d);
    }
    settle(&mut [&mut bob, &mut carol, &mut dave], gid);
    assert_eq!(leave(&mut bob, gid), ok());
    std::thread::sleep(Duration::from_millis(200));
    let bob_a = bob.owner();
    (relay, owner, carol, dave, gid, bob_a)
}

#[test]
fn while_the_owner_is_away_another_member_takes_out_who_left() {
    let (_relay, mut owner, mut carol, mut dave, gid, bob_a) = just_left();
    let epoch = owner.mls_epoch(gid).unwrap();
    carol.poll_messages(gid).expect("poll");
    dave.poll_messages(gid).expect("poll");
    for d in [&carol, &dave] {
        assert!(!wallets(d, gid).contains(&bob_a), "off the list at once");
        assert_eq!(d.mls_epoch(gid).unwrap(), epoch, "but it is not their turn to commit");
    }
    // Both their turns come, and both commit: the relay takes one, the other member follows it.
    carol.leave_turn_ms = 0;
    dave.leave_turn_ms = 0;
    carol.finish_leaves(gid).expect("carol commits");
    assert_eq!(carol.mls_epoch(gid).unwrap(), epoch + 1);
    dave.finish_leaves(gid).expect("dave is second");
    assert_eq!(dave.mls_epoch(gid).unwrap(), epoch);
    settle(&mut [&mut owner, &mut carol, &mut dave], gid);
    for d in [&owner, &carol, &dave] {
        assert_eq!(d.mls_epoch(gid).unwrap(), epoch + 1);
        assert!(!mls_members(d, gid).contains(&bob_a.0.to_vec()));
        assert_eq!(wallets(d, gid).len(), 3);
    }
    dave.send(gid, "all three").expect("send");
    assert!(await_body(&mut carol, gid, "all three"));
    assert!(await_body(&mut owner, gid, "all three"));
}

#[test]
fn a_removal_whose_answer_was_lost_is_made_good_after_a_restart() {
    let owner_w = EthWallet::generate();
    let seed = owner_w.secret_bytes();
    let relay = TestRelay::spawn(owner_w.address());
    let tmp = tempfile::tempdir().expect("tmp");
    let mut owner = persistent(&relay, &seed, tmp.path());
    let gid = owner.create_group("lab").expect("create");
    let mut bob = member(&relay, EthWallet::generate());
    let mut carol = member(&relay, EthWallet::generate());
    bring_in(&mut owner, gid, &mut bob);
    bring_in(&mut owner, gid, &mut carol);
    settle(&mut [&mut bob], gid);
    owner.leave_turn_ms = 0;
    assert_eq!(leave(&mut bob, gid), ok());
    std::thread::sleep(Duration::from_millis(200));

    // The owner's Commit reaches the relay, and the owner dies before it reads the answer.
    owner.receive();
    let request = owner.inbox.pop().expect("the request to leave");
    let mls = &owner.mls;
    let g = owner.groups.iter_mut().find(|g| g.id == gid).unwrap();
    let r = g.handle.leave_request(mls, &request.ciphertext).unwrap().unwrap();
    note_leave(g, r, wall_ms());
    let keys = vec![g.leaving[0].leaf_key.clone()];
    let commit = g.handle.stage_removal(mls, &keys).unwrap();
    g.unsent_commit = Some(commit.clone());
    let (epoch, to) = (g.epoch + 1, g.recipients(owner.wallet.address()));
    owner.persist_state().unwrap();
    let me = owner.owner();
    submit_commit(owner.relay.as_mut(), gid, me, epoch, commit, to, wall_ms()).unwrap();
    drop(owner);

    let mut owner = persistent(&relay, &seed, tmp.path());
    owner.send(gid, "after the restart").expect("send");
    assert_eq!(owner.mls_epoch(gid).unwrap(), epoch);
    assert!(await_body(&mut carol, gid, "after the restart"));
    assert_eq!(wallets(&owner, gid).len(), 2);
}

#[test]
fn a_full_disk_undoes_an_accept_a_drop_and_a_leave() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let (dir, aside) = (tmp.path().join("state"), tmp.path().join("aside"));
    let mut bob = persistent(&relay, &seed, &dir);
    owner.add_member(gid, bob.owner()).expect("add");
    let waiting = list_until(&mut bob, 1);
    let id = &waiting[0]["id"];

    // A file where the state directory was: nothing can be written.
    let break_disk = || {
        std::fs::rename(&dir, &aside).unwrap();
        std::fs::write(&dir, b"").unwrap();
    };
    let mend_disk = || {
        std::fs::remove_file(&dir).unwrap();
        std::fs::rename(&aside, &dir).unwrap();
    };
    break_disk();
    assert!(is_error(&drop_it(&mut bob, id)));
    assert!(is_error(&accept(&mut bob, id)));
    assert!(bob.list_groups().is_empty());
    assert_eq!(list(&mut bob), waiting);
    mend_disk();
    assert_eq!(accept(&mut bob, id), ok());

    break_disk();
    assert!(is_error(&leave(&mut bob, gid)));
    assert_eq!(bob.list_groups().len(), 1);
    mend_disk();
    owner.send(gid, "still in").expect("send");
    assert!(await_body(&mut bob, gid, "still in"));
    assert_eq!(leave(&mut bob, gid), ok());
}

#[test]
fn who_was_taken_out_can_leave_and_then_sees_a_new_invitation() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    let bob_a = bob.owner();
    bring_in(&mut owner, gid, &mut bob);
    owner.offboard(gid, bob_a).expect("offboard");
    assert_eq!(leave(&mut bob, gid), ok(), "there is nobody to ask, and it is gone here");
    assert!(bob.list_groups().is_empty());

    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    bring_in(&mut owner, gid, &mut bob);
    owner.offboard(gid, bob_a).expect("offboard again");
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    owner.add_member(gid, bob_a).expect("invited while the old group is still here");
    std::thread::sleep(Duration::from_millis(200));
    assert!(list(&mut bob).is_empty(), "in the group already, as far as bob knows");
    let _ = bob.poll_messages(gid);
    assert_eq!(leave(&mut bob, gid), ok());
    let inv = list_until(&mut bob, 1);
    assert_eq!(accept(&mut bob, &inv[0]["id"]), ok());
    owner.send(gid, "welcome back").expect("send");
    assert!(await_body(&mut bob, gid, "welcome back"));
}

/// The owner, bob and carol in one group, everybody up to date.
fn trio() -> (TestRelay, MemberDaemon, MemberDaemon, MemberDaemon, GroupId) {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let mut bob = member(&relay, EthWallet::generate());
    let mut carol = member(&relay, EthWallet::generate());
    bring_in(&mut owner, gid, &mut bob);
    bring_in(&mut owner, gid, &mut carol);
    settle(&mut [&mut bob, &mut carol], gid);
    (relay, owner, bob, carol, gid)
}

fn nap(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

fn in_tree(d: &MemberDaemon, gid: GroupId, a: WalletAddress) -> bool {
    mls_members(d, gid).contains(&a.0.to_vec())
}

/// Read a waiting leave request without committing the removal yet.
fn note_only(d: &mut MemberDaemon, gid: GroupId) {
    d.receive();
    let i = d
        .inbox
        .iter()
        .position(|e| e.kind == EnvelopeKind::Proposal && e.group_id == gid)
        .expect("request");
    let request = d.inbox.remove(i);
    let mls = &d.mls;
    let g = d.groups.iter_mut().find(|g| g.id == gid).unwrap();
    let r = g
        .handle
        .leave_request(mls, &request.ciphertext)
        .unwrap()
        .unwrap();
    note_leave(g, r, wall_ms());
}

#[test]
fn who_left_is_taken_out_though_the_owner_adds_somebody_before_reading_the_request() {
    let (relay, mut owner, mut bob, _carol, gid) = trio();
    let bob_a = bob.owner();
    let mut dave = member(&relay, EthWallet::generate());
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    owner.add_member(gid, dave.owner()).expect("add");
    let inv = list_until(&mut dave, 1);
    assert_eq!(accept(&mut dave, &inv[0]["id"]), ok());
    settle(&mut [&mut owner, &mut dave], gid);
    assert!(
        !wallets(&owner, gid).contains(&bob_a),
        "off the owner's list"
    );
    assert!(!in_tree(&owner, gid, bob_a), "and out of the tree");
}

#[test]
fn of_two_who_leave_at_the_same_moment_both_are_taken_out() {
    let (_relay, mut owner, mut bob, mut carol, gid) = trio();
    let (bob_a, carol_a) = (bob.owner(), carol.owner());
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    note_only(&mut owner, gid); // the owner read bob's request ...
    assert_eq!(leave(&mut carol, gid), ok()); // ... carol asks now ...
    nap(200);
    owner.finish_leaves(gid).expect("commit"); // ... and the owner commits bob's removal
    settle(&mut [&mut owner], gid);
    assert!(!in_tree(&owner, gid, bob_a));
    assert!(!in_tree(&owner, gid, carol_a), "carol too");
}

fn owner_behind(op: &str) {
    let (relay, mut owner, mut bob, mut carol, gid) = trio();
    let mut dave = member(&relay, EthWallet::generate());
    bring_in(&mut owner, gid, &mut dave);
    settle(&mut [&mut bob, &mut carol, &mut dave], gid);
    let bob_a = bob.owner();
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    carol.leave_turn_ms = 0;
    carol.poll_messages(gid).expect("poll");
    assert!(!in_tree(&carol, gid, bob_a), "carol took bob out");
    nap(200);
    // The owner comes back and acts before it polls.
    let eve = member(&relay, EthWallet::generate());
    let _ = match op {
        "add" => owner.add_member(gid, eve.owner()).map(|_| ()),
        "offboard" => owner.offboard(gid, dave.owner()),
        _ => owner.transfer_ownership(gid, carol.owner()),
    };
    settle(&mut [&mut owner, &mut carol], gid);
    let _ = owner.send(gid, "from owner");
    assert!(
        await_body(&mut carol, gid, "from owner"),
        "carol reads the owner"
    );
    carol.send(gid, "from carol").expect("send");
    assert!(
        await_body(&mut owner, gid, "from carol"),
        "the owner reads carol"
    );
}

#[test]
fn an_owner_who_is_behind_can_add() {
    owner_behind("add");
}

#[test]
fn an_owner_who_is_behind_can_offboard() {
    owner_behind("offboard");
}

#[test]
fn an_owner_who_is_behind_can_transfer() {
    owner_behind("transfer");
}

#[test]
fn after_a_crash_the_removal_is_confirmed_before_newer_mail_is_read() {
    let owner_w = EthWallet::generate();
    let seed = owner_w.secret_bytes();
    let relay = TestRelay::spawn(owner_w.address());
    let tmp = tempfile::tempdir().expect("tmp");
    let mut owner = persistent(&relay, &seed, tmp.path());
    let gid = owner.create_group("lab").expect("create");
    let mut bob = member(&relay, EthWallet::generate());
    let mut carol = member(&relay, EthWallet::generate());
    let mut dave = member(&relay, EthWallet::generate());
    for d in [&mut bob, &mut carol, &mut dave] {
        bring_in(&mut owner, gid, d);
    }
    settle(&mut [&mut bob, &mut carol, &mut dave], gid);
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    note_only(&mut owner, gid);
    let me = owner.owner();
    let mls = &owner.mls;
    let g = owner.groups.iter_mut().find(|g| g.id == gid).unwrap();
    let keys = vec![g.leaving[0].leaf_key.clone()];
    let commit = g.handle.stage_removal(mls, &keys).unwrap();
    g.unsent_commit = Some(commit.clone());
    let (epoch, to) = (g.epoch + 1, g.recipients(me));
    owner.persist_state().unwrap();
    submit_commit(owner.relay.as_mut(), gid, me, epoch, commit, to, wall_ms()).unwrap();
    drop(owner);
    // The group goes on in the new epoch: a message, dave leaves, carol takes dave out.
    settle(&mut [&mut carol, &mut dave], gid);
    assert_eq!(carol.mls_epoch(gid).unwrap(), epoch);
    carol.send(gid, "while you were gone").expect("send");
    assert_eq!(leave(&mut dave, gid), ok());
    nap(200);
    carol.leave_turn_ms = 0;
    carol.poll_messages(gid).expect("poll");
    assert_eq!(carol.mls_epoch(gid).unwrap(), epoch + 1);

    let mut owner = persistent(&relay, &seed, tmp.path());
    nap(200);
    assert!(
        await_body(&mut owner, gid, "while you were gone"),
        "what came meanwhile is read"
    );
    settle(&mut [&mut owner], gid);
    assert_eq!(
        owner.mls_epoch(gid).unwrap(),
        epoch + 1,
        "the owner follows the group"
    );
    carol.send(gid, "still with us?").expect("send");
    assert!(await_body(&mut owner, gid, "still with us?"));
}

#[test]
fn while_a_removal_cannot_be_confirmed_newer_mail_waits() {
    // As above, but the owner polls while it cannot learn what became of its Commit.
    let (_relay, mut owner, mut bob, mut carol, gid) = trio();
    let me = owner.owner();
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    note_only(&mut owner, gid);
    let mls = &owner.mls;
    let g = owner.groups.iter_mut().find(|g| g.id == gid).unwrap();
    let keys = vec![g.leaving[0].leaf_key.clone()];
    let commit = g.handle.stage_removal(mls, &keys).unwrap();
    g.unsent_commit = Some(commit.clone());
    let (epoch, to) = (g.epoch + 1, g.recipients(me));
    submit_commit(owner.relay.as_mut(), gid, me, epoch, commit, to, wall_ms()).unwrap();
    settle(&mut [&mut carol], gid);
    carol.send(gid, "in the new epoch").unwrap();
    nap(200);
    owner.receive(); // it is in the inbox, and then the link goes
    owner.relay.mark_down("test");
    for _ in 0..3 {
        let _ = owner.poll_messages(gid);
    }
    for _ in 0..100 {
        if owner.relay_connected() {
            break;
        }
        nap(50);
    }
    owner.ensure_relay();
    assert!(await_body(&mut owner, gid, "in the new epoch"));
}

#[test]
fn a_message_from_just_before_the_removal_is_read() {
    let (_relay, mut owner, mut bob, mut carol, gid) = trio();
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    note_only(&mut owner, gid);
    carol.send(gid, "one moment earlier").unwrap();
    nap(200);
    owner.finish_leaves(gid).unwrap();
    assert!(await_body(&mut owner, gid, "one moment earlier"));
}

#[test]
fn join_group_gets_past_an_invitation_that_cannot_work() {
    let anchor = EthWallet::generate();
    let relay = TestRelay::spawn(anchor.address());
    let mut bob = member(&relay, EthWallet::generate());
    let mut inv = RawInviter::new(&relay);
    let me = inv.w.address();
    let mls = MlsMember::new(&me.0).expect("mls");
    let mut g = mls.create_group_owned_with(me.0, Suite::Pq).expect("group");
    let gid = GroupId(*blake3::hash(&g.group_id()).as_bytes());
    inv.register(gid);
    inv.invite(gid, bob.owner(), b"junk".to_vec(), Vec::new());
    let kp = inv
        .relay
        .take_key_package_for(&bob.owner(), Some(g.ciphersuite()))
        .unwrap()
        .unwrap();
    let out = g.add(&mls, &kp.key_package).expect("add");
    inv.invite(gid, bob.owner(), out.welcome, out.ratchet_tree);
    nap(300);
    let mut last = None;
    for _ in 0..4 {
        match bob.join_group(gid, "x") {
            Ok(()) => return,
            Err(e) => last = Some(e),
        }
    }
    panic!("did not join by the second: {last:?}");
}

#[test]
fn what_a_refused_leave_read_survives_a_restart() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    bring_in(&mut owner, gid, &mut bob);
    owner
        .transfer_ownership(gid, bob.owner())
        .expect("bob owns it");
    owner.send(gid, "unread").expect("send");
    nap(300);
    assert!(is_error(&leave(&mut bob, gid)), "an owner cannot leave");
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert!(
        await_body(&mut bob, gid, "unread"),
        "a refused leave keeps the message"
    );
}

#[test]
fn a_group_is_not_handed_to_somebody_who_left() {
    let (_relay, mut owner, mut bob, mut carol, gid) = trio();
    let bob_a = bob.owner();
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    let r = owner.transfer_ownership(gid, bob_a);
    carol.leave_turn_ms = 0;
    settle(&mut [&mut owner, &mut carol], gid);
    let o = carol.group_owner(gid).unwrap();
    assert!(
        wallets(&carol, gid).contains(&o),
        "transfer said {r:?}; the owner is a member"
    );
}

#[test]
fn who_is_made_owner_while_asking_to_leave_stays() {
    let (_relay, mut owner, mut bob, mut carol, gid) = trio();
    let (bob_a, me) = (bob.owner(), owner.owner());
    let mls = &bob.mls;
    let g = bob.groups.iter_mut().find(|g| g.id == gid).unwrap();
    let req = g.handle.request_leave(mls).unwrap();
    let (epoch, to) = (g.epoch, g.recipients(bob_a));
    bob.relay
        .submit_as(
            bob_a,
            Envelope {
                group_id: gid,
                epoch: EpochId(epoch),
                kind: EnvelopeKind::Proposal,
                sender: bob_a,
                recipients: to,
                ciphertext: req,
                group_seq: None,
            },
            wall_ms(),
        )
        .unwrap();
    // The owner's hand-over got to the relay right after it, unread.
    let mls = &owner.mls;
    let g = owner.groups.iter_mut().find(|g| g.id == gid).unwrap();
    let c = g.handle.transfer_owner(mls, bob_a.0).unwrap();
    let to = g.recipients(me);
    submit_commit(owner.relay.as_mut(), gid, me, epoch + 1, c, to, wall_ms()).unwrap();
    nap(200);
    assert!(
        is_error(&leave(&mut bob, gid)),
        "bob is told he cannot leave as the owner"
    );
    carol.leave_turn_ms = 0;
    settle(&mut [&mut carol, &mut bob], gid);
    assert!(in_tree(&carol, gid, bob_a), "so bob stays");
    assert!(wallets(&carol, gid).contains(&bob_a));
    bob.send(gid, "mine now").unwrap();
    assert!(await_body(&mut carol, gid, "mine now"));
}

#[test]
fn a_newer_invitation_from_the_same_sender_replaces_the_older() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let bob = persistent(&relay, &seed, tmp.path());
    owner.add_member(gid, bob.owner()).expect("first");
    owner.offboard(gid, bob.owner()).expect("taken back");
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    owner.add_member(gid, bob.owner()).expect("second");
    nap(300);
    let inv = list(&mut bob);
    assert_eq!(accept(&mut bob, &inv[0]["id"]), ok());
    owner.send(gid, "hello").expect("send");
    assert!(await_body(&mut bob, gid, "hello"), "joined by the newer one");
}

#[test]
fn messages_read_ahead_keep_their_order() {
    let (_relay, mut owner, _bob, mut carol, gid) = trio();
    for i in 0..3 {
        carol.send(gid, &format!("a{i}")).unwrap();
    }
    nap(200);
    owner.read_ahead(gid).unwrap();
    for i in 3..6 {
        carol.send(gid, &format!("a{i}")).unwrap();
    }
    nap(200);
    let got: Vec<String> = owner
        .poll_messages(gid)
        .unwrap()
        .into_iter()
        .map(|m| m.body)
        .collect();
    assert_eq!(got, ["a0", "a1", "a2", "a3", "a4", "a5"]);
    assert!(owner.poll_messages(gid).unwrap().is_empty());
}

/// The owner's own change reaches the relay when carol's removal Commit was already taken, but
/// had not reached the owner yet.
fn owner_comes_second(op: &str) {
    let (relay, mut owner, mut bob, mut carol, gid) = trio();
    let mut dave = member(&relay, EthWallet::generate());
    bring_in(&mut owner, gid, &mut dave);
    settle(&mut [&mut bob, &mut carol, &mut dave], gid);
    assert_eq!(leave(&mut bob, gid), ok());
    nap(200);
    carol.leave_turn_ms = 0;
    carol.poll_messages(gid).expect("poll");
    nap(200);
    owner.receive();
    let on_the_way = std::mem::take(&mut owner.inbox);

    let mut eve = member(&relay, EthWallet::generate());
    eve.enable_pq_mls().expect("a second key package");
    let go = |owner: &mut MemberDaemon| match op {
        "add" => owner.add_member(gid, eve.owner()).map(|_| ()),
        "offboard" => owner.offboard(gid, dave.owner()),
        _ => owner.transfer_ownership(gid, carol.owner()),
    };
    let (epoch, listed) = (owner.mls_epoch(gid).unwrap(), wallets(&owner, gid));
    go(&mut owner).expect_err("the relay took carol's");
    assert_eq!(owner.mls_epoch(gid).unwrap(), epoch, "a no changes nothing");
    assert_eq!(wallets(&owner, gid), listed);
    assert_eq!(owner.group_owner(gid), Some(owner.owner()));

    owner.inbox = on_the_way;
    settle(&mut [&mut owner], gid);
    go(&mut owner).expect("and now it works");
    settle(&mut [&mut owner, &mut carol], gid);
    assert_eq!(owner.mls_epoch(gid).unwrap(), carol.mls_epoch(gid).unwrap());
    owner.send(gid, "from owner").expect("send");
    assert!(await_body(&mut carol, gid, "from owner"));
}

#[test]
fn an_owner_whose_add_comes_second_can_add_again() {
    owner_comes_second("add");
}

#[test]
fn an_owner_whose_offboard_comes_second_can_offboard_again() {
    owner_comes_second("offboard");
}

#[test]
fn an_owner_whose_transfer_comes_second_can_transfer_again() {
    owner_comes_second("transfer");
}

#[test]
fn an_add_returns_while_the_group_is_busy() {
    let (relay, mut owner, _bob, mut carol, gid) = trio();
    let dave = member(&relay, EthWallet::generate());
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = done.clone();
    let (me, to) = (carol.owner(), vec![owner.owner()]);
    let busy = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !stop.load(std::sync::atomic::Ordering::Relaxed) && start.elapsed().as_secs() < 20 {
            let _ = carol.relay.submit_as(
                me,
                Envelope {
                    group_id: gid,
                    epoch: EpochId(0),
                    kind: EnvelopeKind::Application,
                    sender: me,
                    recipients: to.clone(),
                    ciphertext: b"unreadable".to_vec(),
                    group_seq: None,
                },
                wall_ms(),
            );
        }
    });
    nap(300);
    let start = std::time::Instant::now();
    let _ = owner.poll_messages(gid);
    owner.add_member(gid, dave.owner()).expect("add");
    let took = start.elapsed();
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    busy.join().unwrap();
    assert!(took.as_secs() < 10, "{took:?}");
}

#[test]
fn a_message_before_an_unreadable_one_is_read_and_so_is_the_one_after() {
    let (_relay, mut owner, _bob, mut carol, gid) = trio();
    carol.send(gid, "before").unwrap();
    let me = carol.owner();
    let junk = Envelope {
        group_id: gid,
        epoch: EpochId(carol.mls_epoch(gid).unwrap()),
        kind: EnvelopeKind::Application,
        sender: me,
        recipients: vec![owner.owner()],
        ciphertext: b"unreadable".to_vec(),
        group_seq: None,
    };
    carol.relay.submit_as(me, junk, wall_ms()).unwrap();
    carol.send(gid, "after").unwrap();
    nap(200);
    assert!(owner.poll_messages(gid).is_err(), "a poll still reports it");
    let got: Vec<String> = owner
        .poll_messages(gid)
        .unwrap()
        .into_iter()
        .map(|m| m.body)
        .collect();
    assert_eq!(got, ["before", "after"]);
}

#[test]
fn a_leave_deletes_the_unread_messages_too() {
    let owner_w = EthWallet::generate();
    let relay = TestRelay::spawn(owner_w.address());
    let mut owner = member(&relay, owner_w);
    let gid = owner.create_group("lab").expect("create");
    let seed = EthWallet::generate().secret_bytes();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut bob = persistent(&relay, &seed, tmp.path());
    bring_in(&mut owner, gid, &mut bob);
    owner.send(gid, "unread").expect("send");
    nap(200);
    bob.read_ahead(gid).unwrap();
    assert_eq!(bob.read_ahead.len(), 1);
    assert_eq!(leave(&mut bob, gid), ok());
    drop(bob);
    let mut bob = persistent(&relay, &seed, tmp.path());
    assert!(bob.read_ahead.is_empty());
    bring_in(&mut owner, gid, &mut bob);
    assert!(bob.poll_messages(gid).unwrap().is_empty());
}

#[test]
fn a_newer_invitation_replaces_the_older_also_when_all_places_are_taken() {
    let anchor = EthWallet::generate();
    let relay = TestRelay::spawn(anchor.address());
    let mut bob = member(&relay, EthWallet::generate());
    let mut crowd = RawInviter::new(&relay);
    for n in 0..=255u8 {
        crowd.register(GroupId([n; 32]));
        crowd.invite(GroupId([n; 32]), bob.owner(), vec![n], Vec::new());
    }
    let full = list_until(&mut bob, 256);
    crowd.invite(GroupId([3; 32]), bob.owner(), b"newer".to_vec(), Vec::new());
    nap(200);
    let now = list(&mut bob);
    assert_eq!(now.len(), 256);
    assert_eq!(now[255]["group"], full[3]["group"]);
    assert_ne!(now[255]["id"], full[3]["id"]);
    assert!(!now.contains(&full[3]));
}

/// `d` and `other` can still read each other.
fn still_together(d: &mut MemberDaemon, other: &mut MemberDaemon, gid: GroupId) {
    settle(&mut [d, other], gid);
    d.send(gid, "one way").expect("send");
    assert!(await_body(other, gid, "one way"));
    other.send(gid, "and back").expect("send");
    assert!(await_body(d, gid, "and back"));
}

#[test]
fn a_change_while_the_relay_is_away_changes_nothing() {
    let (_relay, mut owner, bob, mut carol, gid) = trio();
    // A link whose relay is gone, in place of the owner's own for the two calls.
    let gone = TestRelay::spawn(owner.owner());
    let away = WsRelay::connect_insecure(&gone.url).expect("connect");
    drop(gone);
    for _ in 0..100 {
        if !away.is_connected() {
            break;
        }
        nap(50);
    }
    assert!(!away.is_connected());
    let link = std::mem::replace(&mut owner.relay, Box::new(away));
    owner.offboard(gid, bob.owner()).expect_err("away");
    owner
        .transfer_ownership(gid, bob.owner())
        .expect_err("away");
    owner.relay = link;
    still_together(&mut owner, &mut carol, gid);
}

#[test]
fn an_offboard_the_relay_does_not_allow_changes_nothing() {
    // The relay lets the group's creator offboard, not whoever owns it later.
    let (_relay, mut owner, bob, mut carol, gid) = trio();
    owner.transfer_ownership(gid, carol.owner()).expect("hand over");
    settle(&mut [&mut carol], gid);
    carol.offboard(gid, bob.owner()).expect_err("not allowed");
    still_together(&mut carol, &mut owner, gid);
}

#[test]
fn an_add_that_comes_second_to_an_offboard_changes_nothing() {
    // The relay refuses it for the recipient who is gone, before it looks at the epoch.
    let (creator_w, second_w) = (EthWallet::generate(), EthWallet::generate());
    let relay = TestRelay::spawn(second_w.address());
    let mut creator = member(&relay, creator_w);
    let mut second = member(&relay, second_w);
    let mut dave = member(&relay, EthWallet::generate());
    let gid = creator.create_group("lab").expect("create");
    bring_in(&mut creator, gid, &mut second);
    bring_in(&mut creator, gid, &mut dave);
    settle(&mut [&mut second, &mut dave], gid);
    second.offboard(gid, dave.owner()).expect("offboard");
    nap(200);
    creator.receive();
    let on_the_way = std::mem::take(&mut creator.inbox);
    let eve = member(&relay, EthWallet::generate());
    creator.add_member(gid, eve.owner()).expect_err("second");
    creator.inbox = on_the_way;
    still_together(&mut creator, &mut second, gid);
}

#[test]
fn of_two_invitations_for_the_last_place_the_newer_is_shown() {
    let anchor = EthWallet::generate();
    let relay = TestRelay::spawn(anchor.address());
    let mut bob = member(&relay, EthWallet::generate());
    let mut crowd = RawInviter::new(&relay);
    for n in 0..255u8 {
        crowd.register(GroupId([n; 32]));
        crowd.invite(GroupId([n; 32]), bob.owner(), vec![n], Vec::new());
    }
    list_until(&mut bob, 255);
    let last = GroupId([255; 32]);
    crowd.register(last);
    crowd.invite(last, bob.owner(), b"older".to_vec(), Vec::new());
    crowd.invite(last, bob.owner(), b"newer".to_vec(), Vec::new());
    nap(200);
    assert_eq!(list(&mut bob).len(), 256);
    let shown = bob.waiting().find(|e| e.group_id == last).expect("listed");
    assert_eq!(shown.ciphertext, b"newer");
}

#[test]
fn a_change_while_the_relay_is_paused_changes_nothing() {
    let (relay, mut owner, bob, mut carol, gid) = trio();
    let (epoch, listed) = (owner.mls_epoch(gid).unwrap(), wallets(&owner, gid));
    relay.pause(true);
    owner.offboard(gid, bob.owner()).expect_err("paused");
    owner
        .transfer_ownership(gid, bob.owner())
        .expect_err("paused");
    assert_eq!(owner.mls_epoch(gid).unwrap(), epoch);
    assert_eq!(wallets(&owner, gid), listed);
    assert_eq!(owner.group_owner(gid), Some(owner.owner()));
    relay.pause(false);
    still_together(&mut owner, &mut carol, gid);
}

/// What `never_taken` goes by, held against the relay's own errors and the client's wrapping of
/// them: if one of these texts changes at the relay, this fails.
#[test]
fn a_refusal_is_told_from_an_uncertain_answer_by_the_relays_own_words() {
    use comms_relay::ws::WsError;
    use comms_relay::RelayError;
    let over_the_wire = |e: &RelayError| WsError::Server(e.to_string()).to_string();
    let epochs = [
        RelayError::EpochAlreadyCommitted { epoch: 7 },
        RelayError::NonContiguousEpoch {
            expected: 7,
            got: 9,
        },
    ];
    let refusals = [
        RelayError::NotAuthenticated,
        RelayError::NotAuthorized,
        RelayError::GroupUnknown,
        RelayError::NotAMember,
        RelayError::RecipientNotAMember,
        RelayError::TooManyRecipients { count: 2, max: 1 },
        RelayError::CiphertextTooLarge { size: 2, max: 1 },
    ];
    for e in epochs.iter().chain(&refusals) {
        assert!(never_taken(&e.to_string()), "{e}");
        assert!(never_taken(&over_the_wire(e)), "{e}");
    }
    for e in &epochs {
        assert!(epoch_taken(&e.to_string()) && epoch_taken(&over_the_wire(e)), "{e}");
    }
    for e in &refusals {
        assert!(!epoch_taken(&over_the_wire(e)), "{e}");
    }
    // The relay may have stored the Commit before it met one of these, or the answer is lost.
    let corrupt = RelayError::CorruptKey;
    for uncertain in [
        corrupt.to_string(),
        over_the_wire(&corrupt),
        WsError::Closed.to_string(),
        WsError::Protocol("expected Ack").to_string(),
        "the relay did not answer within 3000 ms; reconnecting".to_string(),
        "server error: store: unknown group".to_string(),
    ] {
        assert!(!never_taken(&uncertain), "{uncertain}");
    }
}

/// The refusals the relay's socket layer words itself, as they really arrive.
#[test]
fn what_a_paused_relay_or_an_unknown_caller_is_told_counts_as_a_refusal() {
    let w = EthWallet::generate();
    let relay = TestRelay::spawn(w.address());
    let mut link = WsRelay::connect_insecure(&relay.url).expect("connect");
    let mut commit = || {
        let (gid, me) = (GroupId([1; 32]), w.address());
        match submit_commit(&mut link, gid, me, 1, b"c".to_vec(), vec![], wall_ms()) {
            Err(DaemonError::Relay(e)) => e,
            other => panic!("not refused: {other:?}"),
        }
    };
    let e = commit();
    assert_eq!(relay_said(&e), "not authenticated");
    assert!(never_taken(&e));
    relay.pause(true);
    let e = commit();
    assert_eq!(relay_said(&e), "relay is paused");
    assert!(never_taken(&e));
}
