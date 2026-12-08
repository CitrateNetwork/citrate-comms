// comms-member-daemon — increment 1 tests. Real MLS: no fixtures, no stubs.
//
// The round-trip proves the whole path end-to-end: the owner creates a group, adds a second
// member (real MLS commit + welcome), that member joins and sends an ENCRYPTED message through the
// in-process relay, and the owner drains its mailbox and DECRYPTS it. If the crypto or the relay
// wiring were wrong, the plaintext would not come back.

use super::*;

#[test]
fn owner_creates_group_and_lists_it() {
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon up");
    let gid = d.create_group("deals").expect("create");
    let groups = d.list_groups();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, gid);
    assert_eq!(groups[0].1, "deals");
}

#[test]
fn owner_adds_a_member_who_sends_a_message_the_owner_decrypts() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    let gid = owner.create_group("deals").expect("create");

    // A second member comes up: wallet + MLS identity, and publishes a key package + logs in to
    // the SAME relay (the owner's in-process relay) so the owner can add them.
    let bob_w = EthWallet::generate();
    let bob_m = MlsMember::new(&bob_w.address().0).expect("bob mls");
    {
        let relay = owner.relay_mut();
        login(relay, &bob_w, domain, 2000).expect("bob login");
        publish_current_kps(relay, &bob_w, &bob_m, domain, 2001).expect("bob kp");
    }

    // The owner adds bob — real MLS commit + welcome.
    let add = owner.add_member(gid, bob_w.address()).expect("add bob");
    assert_eq!(add.member, bob_w.address());

    // Bob joins from the welcome material and sends an encrypted message to the group.
    let mut bob_g = bob_m
        .join(&add.welcome, &add.ratchet_tree)
        .expect("bob joins");
    let ct = bob_g.send(&bob_m, b"hello owner").expect("bob encrypts");
    let owner_addr = owner.owner();
    owner
        .relay_mut()
        .submit_as(
            bob_w.address(),
            Envelope {
                group_id: gid,
                epoch: EpochId(1),
                kind: EnvelopeKind::Application,
                sender: bob_w.address(),
                recipients: vec![owner_addr],
                ciphertext: ct,
                group_seq: None,
            },
            3000,
        )
        .expect("bob submits");

    // The owner drains + decrypts — the plaintext must come back through real MLS.
    let msgs = owner.poll_messages(gid).expect("owner polls");
    assert_eq!(msgs.len(), 1, "got {msgs:?}");
    assert_eq!(msgs[0].body, "hello owner");
    assert_eq!(msgs[0].sender, bob_w.address());
    assert_eq!(msgs[0].group, gid);
}

/// Publish what a current member publishes (owner decision 8): a classic KeyPackage while classic
/// groups may be used, then a PQ one.
fn publish_current_kps(
    relay: &mut dyn Relay,
    w: &EthWallet,
    m: &MlsMember,
    domain: &str,
    now: u64,
) -> Result<(), DaemonError> {
    let mut n = now;
    publish_member_kps(relay, w, m, domain, &mut n, &SuitePolicy::default())
}

/// A policy that opts out of PQ for new groups (allowed only until the cutoff).
fn opted_out() -> SuitePolicy {
    SuitePolicy {
        pq_default: false,
        ..SuitePolicy::default()
    }
}

/// A policy whose classic cutoff has passed.
fn after_cutoff() -> SuitePolicy {
    SuitePolicy {
        pq_default: false,
        classic_cutoff_ms: 0,
    }
}

/// Publish `member_w`'s key package to the owner's relay and add them to `gid` (real MLS).
fn onboard_member(owner: &mut MemberDaemon, domain: &str, gid: GroupId, member_w: &EthWallet) {
    let m = MlsMember::new(&member_w.address().0).expect("member mls");
    {
        let relay = owner.relay_mut();
        login(relay, member_w, domain, 2000).expect("member login");
        publish_current_kps(relay, member_w, &m, domain, 2001).expect("member kp");
    }
    owner.add_member(gid, member_w.address()).expect("add member");
}

/// The effective role of `who` in a roster listing, if present.
fn role_in(roster: &[(WalletAddress, Role)], who: WalletAddress) -> Option<Role> {
    roster.iter().find(|(a, _)| *a == who).map(|(_, r)| *r)
}

#[test]
fn roster_reflects_add_and_offboard_with_effective_roles() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    let owner_addr = owner.owner();
    let gid = owner.create_group("deals").expect("create");
    // Fresh group: just the owner, as Owner.
    assert_eq!(owner.roster(gid).unwrap(), vec![(owner_addr, Role::Owner)]);

    let bob = EthWallet::generate();
    onboard_member(&mut owner, domain, gid, &bob);
    // A freshly-added member defaults to Member.
    assert_eq!(role_in(&owner.roster(gid).unwrap(), bob.address()), Some(Role::Member));

    // Offboard bob — real MLS remove + relay atomic offboard; roster returns to just the owner.
    owner.offboard(gid, bob.address()).expect("offboard");
    assert_eq!(owner.roster(gid).unwrap(), vec![(owner_addr, Role::Owner)]);
    // A second offboard of a non-member is an honest error, never a panic.
    assert!(matches!(
        owner.offboard(gid, bob.address()),
        Err(DaemonError::NoMember(_))
    ));
}

#[test]
fn assign_role_applies_an_owner_signed_grant_and_rejects_a_forgery() {
    let domain = "relay.test";
    // The daemon VERIFIES ONLY (Rule 3): the OWNER signs the grant (here, up front — the ceremony
    // does this in prod); the daemon never signs. Sign with scope=None so it can be minted before
    // the group id exists.
    let owner_w = EthWallet::generate();
    let bob = EthWallet::generate();
    let grant =
        rbac::sign_role_assertion(&owner_w, Role::Owner, bob.address(), Role::Admin, None, None)
            .expect("owner signs grant");
    // A forgery: an attacker signs but claims the owner as issuer.
    let attacker = EthWallet::generate();
    let mut forged =
        rbac::sign_role_assertion(&attacker, Role::Owner, bob.address(), Role::Admin, None, None)
            .expect("attacker signs");
    forged.issuer = owner_w.address();

    let mut owner = MemberDaemon::new(owner_w, domain, 1000).expect("owner up");
    let gid = owner.create_group("deals").expect("create");
    onboard_member(&mut owner, domain, gid, &bob);

    // The forgery is rejected (signature doesn't recover to the claimed issuer); role unchanged.
    assert!(matches!(owner.assign_role(gid, &forged), Err(DaemonError::Rbac(_))));
    assert_eq!(role_in(&owner.roster(gid).unwrap(), bob.address()), Some(Role::Member));

    // The genuine owner-signed grant applies.
    owner.assign_role(gid, &grant).expect("assign admin");
    assert_eq!(role_in(&owner.roster(gid).unwrap(), bob.address()), Some(Role::Admin));
}

#[test]
fn revoke_role_demotes_via_a_signed_assertion() {
    let domain = "relay.test";
    let owner_w = EthWallet::generate();
    let bob = EthWallet::generate();
    let grant =
        rbac::sign_role_assertion(&owner_w, Role::Owner, bob.address(), Role::Admin, None, None)
            .expect("grant");
    let demote =
        rbac::sign_role_assertion(&owner_w, Role::Owner, bob.address(), Role::Member, None, None)
            .expect("demote");

    let mut owner = MemberDaemon::new(owner_w, domain, 1000).expect("owner up");
    let gid = owner.create_group("deals").expect("create");
    onboard_member(&mut owner, domain, gid, &bob);
    owner.assign_role(gid, &grant).expect("assign");
    assert_eq!(role_in(&owner.roster(gid).unwrap(), bob.address()), Some(Role::Admin));

    owner.revoke_role(gid, &demote).expect("revoke");
    assert_eq!(role_in(&owner.roster(gid).unwrap(), bob.address()), Some(Role::Member));
}

#[test]
fn add_member_without_a_published_key_package_is_an_honest_error() {
    let mut owner = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("owner up");
    let gid = owner.create_group("deals").expect("create");
    let stranger = EthWallet::generate().address();
    let r = owner.add_member(gid, stranger);
    assert!(matches!(r, Err(DaemonError::NoKeyPackage(_))), "got {r:?}");
}

// ── Issue #3: durable MLS + group persistence across a full daemon restart ──

#[test]
fn groups_survive_a_full_restart_and_stay_usable() {
    let domain = "relay.test";
    let tmp = tempfile::tempdir().expect("tmp dir");
    let state_dir = tmp.path().join("state");

    // A STABLE identity: the seed is the anchor across restarts.
    let wallet = EthWallet::generate();
    let seed = wallet.secret_bytes();
    let owner_addr = wallet.address();

    // ── Boot 1: create a group and add bob (real MLS commit → epoch 1), then drop. ──
    let (gid, epoch_before);
    {
        let mut owner =
            MemberDaemon::new_persistent(wallet, domain, 1000, state_dir.clone(), &seed)
                .expect("owner boot 1");
        gid = owner.create_group("deals").expect("create");
        let bob = EthWallet::generate();
        onboard_member(&mut owner, domain, gid, &bob);
        epoch_before = owner.mls_epoch(gid).expect("epoch");
        assert_eq!(epoch_before, 1, "one add ⇒ MLS epoch 1");
        assert_eq!(owner.list_groups().len(), 1);
        assert_eq!(role_in(&owner.roster(gid).unwrap(), bob.address()), Some(Role::Member));
    } // daemon (and its ephemeral in-process relay) dropped — a full shutdown.

    // The encrypted state file was written.
    assert!(
        state_dir.join(crate::persist::STATE_FILE_NAME).exists(),
        "state file must be written"
    );

    // ── Boot 2: a FRESH daemon (new process, new in-process relay), same seed + dir. ──
    let wallet2 = EthWallet::from_secret_key(&seed).expect("re-derive wallet");
    assert_eq!(wallet2.address(), owner_addr);
    // A SUCCESSFUL boot is itself a signer-liveness proof: `build` re-publishes a fresh
    // KeyPackage, which the RESTORED signer must sign and the restored provider must build.
    let owner2 = MemberDaemon::new_persistent(wallet2, domain, 9000, state_dir.clone(), &seed)
        .expect("owner boot 2 (restart)");

    // (1) The group came back WITHOUT any re-create — the primary bug in #3.
    let groups = owner2.list_groups();
    assert_eq!(groups.len(), 1, "groups must survive the restart, got {groups:?}");
    assert_eq!(groups[0].0, gid);
    assert_eq!(groups[0].1, "deals");

    // (2) The daemon roster (bob included, roles preserved) survived.
    let roster = owner2.roster(gid).expect("roster");
    assert_eq!(role_in(&roster, owner_addr), Some(Role::Owner));
    assert_eq!(roster.len(), 2, "owner + bob must be restored, got {roster:?}");

    // (3) The reloaded OpenMLS group is real and at the SAME epoch — proof the epoch
    //     secrets deserialized, not just the registry counter (`MlsGroup::load` worked).
    assert_eq!(
        owner2.mls_epoch(gid).expect("epoch after restart"),
        epoch_before,
        "the restored MLS group must be at the pre-restart epoch"
    );

    // (4) It persists again across a SECOND restart (idempotent rehydrate → re-persist).
    drop(owner2);
    let wallet3 = EthWallet::from_secret_key(&seed).expect("re-derive");
    let owner3 = MemberDaemon::new_persistent(wallet3, domain, 20000, state_dir.clone(), &seed)
        .expect("owner boot 3");
    assert_eq!(owner3.roster(gid).expect("roster").len(), 2);
    assert_eq!(owner3.mls_epoch(gid).expect("epoch"), epoch_before);
}

#[test]
fn restart_with_the_wrong_seed_fails_closed() {
    let domain = "relay.test";
    let tmp = tempfile::tempdir().expect("tmp dir");
    let state_dir = tmp.path().join("state");

    let wallet = EthWallet::generate();
    let seed = wallet.secret_bytes();
    {
        let mut owner =
            MemberDaemon::new_persistent(wallet, domain, 1000, state_dir.clone(), &seed)
                .expect("owner boot 1");
        owner.create_group("deals").expect("create");
    }

    // A DIFFERENT identity pointed at the same state dir must NOT silently start empty:
    // the AEAD key is derived from the seed, so decryption fails and the daemon errors.
    let attacker = EthWallet::generate();
    let bad_seed = attacker.secret_bytes();
    let r = MemberDaemon::new_persistent(attacker, domain, 5000, state_dir.clone(), &bad_seed);
    assert!(
        matches!(r, Err(DaemonError::Persist(_))),
        "a wrong-seed restart must fail closed, got {:?}",
        r.as_ref().map(|_| "Ok")
    );
}

#[test]
fn relay_status_op_reports_connected_for_the_in_process_relay() {
    // Flag-A — the health query maps straight to Relay::is_connected. The in-process relay is always
    // local-up, so a fresh daemon answers relayStatus{connected:true}. (A networked WsRelay overrides
    // is_connected with a live challenge round-trip; a dropped link answers connected:false.)
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon up");
    assert!(d.relay_connected(), "in-process relay is always connected");
    match crate::ipc::handle_request(&mut d, crate::ipc::Request::RelayStatus) {
        crate::ipc::Response::RelayStatus { connected, .. } => assert!(connected),
        other => panic!("expected RelayStatus, got {other:?}"),
    }
}

// ── GC-1 / comms#3: the sender ratchet is persisted before the relay sees the message ──

/// An in-process relay whose `submit_as` can be made to fail, standing in for a relay that took
/// the message but whose answer never arrived (or a daemon killed right after submitting).
struct FlakySubmitRelay {
    inner: crate::relay::InProcessRelay,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// L9-WP09 review (R5 N2): answer a PQ take with a classic package, as a lying relay would.
    lie_about_suite: bool,
}

impl crate::relay::Relay for FlakySubmitRelay {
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
    fn take_key_package_for(
        &mut self,
        wallet: &WalletAddress,
        suite: Option<u16>,
    ) -> Result<Option<comms_proto::KeyPackagePublication>, String> {
        if self.lie_about_suite && suite.is_some() {
            return self.inner.take_key_package(wallet);
        }
        self.inner.take_key_package_for(wallet, suite)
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
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("relay answer lost".into());
        }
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
        self.inner.fetch(wallet)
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
fn send_persists_the_advanced_ratchet_even_when_the_relay_answer_is_lost() {
    // `create_message` advances the sender's message generation. If the relay accepted the
    // ciphertext but its answer was lost (or the daemon died right after submitting), a restart
    // from a snapshot taken BEFORE that advance would encrypt the next message under the same
    // generation again. So the snapshot is written before the relay is called.
    let domain = "relay.test";
    let tmp = tempfile::tempdir().expect("tmp dir");
    let state_dir = tmp.path().join("state");
    let wallet = EthWallet::generate();
    let seed = wallet.secret_bytes();
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let relay = FlakySubmitRelay {
        inner: crate::relay::InProcessRelay::new(domain, wallet.address()).expect("relay"),
        fail: fail.clone(),
        lie_about_suite: false,
    };
    let mut d = MemberDaemon::new_with_relay_persistent(
        wallet,
        Box::new(relay),
        domain,
        1000,
        state_dir.clone(),
        &seed,
    )
    .expect("daemon");
    let gid = d.create_group("deals").expect("create");
    let file = state_dir.join(crate::persist::STATE_FILE_NAME);
    let before = std::fs::read(&file).expect("state file");

    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(d.send(gid, "lost answer").is_err(), "the send reports the relay failure");
    let after = std::fs::read(&file).expect("state file");
    assert_ne!(
        before, after,
        "the advanced ratchet must be on disk even though the relay call failed"
    );
}

// ── GC-2: groups from before the owner extension ──

#[test]
fn a_group_without_an_owner_extension_reports_role_grants_not_available() {
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon");
    let gid = d.create_group_without_owner_for_test("legacy").expect("legacy group");
    assert_eq!(d.group_owner(gid), None);
    let err = d
        .grant_role(gid, d.owner(), Role::Admin, None)
        .expect_err("refused");
    assert!(err.to_string().contains("role grants not available"), "{err}");
}

#[test]
fn a_grant_message_round_trips_and_ordinary_text_is_not_a_grant() {
    let w = EthWallet::generate();
    let a = rbac::sign_role_assertion(&w, Role::Owner, w.address(), Role::Admin, Some(GroupId([1; 32])), None)
        .expect("sign");
    let msg = crate::grants::encode_grant_message(&a);
    assert!(msg.is_ascii(), "older daemons decode it as UTF-8 text");
    assert_eq!(crate::grants::decode_grant_message(&msg).expect("is a grant").expect("decodes"), a);
    assert!(crate::grants::decode_grant_message("hello").is_none());
    assert!(crate::grants::decode_grant_message("\u{0}citrate:role-grant:v1:@@@").expect("prefixed").is_err());
}

#[test]
fn the_grant_role_ipc_reaches_the_daemon_and_reports_its_refusal() {
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon");
    let gid = d.create_group_without_owner_for_test("legacy").expect("legacy group");
    let req: crate::ipc::Request = serde_json::from_value(serde_json::json!({
        "op": "grantRole",
        "group": hex::encode(gid.0),
        "member": format!("0x{}", hex::encode(d.owner().0)),
        "role": "Admin",
    }))
    .expect("the IPC shape decodes");
    match crate::ipc::handle_request(&mut d, req) {
        crate::ipc::Response::Error { message } => {
            assert!(message.contains("role grants not available"), "{message}")
        }
        other => panic!("expected the refusal, got {other:?}"),
    }
}

// ── L4-WP05: durable roster names ──

#[test]
fn names_survive_restart() {
    let domain = "relay.test";
    let tmp = tempfile::tempdir().expect("tmp dir");
    let state_dir = tmp.path().join("state");
    let wallet = EthWallet::generate();
    let seed = wallet.secret_bytes();
    let owner_addr = wallet.address();
    let bob = EthWallet::generate();
    let gid;
    {
        let mut owner =
            MemberDaemon::new_persistent(wallet, domain, 1000, state_dir.clone(), &seed)
                .expect("boot 1");
        gid = owner.create_group("garden").expect("create");
        onboard_member(&mut owner, domain, gid, &bob);
        owner.set_name(gid, Some("Maya")).expect("name");
        owner.set_nick(gid, bob.address(), Some("Gardener")).expect("nick");
    }
    let wallet2 = EthWallet::from_secret_key(&seed).expect("re-derive wallet");
    let owner2 = MemberDaemon::new_persistent(wallet2, domain, 9000, state_dir, &seed)
        .expect("boot 2 (restart)");
    let rows = owner2.roster_names(gid).expect("roster");
    let me = rows.iter().find(|r| r.wallet == owner_addr).expect("owner row");
    assert_eq!(me.name.as_deref(), Some("Maya"));
    let b = rows.iter().find(|r| r.wallet == bob.address()).expect("bob row");
    assert_eq!(b.nick.as_deref(), Some("Gardener"));
    assert_eq!(b.nick_by, Some(owner_addr));
    assert_eq!(b.role, Role::Member);
}

/// Application envelopes waiting in `who`'s mailbox on the owner's in-process relay (drained).
fn apps_for(owner: &mut MemberDaemon, who: WalletAddress) -> usize {
    owner
        .relay_mut()
        .fetch(&who)
        .iter()
        .filter(|e| e.kind == EnvelopeKind::Application)
        .count()
}

#[test]
fn resend_rate_limited_once_per_epoch() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    let gid = owner.create_group("garden").expect("create");
    owner.set_name(gid, Some("Maya")).expect("name");
    // Adding bob is a new epoch: the owner re-sends its name once, after the Add commit.
    let bob = EthWallet::generate();
    onboard_member(&mut owner, domain, gid, &bob);
    assert_eq!(apps_for(&mut owner, bob.address()), 1, "one name re-send reaches the joiner");
    // A second trigger in the same epoch sends nothing.
    assert_eq!(owner.maybe_resend_names(gid).expect("resend"), 0);
    assert_eq!(apps_for(&mut owner, bob.address()), 0);
    // The next Add is a new epoch, so the names go out once more.
    let carol = EthWallet::generate();
    onboard_member(&mut owner, domain, gid, &carol);
    assert_eq!(apps_for(&mut owner, carol.address()), 1);
    assert_eq!(owner.maybe_resend_names(gid).expect("resend"), 0);
    // A member with nothing to say sends nothing at all.
    let mut quiet = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("quiet up");
    let qg = quiet.create_group("q").expect("create");
    let dave = EthWallet::generate();
    onboard_member(&mut quiet, domain, qg, &dave);
    assert_eq!(apps_for(&mut quiet, dave.address()), 0);
}

#[test]
fn set_name_refuses_a_name_that_breaks_the_rules() {
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon");
    let gid = d.create_group("garden").expect("create");
    assert!(d.set_name(gid, Some(&"x".repeat(41))).is_err());
    assert!(d.set_name(gid, Some("A\u{1}cname1:")).is_err());
    let me = d.owner();
    let row = d.roster_names(gid).expect("roster").into_iter().find(|r| r.wallet == me);
    assert_eq!(row.and_then(|r| r.name), None, "nothing was applied");
}

// ── L4-WP06: real send times inside MLS ──

/// Onboard `w` into `gid` and join it from the welcome, keeping its raw MLS member and group
/// handle so the test can speak as that member (an older or newer client than this daemon).
fn onboard_and_join(
    owner: &mut MemberDaemon,
    domain: &str,
    gid: GroupId,
    w: &EthWallet,
) -> (MlsMember, GroupHandle) {
    let m = MlsMember::new(&w.address().0).expect("member mls");
    {
        let relay = owner.relay_mut();
        login(relay, w, domain, 2000).expect("member login");
        publish_current_kps(relay, w, &m, domain, 2001).expect("member kp");
    }
    let add = owner.add_member(gid, w.address()).expect("add member");
    let g = m.join(&add.welcome, &add.ratchet_tree).expect("member joins");
    (m, g)
}

/// `w` encrypts `plaintext` under its own MLS group state and submits it to the owner.
fn submit_from(
    owner: &mut MemberDaemon,
    gid: GroupId,
    w: &EthWallet,
    m: &MlsMember,
    g: &mut GroupHandle,
    plaintext: &[u8],
) {
    let ct = g.send(m, plaintext).expect("member encrypts");
    let to = owner.owner();
    owner
        .relay_mut()
        .submit_as(
            w.address(),
            Envelope {
                group_id: gid,
                epoch: EpochId(g.epoch()),
                kind: EnvelopeKind::Application,
                sender: w.address(),
                recipients: vec![to],
                ciphertext: ct,
                group_seq: None,
            },
            3000,
        )
        .expect("member submits");
}

/// The application plaintexts waiting for `who`, decrypted with its own MLS state.
fn decrypt_apps_for(
    owner: &mut MemberDaemon,
    who: WalletAddress,
    m: &MlsMember,
    g: &mut GroupHandle,
) -> Vec<String> {
    owner
        .relay_mut()
        .fetch(&who)
        .into_iter()
        .filter(|e| e.kind == EnvelopeKind::Application)
        .map(|e| {
            let r = g.receive(m, &e.ciphertext).expect("member decrypts");
            String::from_utf8(r.plaintext).expect("utf-8")
        })
        .collect()
}

#[test]
fn framed_message_reports_the_sender_time_through_mls() {
    // Ben runs a framing client: his MLS plaintext is a Frame { sent_at_ms, body }. Ana's daemon
    // decrypts it and reports the body, Ben's send time, and her own decrypt time.
    let domain = "relay.test";
    let mut ana = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("ana up");
    let gid = ana.create_group("garden").expect("create");
    let ben = EthWallet::generate();
    let (ben_m, mut ben_g) = onboard_and_join(&mut ana, domain, gid, &ben);
    let sent_at = 1_764_340_265_000; // 2025-11-28T14:31:05Z
    let wire = crate::frame::encode_frame_message(&crate::frame::Frame {
        sent_at_ms: sent_at,
        body: "hello".into(),
    })
    .expect("encodes");
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, wire.as_bytes());

    let msgs = ana.poll_messages(gid).expect("ana polls");
    assert_eq!(msgs.len(), 1, "got {msgs:?}");
    assert_eq!(msgs[0].body, "hello");
    assert_eq!(msgs[0].sender, ben.address(), "attributed from the MLS credential");
    assert_eq!(msgs[0].sent_at_ms, Some(sent_at));
}

#[test]
fn unframed_message_from_an_older_member_has_null_sent_at() {
    let domain = "relay.test";
    let mut ana = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("ana up");
    let gid = ana.create_group("garden").expect("create");
    let ben = EthWallet::generate();
    let (ben_m, mut ben_g) = onboard_and_join(&mut ana, domain, gid, &ben);
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, b"hello");

    let msgs = ana.poll_messages(gid).expect("ana polls");
    assert_eq!(msgs.len(), 1, "got {msgs:?}");
    assert_eq!(msgs[0].body, "hello", "passed through exactly as today");
    assert_eq!(msgs[0].sent_at_ms, None, "no sender time is invented");
}

#[test]
fn malformed_frame_from_a_member_is_shown_as_text_not_dropped() {
    let domain = "relay.test";
    let mut ana = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("ana up");
    let gid = ana.create_group("garden").expect("create");
    let ben = EthWallet::generate();
    let (ben_m, mut ben_g) = onboard_and_join(&mut ana, domain, gid, &ben);
    let raw = format!("{}zz", crate::frame::FRAME_PREFIX);
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, raw.as_bytes());
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, b"after");

    let msgs = ana.poll_messages(gid).expect("ana polls");
    let bodies: Vec<&str> = msgs.iter().map(|m| m.body.as_str()).collect();
    assert_eq!(bodies, vec![raw.as_str(), "after"], "neither message is lost");
    assert_eq!(msgs[0].sent_at_ms, None);
}

#[test]
fn received_at_is_decrypt_time() {
    let domain = "relay.test";
    let mut ana = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("ana up");
    let gid = ana.create_group("garden").expect("create");
    let ben = EthWallet::generate();
    let (ben_m, mut ben_g) = onboard_and_join(&mut ana, domain, gid, &ben);
    // Ben claims a send time far in the past; Ana's receive time is her own clock at decrypt.
    let wire = crate::frame::encode_frame_message(&crate::frame::Frame {
        sent_at_ms: 1_000,
        body: "old claim".into(),
    })
    .expect("encodes");
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, wire.as_bytes());
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, b"unframed");
    let submitted = wall_ms();
    std::thread::sleep(std::time::Duration::from_millis(25));

    let before = wall_ms();
    let msgs = ana.poll_messages(gid).expect("ana polls");
    let after = wall_ms();
    assert_eq!(msgs.len(), 2, "got {msgs:?}");
    for m in &msgs {
        assert!(
            before <= m.received_at_ms && m.received_at_ms <= after,
            "received_at {} is outside the decrypt window [{before}, {after}]",
            m.received_at_ms
        );
        assert!(m.received_at_ms > submitted, "not the submit time");
    }
    assert_eq!(msgs[0].sent_at_ms, Some(1_000), "the sender's claim is reported as sent, not received");
    assert_eq!(msgs[1].sent_at_ms, None);
}

#[test]
fn relay_envelope_bytes_unchanged_in_shape() {
    // The relay sees no time field it did not see before: the send time lives inside the MLS
    // ciphertext. Exhaustive destructuring makes a new Envelope field a compile error here.
    let domain = "relay.test";
    let mut ana = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("ana up");
    let gid = ana.create_group("garden").expect("create");
    let ben = EthWallet::generate();
    let _ben_join = onboard_and_join(&mut ana, domain, gid, &ben);
    ana.send(gid, "hello").expect("send");
    let envs: Vec<Envelope> = ana
        .relay_mut()
        .fetch(&ben.address())
        .into_iter()
        .filter(|e| e.kind == EnvelopeKind::Application)
        .collect();
    assert_eq!(envs.len(), 1);
    let Envelope {
        group_id,
        epoch: _,
        kind,
        sender,
        recipients,
        ciphertext,
        group_seq: _,
    } = envs[0].clone();
    assert_eq!(group_id, gid);
    assert_eq!(kind, EnvelopeKind::Application);
    assert_eq!(sender, ana.owner());
    assert_eq!(recipients, vec![ben.address()]);
    let needle = crate::frame::FRAME_PREFIX.as_bytes();
    assert!(
        !ciphertext.windows(needle.len()).any(|w| w == needle),
        "the frame never appears outside MLS"
    );
}

#[test]
fn grant_and_name_messages_are_not_framed() {
    // Control bodies keep their prefixes on the wire, and chat goes out unframed while any leaf
    // lacks the frame capability (today: every leaf, the mixed-version rule).
    let domain = "relay.test";
    let mut ana = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("ana up");
    let gid = ana.create_group("garden").expect("create");
    let ben = EthWallet::generate();
    let (ben_m, mut ben_g) = onboard_and_join(&mut ana, domain, gid, &ben);
    ana.set_name(gid, Some("Ana")).expect("name");
    ana.grant_role(gid, ben.address(), Role::Admin, None).expect("grant");
    ana.send(gid, "hello").expect("send");

    let got = decrypt_apps_for(&mut ana, ben.address(), &ben_m, &mut ben_g);
    assert_eq!(got.len(), 3, "got {got:?}");
    assert!(got[0].starts_with(crate::names::NAME_PREFIX), "{:?}", got[0]);
    assert!(got[1].starts_with(crate::grants::GRANT_PREFIX), "{:?}", got[1]);
    assert_eq!(got[2], "hello", "unframed, exactly as today");

    // A control body wrapped in a frame is not a control message: it is never applied.
    let a = crate::names::sign_name_assertion(
        &ben,
        gid,
        ben.address(),
        crate::names::NameKind::SelfName,
        Some("Ben"),
        5,
    )
    .expect("sign");
    let inner = crate::names::encode_name_message(&a);
    let wire = crate::frame::encode_frame_message(&crate::frame::Frame {
        sent_at_ms: 5,
        body: inner.clone(),
    })
    .expect("encodes");
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, wire.as_bytes());
    let msgs = ana.poll_messages(gid).expect("poll");
    assert_eq!(msgs.len(), 1, "shown, not applied: {msgs:?}");
    assert_eq!(msgs[0].body, inner);
    let row = ana
        .roster_names(gid)
        .expect("roster")
        .into_iter()
        .find(|r| r.wallet == ben.address());
    assert_eq!(row.and_then(|r| r.name), None, "the framed name was not applied");
}

#[test]
fn poll_ipc_reports_sent_and_received_time() {
    let domain = "relay.test";
    let mut ana = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("ana up");
    let gid = ana.create_group("garden").expect("create");
    let ben = EthWallet::generate();
    let (ben_m, mut ben_g) = onboard_and_join(&mut ana, domain, gid, &ben);
    let wire = crate::frame::encode_frame_message(&crate::frame::Frame {
        sent_at_ms: 42,
        body: "hi".into(),
    })
    .expect("encodes");
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, wire.as_bytes());
    submit_from(&mut ana, gid, &ben, &ben_m, &mut ben_g, b"plain");
    let req: crate::ipc::Request =
        serde_json::from_value(serde_json::json!({ "op": "poll", "group": hex::encode(gid.0) }))
            .expect("the IPC shape decodes");
    let json = serde_json::to_value(crate::ipc::handle_request(&mut ana, req)).expect("json");
    let msgs = json["messages"].as_array().expect("messages");
    assert_eq!(msgs.len(), 2, "{json}");
    assert_eq!(msgs[0]["body"], "hi");
    assert_eq!(msgs[0]["sentAtMs"], 42);
    assert!(msgs[0]["receivedAtMs"].as_u64().is_some_and(|t| t > 42));
    assert_eq!(msgs[1]["body"], "plain");
    assert!(msgs[1]["sentAtMs"].is_null(), "null, not absent or zero: {json}");
    // A response from an older daemon (no time fields) still decodes on the client side.
    let old: crate::ipc::MsgView =
        serde_json::from_value(serde_json::json!({ "sender": "00", "body": "x" })).expect("old shape");
    assert_eq!(old.sent_at_ms, None);
    assert_eq!(old.received_at_ms, None);
}

#[test]
fn name_stamps_survive_restart() {
    // #69: the issue time of the applied names is kept, so an older re-send after a restart
    // cannot override them.
    let domain = "relay.test";
    let tmp = tempfile::tempdir().expect("tmp dir");
    let state_dir = tmp.path().join("state");
    let wallet = EthWallet::generate();
    let seed = wallet.secret_bytes();
    let owner_addr = wallet.address();
    let bob = EthWallet::generate();
    let (gid, name_stamp, nick_stamp);
    {
        let mut owner =
            MemberDaemon::new_persistent(wallet, domain, 1000, state_dir.clone(), &seed)
                .expect("boot 1");
        gid = owner.create_group("garden").expect("create");
        onboard_member(&mut owner, domain, gid, &bob);
        owner.set_name(gid, Some("Maya")).expect("name");
        owner.set_nick(gid, bob.address(), Some("Gardener")).expect("nick");
        let g = owner.groups.iter().find(|g| g.id == gid).expect("group");
        name_stamp = g.members.iter().find(|m| m.wallet == owner_addr).and_then(|m| m.name_stamp);
        nick_stamp = g.members.iter().find(|m| m.wallet == bob.address()).and_then(|m| m.nick_stamp);
    }
    assert!(name_stamp.is_some() && nick_stamp.is_some());
    let wallet2 = EthWallet::from_secret_key(&seed).expect("re-derive wallet");
    let owner2 = MemberDaemon::new_persistent(wallet2, domain, 9000, state_dir, &seed)
        .expect("boot 2 (restart)");
    let g = owner2.groups.iter().find(|g| g.id == gid).expect("group");
    assert_eq!(g.members.iter().find(|m| m.wallet == owner_addr).and_then(|m| m.name_stamp), name_stamp);
    assert_eq!(g.members.iter().find(|m| m.wallet == bob.address()).and_then(|m| m.nick_stamp), nick_stamp);
    assert_eq!(nick_stamp.map(|s| s.by), Some(owner_addr));
}

// ── L9-WP09 part 2b: PQ groups; owner decision 8 made them the default ──

#[test]
fn groups_are_pq_by_default() {
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon up");
    assert!(d.pq_mls(), "PQ is the default (owner decision 8)");
    let gid = d.create_group("deals").expect("create");
    assert_eq!(d.group_ciphersuite(gid), Some(comms_core::kp_header::PQ_SUITE));
}

#[test]
fn an_opted_out_daemon_makes_classic_groups_only_until_the_cutoff() {
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon up");
    d.set_suite_policy(opted_out()).expect("opt out");
    assert!(!d.pq_mls());
    let classic = d.create_group("old").expect("create");
    assert_eq!(d.group_ciphersuite(classic), Some(0x0001));
    d.set_suite_policy(after_cutoff()).expect("cutoff passed");
    assert!(d.pq_mls(), "from the cutoff on every new group is PQ");
    let pq = d.create_group("new").expect("create");
    assert_eq!(d.group_ciphersuite(pq), Some(comms_core::kp_header::PQ_SUITE));
}

#[test]
fn the_cutoff_cannot_be_pushed_past_the_compiled_default() {
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon up");
    let later = SuitePolicy {
        classic_cutoff_ms: SuitePolicy::default().classic_cutoff_ms + 1,
        ..SuitePolicy::default()
    };
    assert!(d.set_suite_policy(later).is_err());
    assert_eq!(d.suite_policy(), SuitePolicy::default());
}

#[test]
fn a_current_member_publishes_classic_and_pq_key_packages_until_the_cutoff_then_pq_only() {
    let domain = "relay.test";
    let mut d = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("daemon up");
    let me = d.owner();
    // Start-up published both.
    let pq = d
        .relay_mut()
        .take_key_package_for(&me, Some(comms_core::kp_header::PQ_SUITE))
        .expect("relay")
        .expect("a PQ package at start-up");
    assert_eq!(comms_core::kp_header::suite_of(&pq.key_package), Some(comms_core::kp_header::PQ_SUITE));
    assert!(d.relay_mut().take_key_package(&me).expect("relay").is_some(), "and a classic one");
    // After the cutoff a member publishes only the PQ package.
    let w = EthWallet::generate();
    let m = MlsMember::new(&w.address().0).expect("mls");
    let mut n = 3000;
    {
        let relay = d.relay_mut();
        login(relay, &w, domain, 2000).expect("login");
        publish_member_kps(relay, &w, &m, domain, &mut n, &after_cutoff()).expect("publish");
        assert!(relay.take_key_package(&w.address()).expect("relay").is_none(), "no classic package");
        assert!(relay
            .take_key_package_for(&w.address(), Some(comms_core::kp_header::PQ_SUITE))
            .expect("relay")
            .is_some());
    }
}

#[test]
fn after_the_cutoff_a_classic_group_refuses_send_add_and_invite_but_pq_groups_work() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.set_suite_policy(opted_out()).expect("opt out");
    let classic = owner.create_group("old").expect("create");
    let bob_w = EthWallet::generate();
    onboard_member(&mut owner, domain, classic, &bob_w);
    owner.send(classic, "before the cutoff").expect("classic still allowed");

    owner.set_suite_policy(after_cutoff()).expect("cutoff passed");
    let refused = |r: Result<(), DaemonError>| match r {
        Err(DaemonError::SuitePolicy(PolicyRefusal::ClassicAfterCutoff { cutoff_ms: 0 })) => {}
        other => panic!("must be refused by the cutoff, got {other:?}"),
    };
    refused(owner.send(classic, "after the cutoff"));
    refused(owner.publish_invite(classic, [7; 32], u64::MAX));
    let carol_w = EthWallet::generate();
    let carol_m = MlsMember::new(&carol_w.address().0).expect("carol mls");
    {
        let relay = owner.relay_mut();
        login(relay, &carol_w, domain, 2000).expect("carol login");
        publish_current_kps(relay, &carol_w, &carol_m, domain, 2001).expect("carol kp");
    }
    // L9-WP10: the next member update after the cutoff is not refused; it MOVES the group.
    let add = owner
        .add_member(classic, carol_w.address())
        .expect("the add moves the group");
    let next = add.moved_to.expect("moved");
    let g = owner.groups.iter().find(|g| g.id == classic).expect("group kept");
    assert_eq!(g.members.len(), 2, "the old group itself is unchanged");
    assert!(matches!(
        owner.send(classic, "still refused"),
        Err(DaemonError::Moved(_))
    ));
    owner.send(next, "pq after the cutoff").expect("PQ send");
}

#[test]
fn a_pq_owner_creates_a_pq_group_and_adds_a_member_by_their_pq_key_package() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.enable_pq_mls().expect("pq on");
    assert!(owner.pq_mls());
    let gid = owner.create_group("deals").expect("create");
    assert_eq!(owner.group_ciphersuite(gid), Some(0x004E));

    // Bob publishes a classic package first and a PQ one second: the PQ group takes the PQ one.
    let bob_w = EthWallet::generate();
    let bob_m = MlsMember::new(&bob_w.address().0).expect("bob mls");
    {
        let relay = owner.relay_mut();
        login(relay, &bob_w, domain, 2000).expect("bob login");
        publish_kp(relay, &bob_w, &bob_m, domain, 2001).expect("bob classic kp");
        publish_kp_for(relay, &bob_w, &bob_m, domain, 2002, Suite::Pq).expect("bob pq kp");
    }
    let add = owner.add_member(gid, bob_w.address()).expect("add bob");
    let mut bob_g = bob_m
        .join(&add.welcome, &add.ratchet_tree)
        .expect("bob joins");
    assert_eq!(bob_g.ciphersuite(), 0x004E);

    let ct = bob_g.send(&bob_m, b"pq hello owner").expect("bob encrypts");
    let owner_addr = owner.owner();
    owner
        .relay_mut()
        .submit_as(
            bob_w.address(),
            Envelope {
                group_id: gid,
                epoch: EpochId(1),
                kind: EnvelopeKind::Application,
                sender: bob_w.address(),
                recipients: vec![owner_addr],
                ciphertext: ct,
                group_seq: None,
            },
            3000,
        )
        .expect("bob submits");
    let msgs = owner.poll_messages(gid).expect("owner polls");
    assert_eq!(msgs.len(), 1, "got {msgs:?}");
    assert_eq!(msgs[0].body, "pq hello owner");
}

#[test]
fn a_pq_group_cannot_add_a_member_with_only_a_classic_key_package() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.enable_pq_mls().expect("pq on");
    let gid = owner.create_group("deals").expect("create");
    let bob_w = EthWallet::generate();
    let bob_m = MlsMember::new(&bob_w.address().0).expect("bob mls");
    {
        let relay = owner.relay_mut();
        login(relay, &bob_w, domain, 2000).expect("bob login");
        publish_kp(relay, &bob_w, &bob_m, domain, 2001).expect("bob classic kp");
    }
    match owner.add_member(gid, bob_w.address()) {
        Err(DaemonError::NoKeyPackage(_)) => {}
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!("a PQ group must not take a classic package"),
    }
    // The classic package is still there for a classic group.
    let classic = owner.relay_mut().take_key_package(&bob_w.address()).expect("relay");
    assert!(classic.is_some());
}

#[test]
fn a_classic_group_of_an_opted_out_owner_still_takes_classic_packages() {
    // Groups created before the flag was turned on stay classic and keep working.
    // L9-WP10 changed the PQ-owner case: the next add MOVES the group (see the move tests); a
    // classic group stays classic, and takes classic packages, only while its owner opts out.
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.set_suite_policy(opted_out()).expect("opt out");
    let old = owner.create_group("old").expect("create");
    let bob_w = EthWallet::generate();
    let bob_m = MlsMember::new(&bob_w.address().0).expect("bob mls");
    {
        let relay = owner.relay_mut();
        login(relay, &bob_w, domain, 2000).expect("bob login");
        publish_kp_for(relay, &bob_w, &bob_m, domain, 2001, Suite::Pq).expect("bob pq kp");
        publish_kp(relay, &bob_w, &bob_m, domain, 2002).expect("bob classic kp");
    }
    assert_eq!(owner.group_ciphersuite(old), Some(0x0001));
    let add = owner.add_member(old, bob_w.address()).expect("add bob");
    let bob_g = bob_m.join(&add.welcome, &add.ratchet_tree).expect("join");
    assert_eq!(bob_g.ciphersuite(), 0x0001);
}

#[test]
fn turning_pq_on_publishes_a_pq_key_package() {
    let domain = "relay.test";
    let mut d = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("daemon up");
    let me = d.owner();
    d.enable_pq_mls().expect("pq on");
    let pq = d
        .relay_mut()
        .take_key_package_for(&me, Some(comms_core::kp_header::PQ_SUITE))
        .expect("relay")
        .expect("a PQ package was published");
    assert_eq!(comms_core::kp_header::suite_of(&pq.key_package), Some(comms_core::kp_header::PQ_SUITE));
}

#[test]
fn a_lying_relay_cannot_put_a_classic_member_into_a_pq_group() {
    // R5 N2: the relay answers the PQ take with the member's classic package. The daemon's own
    // checks (OpenMLS refuses a package of another suite) must refuse the add, and the group must
    // stay PQ and usable.
    let domain = "relay.test";
    let wallet = EthWallet::generate();
    let relay = FlakySubmitRelay {
        inner: crate::relay::InProcessRelay::new(domain, wallet.address()).expect("relay"),
        fail: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        lie_about_suite: true,
    };
    let mut owner =
        MemberDaemon::new_with_relay(wallet, Box::new(relay), domain, 1000).expect("owner up");
    owner.enable_pq_mls().expect("pq on");
    let gid = owner.create_group("deals").expect("create");
    assert_eq!(owner.group_ciphersuite(gid), Some(0x004E));
    let bob_w = EthWallet::generate();
    let bob_m = MlsMember::new(&bob_w.address().0).expect("bob mls");
    {
        let relay = owner.relay_mut();
        login(relay, &bob_w, domain, 2000).expect("bob login");
        publish_kp(relay, &bob_w, &bob_m, domain, 2001).expect("bob classic kp");
    }
    assert!(
        owner.add_member(gid, bob_w.address()).is_err(),
        "a classic package handed out for a PQ take must be refused"
    );
    assert_eq!(owner.group_ciphersuite(gid), Some(0x004E), "the group keeps its suite");
    let g = owner.groups.iter().find(|g| g.id == gid).expect("group");
    assert_eq!(g.epoch, 0, "no commit was made");
    assert_eq!(g.members.len(), 1, "bob was not added");
    owner.send(gid, "still works").expect("the group stays usable");
}

// ── L9-WP10 / owner decision 8: a classic group moves to PQ on its next member update ──

/// An "older client": a raw member that publishes only a classic KeyPackage.
fn publish_classic_only(owner: &mut MemberDaemon, domain: &str, w: &EthWallet) -> MlsMember {
    let m = MlsMember::new(&w.address().0).expect("mls");
    let relay = owner.relay_mut();
    login(relay, w, domain, 2000).expect("login");
    publish_kp(relay, w, &m, domain, 2001).expect("classic kp");
    m
}

#[test]
fn the_move_waits_while_a_member_has_no_pq_key_package_and_the_add_stays_classic() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.set_suite_policy(opted_out()).expect("opt out");
    let gid = owner.create_group("old").expect("create");
    let bob_w = EthWallet::generate();
    publish_classic_only(&mut owner, domain, &bob_w);
    owner.add_member(gid, bob_w.address()).expect("classic add of an older client");

    owner.set_suite_policy(SuitePolicy::default()).expect("PQ default");
    let carol_w = EthWallet::generate();
    let carol_m = MlsMember::new(&carol_w.address().0).expect("carol mls");
    {
        let relay = owner.relay_mut();
        login(relay, &carol_w, domain, 2000).expect("login");
        publish_current_kps(relay, &carol_w, &carol_m, domain, 2001).expect("kps");
    }
    let add = owner.add_member(gid, carol_w.address()).expect("add stays classic");
    assert_eq!(add.moved_to, None);
    assert_eq!(owner.group_ciphersuite(gid), Some(0x0001));
    assert_eq!(owner.group_successor(gid), None);
    let notes = owner.migration_notes();
    assert!(
        notes.iter().any(|n| n.contains(&hex::encode(bob_w.address().0))),
        "the blocked move names the member: {notes:?}"
    );
    owner.send(gid, "still classic before the cutoff").expect("send");
}

#[test]
fn after_the_cutoff_the_move_leaves_members_without_pq_packages_behind() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.set_suite_policy(opted_out()).expect("opt out");
    let gid = owner.create_group("old").expect("create");
    let bob_w = EthWallet::generate();
    publish_classic_only(&mut owner, domain, &bob_w);
    owner.add_member(gid, bob_w.address()).expect("classic add");

    owner.set_suite_policy(after_cutoff()).expect("cutoff passed");
    let carol_w = EthWallet::generate();
    let carol_m = MlsMember::new(&carol_w.address().0).expect("carol mls");
    {
        let relay = owner.relay_mut();
        login(relay, &carol_w, domain, 2000).expect("login");
        publish_current_kps(relay, &carol_w, &carol_m, domain, 2001).expect("kps");
    }
    let add = owner.add_member(gid, carol_w.address()).expect("the add moves the group");
    let next = add.moved_to.expect("moved");
    assert_eq!(owner.group_successor(gid), Some(next));
    assert_eq!(owner.group_ciphersuite(next), Some(comms_core::kp_header::PQ_SUITE));
    let roster: Vec<WalletAddress> = owner.roster(next).unwrap().into_iter().map(|(w, _)| w).collect();
    assert!(roster.contains(&carol_w.address()));
    assert!(!roster.contains(&bob_w.address()), "bob has no PQ package and is left behind");
    assert!(owner.migration_notes().iter().any(|n| n.contains(&hex::encode(bob_w.address().0))));
    // Carol joins the successor from the add's own Welcome.
    let carol_g = carol_m.join(&add.welcome, &add.ratchet_tree).expect("carol joins");
    assert_eq!(carol_g.ciphersuite(), comms_core::kp_header::PQ_SUITE);
    // The old group is read-only here.
    match owner.send(gid, "old") {
        Err(DaemonError::Moved(h)) => assert_eq!(h, hex::encode(next.0)),
        other => panic!("expected Moved, got {other:?}"),
    }
    owner.send(next, "new").expect("the successor works");
}

#[test]
fn explicit_move_by_the_owner_and_never_twice() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.set_suite_policy(opted_out()).expect("opt out");
    let gid = owner.create_group("old").expect("create");
    let bob_w = EthWallet::generate();
    onboard_member(&mut owner, domain, gid, &bob_w);
    let next = owner.migrate_group_to_pq(gid).expect("move");
    assert_eq!(owner.group_ciphersuite(next), Some(comms_core::kp_header::PQ_SUITE));
    assert_eq!(owner.list_groups().iter().find(|(g, _)| *g == next).map(|(_, n)| n.as_str()), Some("old"));
    assert!(matches!(owner.migrate_group_to_pq(gid), Err(DaemonError::Moved(_))));
    assert!(owner.migrate_group_to_pq(next).is_err(), "a PQ group does not move again");
    assert!(matches!(owner.publish_invite(gid, [1; 32], u64::MAX), Err(DaemonError::Moved(_))));
}

#[test]
fn a_group_made_before_owners_existed_does_not_move() {
    // No owner in the group context (pre-0.6.0): nobody can authenticate a pointer for it.
    let mut d = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon up");
    d.set_suite_policy(opted_out()).expect("opt out");
    let gid = d.create_group_without_owner_for_test("legacy").expect("create");
    assert!(matches!(d.migrate_group_to_pq(gid), Err(DaemonError::Rbac(_))));
}

#[test]
fn the_move_survives_a_restart() {
    let domain = "relay.test";
    let tmp = tempfile::tempdir().expect("tmp dir");
    let state_dir = tmp.path().join("state");
    let wallet = EthWallet::generate();
    let seed = wallet.secret_bytes();
    let (gid, next);
    {
        let mut owner =
            MemberDaemon::new_persistent(wallet, domain, 1000, state_dir.clone(), &seed).expect("boot 1");
        owner.set_suite_policy(opted_out()).expect("opt out");
        gid = owner.create_group("old").expect("create");
        let bob = EthWallet::generate();
        onboard_member(&mut owner, domain, gid, &bob);
        next = owner.migrate_group_to_pq(gid).expect("move");
    }
    let wallet2 = EthWallet::from_secret_key(&seed).expect("wallet");
    let mut owner2 =
        MemberDaemon::new_persistent(wallet2, domain, 9000, state_dir, &seed).expect("boot 2");
    assert_eq!(owner2.group_successor(gid), Some(next));
    assert!(matches!(owner2.send(gid, "x"), Err(DaemonError::Moved(_))));
    assert_eq!(owner2.group_ciphersuite(next), Some(comms_core::kp_header::PQ_SUITE));
}

#[test]
fn ipc_lists_the_suite_and_successor_and_moves_a_group() {
    let domain = "relay.test";
    let mut d = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("daemon up");
    d.set_suite_policy(opted_out()).expect("opt out");
    let gid = d.create_group("old").expect("create");
    let bob_w = EthWallet::generate();
    onboard_member(&mut d, domain, gid, &bob_w);
    let req: crate::ipc::Request = serde_json::from_value(serde_json::json!({
        "op": "migrateGroupPq",
        "group": hex::encode(gid.0),
    }))
    .expect("request parses");
    let next = match crate::ipc::handle_request(&mut d, req) {
        crate::ipc::Response::Migrated { successor } => successor,
        other => panic!("expected Migrated, got {other:?}"),
    };
    match crate::ipc::handle_request(&mut d, crate::ipc::Request::ListGroups) {
        crate::ipc::Response::Groups { groups } => {
            let old = groups.iter().find(|g| g.id == hex::encode(gid.0)).expect("old listed");
            assert_eq!(old.ciphersuite, Some(0x0001));
            assert_eq!(old.successor.as_deref(), Some(next.as_str()));
            let new = groups.iter().find(|g| g.id == next).expect("successor listed");
            assert_eq!(new.ciphersuite, Some(comms_core::kp_header::PQ_SUITE));
            assert_eq!(new.successor, None);
        }
        other => panic!("expected Groups, got {other:?}"),
    }
}

// ── Owner decision round 4: PQ groups require an ML-DSA-65 signature on KeyPackages ──

/// A member on an L9-WP09-era client: its PQ KeyPackage has no ML-DSA signature.
fn publish_unsigned_pq_kp(owner: &mut MemberDaemon, domain: &str, w: &EthWallet) {
    let m = MlsMember::new(&w.address().0).expect("mls");
    let signed = m.fresh_key_package_for(Suite::Pq).expect("kp");
    let bare = comms_core::pq_sig::split(&signed).expect("signed").body.to_vec();
    let relay = owner.relay_mut();
    login(relay, w, domain, 2000).expect("login");
    let sig_pub = m.sig_pubkey();
    let nonce = relay.issue_challenge(2001).expect("nonce");
    let pubn = KeyPackagePublication {
        wallet: w.address(),
        key_package: bare,
        mls_sig_pubkey: sig_pub.clone(),
        binding_attestation: w.sign_binding(&sig_pub, domain, &nonce).to_vec(),
        nonce,
        relay_domain: domain.into(),
    };
    relay.publish_key_package(pubn, 2001).expect("publish");
}

#[test]
fn a_pq_group_refuses_a_member_whose_pq_key_package_has_no_ml_dsa_signature() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    let gid = owner.create_group("deals").expect("create");
    let old_w = EthWallet::generate();
    publish_unsigned_pq_kp(&mut owner, domain, &old_w);
    match owner.add_member(gid, old_w.address()) {
        Err(DaemonError::Mls(e)) => assert!(e.contains("post-quantum signature"), "{e}"),
        other => panic!("expected an ML-DSA refusal, got {:?}", other.map(|a| a.member)),
    }
    let g = owner.groups.iter().find(|g| g.id == gid).expect("group");
    assert_eq!((g.epoch, g.members.len()), (0, 1), "nothing changed");
}

#[test]
fn a_member_without_ml_dsa_signed_packages_blocks_the_move_before_the_cutoff() {
    let domain = "relay.test";
    let mut owner = MemberDaemon::new(EthWallet::generate(), domain, 1000).expect("owner up");
    owner.set_suite_policy(opted_out()).expect("opt out");
    let gid = owner.create_group("old").expect("create");
    let old_w = EthWallet::generate();
    let old_m = publish_classic_only(&mut owner, domain, &old_w);
    owner.add_member(gid, old_w.address()).expect("classic add");
    let _ = old_m;
    // The older member now also publishes an unsigned PQ package (an L9-WP09 client).
    publish_unsigned_pq_kp(&mut owner, domain, &old_w);
    owner.set_suite_policy(SuitePolicy::default()).expect("PQ default");
    assert!(matches!(
        owner.migrate_group_to_pq(gid),
        Err(DaemonError::MigrationBlocked(_))
    ));
    assert!(owner
        .migration_notes()
        .iter()
        .any(|n| n.contains("refused") && n.contains(&hex::encode(old_w.address().0))));
    assert_eq!(owner.group_successor(gid), None);
}
