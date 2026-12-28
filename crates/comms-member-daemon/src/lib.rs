//! citrate-comms member daemon — the core.
//!
//! Runs a **wallet-owned MLS member** plus an **in-process server-blind relay** ([`DeliveryService`])
//! in one process, and (in the binary) exposes a loopback UDS JSON IPC. This is the member-client
//! sidecar for citrate-core Commons: the heavy MLS + relay tree lives HERE, so `src-tauri` stays lean
//! (it links no comms crate — it just spawns this daemon and speaks light JSON over a socket).
//!
//! Increment 1 (this module): the owner's group lifecycle — create a group, add a member (real MLS
//! commit + welcome), send an encrypted message, and decrypt inbound messages from members. The MLS
//! orchestration mirrors the working reference in `comms-client::backend` (bootstrap), generalized
//! into a driven daemon. Cross-process member join (a remote joiner fetching welcome/tree from the
//! relay), the UDS server, and RBAC roster/remove are the next increments.
//!
//! Single-owner note: the relay excludes the sender from delivery, so a lone owner's messages are
//! not echoed back — meaningful traffic requires ≥2 members, which the round-trip test exercises.

use comms_core::identity::EthWallet;
use comms_core::mls::{GroupHandle, MlsMember};
use comms_core::mls_suite::Suite;
use comms_core::rbac;
use comms_core::suite_policy::{PolicyRefusal, SuitePolicy};
use comms_proto::{
    ClaimSubmission, Envelope, EnvelopeKind, EpochId, GroupId, KeyPackagePublication, Role,
    RoleAssertion, WalletAddress,
};

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::PathBuf;

pub mod client;
pub mod frame;
pub mod grants;
pub mod ipc;
pub mod names;
pub mod persist;
pub mod relay;
pub mod server;

use relay::{InProcessRelay, LinkStatus, Relay, SessionSigner};

/// A member-daemon error. `Display` is safe to surface over the IPC.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("relay error: {0}")]
    Relay(String),
    #[error("mls error: {0}")]
    Mls(String),
    #[error("no such group: {0}")]
    NoGroup(String),
    #[error("no key package published for {0}")]
    NoKeyPackage(String),
    #[error("not a member of this group: {0}")]
    NoMember(String),
    #[error("rbac error: {0}")]
    Rbac(String),
    #[error("invalid utf-8 in a decrypted message")]
    BadUtf8,
    #[error("state persistence error: {0}")]
    Persist(String),
    /// L4-WP05: a name or nickname refused by the name rules or the role rules.
    #[error("name refused: {0}")]
    Name(String),
    /// Owner decision 8: the group's ciphersuite is refused by the suite policy (a classic group
    /// after the cutoff, or a suite citrate-comms does not use).
    #[error("{0}")]
    SuitePolicy(#[from] PolicyRefusal),
    /// No invitation with this id waits (any more).
    #[error("no such invitation: {0}")]
    NoInvitation(String),
}

/// A group and the MLS keystore just before a Commit was merged.
struct BeforeCommit {
    keys: zeroize::Zeroizing<Vec<u8>>,
    epoch: u64,
    members: Vec<MemberInfo>,
}

/// Why a Welcome was not joined.
enum JoinFailure {
    /// A reason that can pass (the relay is away, the disk is full): the Welcome is worth
    /// another try.
    Later(DaemonError),
    /// It can never work.
    Never(DaemonError),
}

impl JoinFailure {
    fn into_error(self) -> DaemonError {
        match self {
            JoinFailure::Later(e) | JoinFailure::Never(e) => e,
        }
    }
}

/// An invitation that waits: a Welcome for a group this member is not in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// See [`invitation_id`].
    pub id: [u8; 32],
    pub group: GroupId,
    /// The sender the relay names. [`MemberDaemon::accept_invitation`] compares it with the
    /// authenticated MLS sender before it joins.
    pub from: WalletAddress,
}

/// The id of an invitation: SHA-256 of the group id, the sender's address and the Welcome as
/// the relay delivered it. The same invitation keeps its id over restarts and resends.
fn invitation_id(e: &Envelope) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(e.group_id.0);
    h.update(e.sender.0);
    h.update(&e.ciphertext);
    h.finalize().into()
}

/// A member of a group as the daemon tracks it: the wallet, the MLS signature pubkey (to map to a
/// leaf for removal), and the current role.
#[derive(Debug, Clone)]
struct MemberInfo {
    wallet: WalletAddress,
    /// The member's OpenMLS signature public key (from their published key package).
    sig_pubkey: Vec<u8>,
    role: Role,
    /// L4-WP05: the member's own name in this group (a self name it signed), if set.
    name: Option<String>,
    /// L4-WP05: a nickname the owner or an admin set, and who set it. Shown only while that
    /// issuer may still set it (see [`MemberDaemon::roster_names`]).
    nick: Option<String>,
    nick_by: Option<WalletAddress>,
    /// #69: the issue time and issuer of the self name and of the nickname last applied (a clear
    /// included), so an older assertion arriving later changes nothing.
    name_stamp: Option<names::NameStamp>,
    nick_stamp: Option<names::NameStamp>,
}

impl MemberInfo {
    fn new(wallet: WalletAddress, sig_pubkey: Vec<u8>, role: Role) -> Self {
        Self {
            wallet,
            sig_pubkey,
            role,
            name: None,
            nick: None,
            nick_by: None,
            name_stamp: None,
            nick_stamp: None,
        }
    }
}

/// L4-WP05: one roster row with its names. `nick` and `nick_by` are present only while the
/// issuer still holds a role that may set that nickname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterName {
    pub wallet: WalletAddress,
    pub role: Role,
    pub name: Option<String>,
    pub nick: Option<String>,
    pub nick_by: Option<WalletAddress>,
}

/// The welcome material a newly-added member needs to join (returned so a joiner — cross-process in
/// a later increment, or the round-trip test now — can complete the join).
#[derive(Debug, Clone)]
pub struct AddResult {
    pub member: WalletAddress,
    pub welcome: Vec<u8>,
    pub ratchet_tree: Vec<u8>,
}

/// A decrypted inbound message.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Msg {
    pub group: GroupId,
    pub sender: WalletAddress,
    pub body: String,
    /// L4-WP06: the sender's send time from inside the MLS plaintext (a sender claim, ms since
    /// the Unix epoch). `None` when the message was not framed or the frame did not decode.
    pub sent_at_ms: Option<u64>,
    /// L4-WP06: this daemon's wall clock when it decrypted the message (ms since the Unix epoch).
    pub received_at_ms: u64,
}

/// Per-group MLS state the daemon owns.
struct GroupState {
    id: GroupId,
    name: String,
    handle: GroupHandle,
    /// Current epoch (bumped on each membership commit).
    epoch: u64,
    /// Members including the owner (recipients derive from this).
    members: Vec<MemberInfo>,
    /// L4-WP05: the epoch this member last re-sent its names in (in memory only), so the
    /// re-send for late joiners goes out at most once per epoch.
    names_sent_epoch: Option<u64>,
    /// The id of the invitation this member joined by, if it was one.
    invitation: Option<[u8; 32]>,
    /// Members who asked to leave and are still in the MLS tree. They are off `members` already.
    leaving: Vec<persist::Leaving>,
    /// The Commit that removes `leaving`, made and stored but not yet taken by the relay. The
    /// group moves on here only once it was (see [`MemberDaemon::send_unsent_commit`]).
    unsent_commit: Option<Vec<u8>>,
}

impl GroupState {
    fn new(
        id: GroupId,
        name: String,
        handle: GroupHandle,
        epoch: u64,
        members: Vec<MemberInfo>,
    ) -> Self {
        Self {
            id,
            name,
            handle,
            epoch,
            members,
            names_sent_epoch: None,
            invitation: None,
            leaving: Vec::new(),
            unsent_commit: None,
        }
    }

    /// The delivery recipients for a message sent by `sender` (everyone but the sender).
    fn recipients(&self, sender: WalletAddress) -> Vec<WalletAddress> {
        self.members
            .iter()
            .map(|m| m.wallet)
            .filter(|a| *a != sender)
            .collect()
    }
}

/// The member daemon: the owner's wallet + MLS identity, the in-process relay, and the owner's
/// groups.
pub struct MemberDaemon {
    domain: String,
    wallet: EthWallet,
    mls: MlsMember,
    relay: Box<dyn Relay>,
    groups: Vec<GroupState>,
    /// A monotonically-advancing clock (ms) so SIWE nonces/challenges stay fresh across ops.
    now: u64,
    /// Durable-state config (issue #3). `None` = in-memory only (groups do NOT survive a
    /// restart — the historical behavior, kept for tests and the inline-seed fallback).
    /// `Some` = snapshot every MLS + registry mutation to an encrypted file and rehydrate
    /// it on startup.
    persist: Option<PersistCtx>,
    /// Owner decision 8: the suite policy. New groups are PQ (a release build refuses the
    /// `CITRATE_COMMS_PQ_MLS` off values at start-up), a PQ KeyPackage is always published, a
    /// classic one only until the cutoff (`CITRATE_COMMS_CLASSIC_MLS_CUTOFF`), and classic groups
    /// are refused from the cutoff on. Read from the environment at start-up.
    policy: SuitePolicy,
    /// GC-2: why recent incoming role grants were refused (newest last, bounded by
    /// [`GRANT_LOG_CAP`]). In memory only.
    grant_log: Vec<String>,
    /// Envelopes already fetched from the relay but not yet consumed: a `poll_messages(g1)` that
    /// drains a Commit or Application for `g2`, or a Welcome for a group not joined yet. `fetch`
    /// DRAINS the relay session, so without this buffer those envelopes were silently dropped —
    /// a second group's traffic was lost to the first group's poll, and an unrelated poll ate a
    /// pending Welcome. Persisted with the rest of the encrypted state (GC-1): the relay already
    /// handed these over and deleted its copy, so a daemon restart must not lose them. Bounded by
    /// [`INBOX_CAP`].
    inbox: Vec<Envelope>,
    /// comms #51 item 1 / #55 review: per group, a window of the most recently consumed
    /// envelopes (processed, even if processing failed, or joined from) as
    /// `group_seq -> BLAKE3(ciphertext)`. The relay resends what it never saw acknowledged; only
    /// an EXACT copy (same seq and same ciphertext) is dropped. New mail under a reused number
    /// (a relay store reset or move) differs in ciphertext, is delivered, and resets the window.
    /// Persisted on every change.
    consumed: std::collections::BTreeMap<GroupId, ConsumedWindow>,
    /// Envelopes dropped on receipt, by reason.
    drops: DeliveryDrops,
    /// Ids of invitations that were dropped (or could never work), oldest first, bounded by
    /// [`DROPPED_CAP`]: the same one is never listed again, however often it is sent.
    /// Persisted.
    dropped: Vec<[u8; 32]>,
    /// Groups with mail that was left at the relay: invitations beyond [`INVITATION_CAP`], what
    /// is sent to a group while its invitation waits, and invitations to a group this member is
    /// in. In memory only: a new session is sent all of it again.
    left_at_relay: BTreeSet<GroupId>,
    /// A join, a drop or a leave changed what is wanted of `left_at_relay`: ask for it again.
    ask_again: bool,
    /// Messages an operation other than a poll had to read first (see [`Self::read_ahead`]); the
    /// next poll returns them. Persisted: they can be decrypted only once.
    read_ahead: Vec<Msg>,
    /// See [`LEAVE_TURN_MS`]. Tests shorten it.
    leave_turn_ms: u64,
}

/// Per-group window of consumed envelopes: `group_seq -> BLAKE3(ciphertext)` (comms #55).
type ConsumedWindow = std::collections::BTreeMap<u64, [u8; 32]>;

/// How many consumed envelopes a group's window keeps. Resends are of recent, unacknowledged
/// deliveries, so a copy older than this is not expected; one would be processed again (and
/// counted unreadable by MLS), never silently dropped.
const CONSUMED_WINDOW: usize = 1024;

fn ct_hash(e: &Envelope) -> [u8; 32] {
    *blake3::hash(&e.ciphertext).as_bytes()
}

/// Is `e` an exact copy of something in `w`?
fn is_copy(w: Option<&ConsumedWindow>, e: &Envelope) -> bool {
    match (w, e.group_seq) {
        (Some(w), Some(s)) => w.get(&s) == Some(&ct_hash(e)),
        _ => false,
    }
}

/// Record `e` as consumed in `w`. A different ciphertext under a number already in the window
/// means the relay renumbered (store reset or move): the old window no longer describes this log
/// and is cleared.
fn record_consumed(w: &mut ConsumedWindow, e: &Envelope) {
    let Some(s) = e.group_seq else { return };
    let h = ct_hash(e);
    if w.get(&s).is_some_and(|old| *old != h) {
        w.clear();
    }
    w.insert(s, h);
    while w.len() > CONSUMED_WINDOW {
        w.pop_first();
    }
}

/// Envelopes dropped on receipt, by reason (comms #55 review).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryDrops {
    /// An exact copy (same group, seq and ciphertext) of something already consumed or held.
    pub copies: u64,
    /// Could not be processed (decrypt or decode failed); surfaced as a poll error.
    pub unreadable: u64,
}

/// What [`MemberDaemon::rehydrate`] rebuilds from a state file: the MLS member, the groups, the
/// inbox, the per-group consumed marks and the ids of dropped invitations.
type Rehydrated = (
    MlsMember,
    Vec<GroupState>,
    Vec<Envelope>,
    std::collections::BTreeMap<GroupId, ConsumedWindow>,
    Vec<[u8; 32]>,
    Vec<Msg>,
);

/// Upper bound on [`MemberDaemon::grant_log`].
const GRANT_LOG_CAP: usize = 64;

/// GC-2: a member's role as every client derives it: the group-context owner is `Owner`,
/// anyone else has their roster role (a stale `Owner` in the roster reads as `Admin`).
fn effective_role(g: &GroupState, who: WalletAddress) -> Role {
    if g.handle.owner() == Some(who.0) {
        return Role::Owner;
    }
    match g.members.iter().find(|m| m.wallet == who).map(|m| m.role) {
        Some(Role::Owner) => Role::Admin,
        Some(r) => r,
        None => Role::Guest,
    }
}

/// GC-2: after an ownership change, the new owner is `Owner` and the previous one `Admin`.
fn apply_owner_change(g: &mut GroupState, before: Option<[u8; 20]>, after: Option<[u8; 20]>) {
    for m in g.members.iter_mut() {
        if Some(m.wallet.0) == after {
            m.role = Role::Owner;
        } else if Some(m.wallet.0) == before {
            m.role = Role::Admin;
        }
    }
}

/// GC-2: check an incoming grant (decrypted from `sender`'s authenticated MLS message)
/// against the group owner and this member's roster. Returns why it is refused.
fn check_grant(
    g: &GroupState,
    gid: GroupId,
    sender: WalletAddress,
    a: &RoleAssertion,
    now: u64,
) -> Result<(), String> {
    let owner = g
        .handle
        .owner()
        .ok_or("role grants not available for this group (created before 0.6.0)")?;
    rbac::verify_role_assertion(a, now).map_err(|e| format!("role grant refused: {e}"))?;
    if a.scope != Some(gid) {
        return Err("role grant for another group".into());
    }
    if a.issuer != sender {
        return Err("role grant not sent by its issuer".into());
    }
    let issuer_role = effective_role(g, a.issuer);
    if !rbac::can(issuer_role, rbac::Capability::AssignRole) {
        return Err(format!("role grant from non-admin {}", a.issuer.to_hex()));
    }
    // Admin gates money-adjacent surfaces (a group's FL offers are shown only from an owner or
    // admin), so making an admin is the owner's alone (#49 review).
    if a.role == Role::Admin && a.issuer.0 != owner {
        return Err("only the owner grants Admin".into());
    }
    // ... and only the owner takes it away (comms #51): the subject's current role here is Admin.
    if effective_role(g, a.subject) == Role::Admin && a.role != Role::Admin && a.issuer.0 != owner {
        return Err("only the owner demotes an Admin".into());
    }
    if !rbac::can_grant(issuer_role, a.role) {
        return Err(format!(
            "role grant exceeds the issuer's role ({issuer_role:?} cannot grant {:?})",
            a.role
        ));
    }
    if a.subject.0 == owner {
        return Err("the owner's role changes only by an ownership transfer".into());
    }
    if !g.members.iter().any(|m| m.wallet == a.subject) {
        return Err("role grant for someone who is not a member".into());
    }
    Ok(())
}

/// L4-WP05: check an incoming name assertion (decrypted from `sender`'s authenticated MLS
/// message) against this member's roster. Returns why it is refused.
fn check_name(
    g: &GroupState,
    gid: GroupId,
    sender: WalletAddress,
    a: &names::NameAssertion,
    now_ms: u64,
) -> Result<(), String> {
    if a.group != gid {
        return Err("name for another group".into());
    }
    if a.issued_at_ms > now_ms.saturating_add(names::NAME_MAX_FUTURE_MS) {
        return Err("name issued too far in the future".into());
    }
    if a.issuer != sender {
        return Err("name not sent by its issuer".into());
    }
    names::verify_name_assertion(a)?;
    if !g.members.iter().any(|m| m.wallet == a.subject) {
        return Err("name for someone who is not a member".into());
    }
    match a.kind {
        names::NameKind::SelfName if a.subject != a.issuer => {
            Err("a member names only themselves".into())
        }
        names::NameKind::SelfName => Ok(()),
        names::NameKind::Nick => {
            let (by, on) = (effective_role(g, a.issuer), effective_role(g, a.subject));
            if names::can_nick(by, on) {
                Ok(())
            } else {
                Err(format!("{by:?} may not set a nickname on {on:?}"))
            }
        }
    }
}

/// L4-WP05: record a checked name assertion on its subject's roster row, only when it is newer
/// than the one applied for that (subject, kind) (#69: issue time, then issuer address). Returns
/// whether it changed the row. A nickname that lapsed with its issuer's role is not replaced by
/// an older assertion from someone else; every receiver shows no nickname until a newer one.
fn apply_name(g: &mut GroupState, a: &names::NameAssertion) -> bool {
    let Some(m) = g.members.iter_mut().find(|m| m.wallet == a.subject) else {
        return false;
    };
    let stamp = names::NameStamp::of(a);
    match a.kind {
        names::NameKind::SelfName => {
            if !stamp.supersedes(m.name_stamp) {
                return false;
            }
            m.name = a.value.clone();
            m.name_stamp = Some(stamp);
        }
        names::NameKind::Nick => {
            if !stamp.supersedes(m.nick_stamp) {
                return false;
            }
            m.nick = a.value.clone();
            m.nick_by = a.value.as_ref().map(|_| a.issuer);
            m.nick_stamp = Some(stamp);
        }
    }
    true
}

/// #69: the issue time for this member's next assertion on (subject, kind): now, or just after
/// the one it has applied if that is later (a fast clock elsewhere), so its own change is never
/// silently older than what it already shows.
fn next_name_at(g: &GroupState, subject: WalletAddress, kind: names::NameKind, now_ms: u64) -> u64 {
    let seen = g
        .members
        .iter()
        .find(|m| m.wallet == subject)
        .and_then(|m| match kind {
            names::NameKind::SelfName => m.name_stamp,
            names::NameKind::Nick => m.nick_stamp,
        });
    seen.map_or(now_ms, |s| now_ms.max(s.at.saturating_add(1)))
}

/// Upper bound on [`MemberDaemon::inbox`]: oldest envelopes beyond it are dropped, so a group that is
/// never polled cannot grow the daemon's memory without bound. Invitations are not counted and
/// never dropped for it; they have their own bound.
const INBOX_CAP: usize = 4096;

/// How many invitations wait here. Later ones are left at the relay until one is gone.
const INVITATION_CAP: usize = 256;

/// Upper bound on [`MemberDaemon::dropped`].
const DROPPED_CAP: usize = 4096;

/// A member who leaves cannot commit their own removal (an MLS rule), so another member does,
/// after a poll. The group's owner does it at once; the others wait, each this long after the one
/// before in address order, and only commit if nobody has. If two commit all the same, the relay
/// takes the first and the other member follows it.
const LEAVE_TURN_MS: u64 = 30_000;

/// Where and how the daemon persists its encrypted state.
struct PersistCtx {
    dir: PathBuf,
    /// The state keys (CPS-1, and v1 read only), derived from the identity seed, wiped on drop.
    key: persist::StateKey,
}

impl MemberDaemon {
    /// Bring up the daemon for `wallet` over a fresh IN-PROCESS relay owned by this wallet (single
    /// node). For a networked relay, use [`Self::new_with_relay`] with a `WsRelay`.
    pub fn new(
        wallet: EthWallet,
        domain: impl Into<String>,
        now: u64,
    ) -> Result<Self, DaemonError> {
        let domain = domain.into();
        let relay: Box<dyn Relay> =
            Box::new(InProcessRelay::new(&domain, wallet.address()).map_err(DaemonError::Relay)?);
        Self::new_with_relay(wallet, relay, domain, now)
    }

    /// Bring up the daemon for `wallet` over an INJECTED relay (in-process or a networked WS relay):
    /// mint the MLS identity, authenticate (SIWE), and publish the owner's key package.
    /// In-memory only — for a restart-durable daemon use [`Self::new_with_relay_persistent`].
    pub fn new_with_relay(
        wallet: EthWallet,
        relay: Box<dyn Relay>,
        domain: impl Into<String>,
        now: u64,
    ) -> Result<Self, DaemonError> {
        Self::build(wallet, relay, domain.into(), now, None)
    }

    /// Like [`Self::new`] but DURABLE (issue #3): snapshots MLS + group state to an
    /// encrypted file under `state_dir` and rehydrates it on startup, so groups survive
    /// a full restart. `seed` is the 32-byte identity seed (the daemon derives the
    /// state key from it and holds only the derived key, not the seed).
    pub fn new_persistent(
        wallet: EthWallet,
        domain: impl Into<String>,
        now: u64,
        state_dir: PathBuf,
        seed: &[u8; 32],
    ) -> Result<Self, DaemonError> {
        let domain = domain.into();
        let relay: Box<dyn Relay> =
            Box::new(InProcessRelay::new(&domain, wallet.address()).map_err(DaemonError::Relay)?);
        Self::new_with_relay_persistent(wallet, relay, domain, now, state_dir, seed)
    }

    /// Like [`Self::new_with_relay`] but DURABLE (issue #3): see [`Self::new_persistent`].
    pub fn new_with_relay_persistent(
        wallet: EthWallet,
        relay: Box<dyn Relay>,
        domain: impl Into<String>,
        now: u64,
        state_dir: PathBuf,
        seed: &[u8; 32],
    ) -> Result<Self, DaemonError> {
        let ctx = PersistCtx {
            dir: state_dir,
            key: persist::derive_state_key(seed),
        };
        Self::build(wallet, relay, domain.into(), now, Some(ctx))
    }

    /// The one construction path. `persist = Some` rehydrates any existing encrypted
    /// state (fail-closed on a corrupt/foreign file — never a silent empty start) and
    /// snapshots the freshly-published KeyPackage before returning; `None` is the
    /// historical in-memory behavior.
    fn build(
        wallet: EthWallet,
        mut relay: Box<dyn Relay>,
        domain: String,
        now: u64,
        persist: Option<PersistCtx>,
    ) -> Result<Self, DaemonError> {
        let identity = wallet.address().0;

        // Rehydrate from disk if persistence is on and a state file exists.
        let restored = match &persist {
            Some(ctx) => {
                match persist::load_state(&ctx.dir, &ctx.key, &identity)
                    .map_err(|e| DaemonError::Persist(e.to_string()))?
                {
                    Some(state) => Some(Self::rehydrate(state)?),
                    None => None,
                }
            }
            None => None,
        };

        let (mut mls, groups, inbox, consumed, dropped, read_ahead) = match restored {
            Some(mg) => mg,
            None => (
                MlsMember::new(&identity).map_err(|e| DaemonError::Mls(e.to_string()))?,
                Vec::new(),
                Vec::new(),
                std::collections::BTreeMap::new(),
                Vec::new(),
                Vec::new(),
            ),
        };

        // Authenticate + (re)publish this member's KeyPackage to whatever relay we were
        // given (a fresh in-process relay, or a reconnected WS relay). `publish_kp`
        // mints a new KeyPackage into the keystore, so we persist afterwards.
        let mut d_now = now;
        login(relay.as_mut(), &wallet, &domain, d_now)?;
        d_now += 1;
        // Owner decision 8: a PQ KeyPackage always (so PQ groups can add this member), and a
        // classic one only while classic groups may still be used.
        let policy = SuitePolicy::from_env().map_err(DaemonError::Mls)?;
        if persist.is_some() {
            replenish_persistent(
                relay.as_mut(),
                &wallet,
                &mut mls,
                &domain,
                &mut d_now,
                &policy,
            )?;
        } else {
            publish_member_kps(relay.as_mut(), &wallet, &mls, &domain, &mut d_now, &policy)?;
        }
        // A networked relay signs in again by itself after a redial (in the background, so no
        // request waits on it). It gets its own copy of the comms key, in this process only.
        let signer_wallet = EthWallet::from_secret_key(&wallet.secret_bytes())
            .map_err(|e| DaemonError::Relay(e.to_string()))?;
        relay.set_session_signer(SessionSigner {
            domain: domain.clone(),
            address: wallet.address(),
            sign: std::sync::Arc::new(move |m| signer_wallet.sign_siwe(m)),
        });

        let daemon = MemberDaemon {
            domain,
            wallet,
            mls,
            relay,
            groups,
            now: d_now + 1,
            persist,
            policy,
            grant_log: Vec::new(),
            inbox,
            consumed,
            drops: DeliveryDrops::default(),
            dropped,
            left_at_relay: BTreeSet::new(),
            ask_again: false,
            read_ahead,
            leave_turn_ms: LEAVE_TURN_MS,
        };
        daemon.persist_state()?;
        Ok(daemon)
    }

    /// Rebuild the MLS member + group registry from a decrypted, identity-verified
    /// [`persist::StateFile`]. Each group is reloaded from the rehydrated keystore via
    /// `MlsGroup::load` — no re-create, no new epoch.
    fn rehydrate(state: persist::StateFile) -> Result<Rehydrated, DaemonError> {
        let inbox = state.inbox;
        let consumed = state
            .consumed
            .into_iter()
            .map(|(g, w)| (g, w.into_iter().collect()))
            .collect();
        let mls = MlsMember::restore(&state.identity, &state.sig_pubkey, &state.mls_snapshot)
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        let mut groups = Vec::with_capacity(state.groups.len());
        for pg in state.groups {
            let handle = mls
                .load_group(&pg.mls_group_id)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            groups.push(GroupState {
                invitation: pg.invitation,
                leaving: pg.leaving,
                unsent_commit: pg.unsent_commit,
                id: pg.id,
                name: pg.name,
                handle,
                epoch: pg.epoch,
                members: pg
                    .members
                    .into_iter()
                    .map(|m| MemberInfo {
                        wallet: m.wallet,
                        sig_pubkey: m.sig_pubkey,
                        role: m.role,
                        name: m.name,
                        nick: m.nick,
                        nick_by: m.nick_by,
                        name_stamp: m.name_stamp,
                        nick_stamp: m.nick_stamp,
                    })
                    .collect(),
                names_sent_epoch: None,
            });
        }
        Ok((
            mls,
            groups,
            inbox,
            consumed,
            state.dropped,
            state.read_ahead,
        ))
    }

    /// Snapshot MLS secrets + the group registry to the encrypted state file. No-op
    /// when persistence is disabled. Called after every state mutation.
    fn persist_state(&self) -> Result<(), DaemonError> {
        let ctx = match &self.persist {
            Some(c) => c,
            None => return Ok(()),
        };
        let mls_snapshot = self
            .mls
            .snapshot_storage()
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        let groups = self
            .groups
            .iter()
            .map(|g| persist::PersistedGroup {
                id: g.id,
                mls_group_id: g.handle.group_id(),
                name: g.name.clone(),
                epoch: g.epoch,
                members: g
                    .members
                    .iter()
                    .map(|m| persist::PersistedMember {
                        wallet: m.wallet,
                        sig_pubkey: m.sig_pubkey.clone(),
                        role: m.role,
                        name: m.name.clone(),
                        nick: m.nick.clone(),
                        nick_by: m.nick_by,
                        name_stamp: m.name_stamp,
                        nick_stamp: m.nick_stamp,
                    })
                    .collect(),
                invitation: g.invitation,
                leaving: g.leaving.clone(),
                unsent_commit: g.unsent_commit.clone(),
            })
            .collect();
        let mut state = persist::StateFile::new(
            self.wallet.address().0.to_vec(),
            self.mls.sig_pubkey(),
            mls_snapshot,
            groups,
        );
        state.inbox = self.inbox.clone();
        state.dropped = self.dropped.clone();
        state.read_ahead = self.read_ahead.clone();
        state.consumed = self
            .consumed
            .iter()
            .map(|(g, w)| (*g, w.iter().map(|(s, h)| (*s, *h)).collect()))
            .collect();
        persist::write_state(&ctx.dir, &ctx.key, &state)
            .map_err(|e| DaemonError::Persist(e.to_string()))
    }

    /// GC-2: sign a role grant for `member` in `gid` with this member's comms key and send it
    /// to the group as an MLS application message. Every member verifies it against the
    /// group owner (the authenticated group-context extension) and its own roster before
    /// applying it.
    pub fn grant_role(
        &mut self,
        gid: GroupId,
        member: WalletAddress,
        role: Role,
        not_after: Option<u64>,
    ) -> Result<(), DaemonError> {
        let me = self.wallet.address();
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let g = &self.groups[gi];
        let owner = g.handle.owner().ok_or_else(|| {
            DaemonError::Rbac(
                "role grants not available for this group (created before 0.6.0)".into(),
            )
        })?;
        if member.0 == owner {
            return Err(DaemonError::Rbac(
                "the owner's role changes only by an ownership transfer".into(),
            ));
        }
        if !g.members.iter().any(|m| m.wallet == member) {
            return Err(DaemonError::NoMember(hex::encode(member.0)));
        }
        let my_role = effective_role(g, me);
        if role == Role::Admin && me.0 != owner {
            return Err(DaemonError::Rbac("only the owner grants Admin".into()));
        }
        if effective_role(g, member) == Role::Admin && role != Role::Admin && me.0 != owner {
            return Err(DaemonError::Rbac("only the owner demotes an Admin".into()));
        }
        // Signed with this member's COMMS key (the device-sealed comms identity, planset
        // 2026-11-07-v060 02 §5), not the custody wallet. The anti-escalation rule (`can_grant`)
        // is checked here and again by every receiver.
        //
        // No grant `generation` (that is `sign_group_grant`, for the relay's membership ops):
        // inside the group, MLS stops replay and receivers require issuer == authenticated
        // sender, so a generation would add nothing here.
        let a =
            rbac::sign_role_assertion(&self.wallet, my_role, member, role, Some(gid), not_after)
                .map_err(|e| DaemonError::Rbac(e.to_string()))?;
        self.send(gid, &grants::encode_grant_message(&a))?;
        // Applied locally only once the grant went out (#49 review P3).
        if let Some(m) = self.groups[gi]
            .members
            .iter_mut()
            .find(|m| m.wallet == member)
        {
            m.role = role;
        }
        Ok(())
    }

    /// GC-2: hand `gid` to `new_owner` (a current member). Only the current owner can.
    pub fn transfer_ownership(
        &mut self,
        gid: GroupId,
        new_owner: WalletAddress,
    ) -> Result<(), DaemonError> {
        let me = self.wallet.address();
        self.read_ahead(gid)?;
        self.send_unsent_commit(gid)?;
        let now = self.tick();
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let before = self.before_commit(gid)?;
        let (commit, epoch, recipients) = {
            let mls = &self.mls;
            let g = &mut self.groups[gi];
            let owner = g.handle.owner().ok_or_else(|| {
                DaemonError::Rbac(
                    "role grants not available for this group (created before 0.6.0)".into(),
                )
            })?;
            if owner != me.0 {
                return Err(DaemonError::Rbac(
                    "only the group owner can transfer it".into(),
                ));
            }
            if !g.members.iter().any(|m| m.wallet == new_owner) {
                return Err(DaemonError::NoMember(hex::encode(new_owner.0)));
            }
            let commit = g
                .handle
                .transfer_owner(mls, new_owner.0)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            g.epoch = g.handle.epoch();
            apply_owner_change(g, Some(owner), Some(new_owner.0));
            (commit, g.epoch, g.recipients(me))
        };
        self.persist_state()?;
        submit_commit(self.relay.as_mut(), gid, me, epoch, commit, recipients, now)
            .map_err(|e| self.undo_if_refused(gid, before, e))
    }

    /// Tests only: a group made the pre-0.6.0 way (no owner extension).
    #[cfg(test)]
    pub(crate) fn create_group_without_owner_for_test(
        &mut self,
        name: &str,
    ) -> Result<GroupId, DaemonError> {
        self.create_group_inner(name.to_string(), false)
    }

    /// GC-2: the group's owner as the authenticated group context names it (`None` for a
    /// group created before 0.6.0, where role grants are not available).
    pub fn group_owner(&self, gid: GroupId) -> Option<WalletAddress> {
        self.groups
            .iter()
            .find(|g| g.id == gid)
            .and_then(|g| g.handle.owner())
            .map(WalletAddress)
    }

    /// GC-2: why recent incoming role grants were refused (newest last, bounded).
    /// comms #55 review: envelopes dropped on receipt, by reason (counters since start).
    pub fn delivery_drops(&self) -> DeliveryDrops {
        self.drops
    }

    pub fn grant_rejections(&self) -> Vec<String> {
        self.grant_log.clone()
    }

    /// Whether a group created now uses the PQ suite (the default; see [`SuitePolicy`]).
    pub fn pq_mls(&self) -> bool {
        self.policy.new_group_is_pq(wall_ms())
    }

    /// L9-WP09: turn PQ groups on for this daemon (undoes a `CITRATE_COMMS_PQ_MLS=0` opt-out)
    /// and publish a PQ KeyPackage. Groups that already exist keep their suite.
    pub fn enable_pq_mls(&mut self) -> Result<(), DaemonError> {
        let now = self.tick();
        publish_kp_for(
            self.relay.as_mut(),
            &self.wallet,
            &self.mls,
            &self.domain,
            now,
            Suite::Pq,
        )?;
        self.policy.pq_default = true;
        self.persist_state()
    }

    /// This daemon's suite policy.
    pub fn suite_policy(&self) -> SuitePolicy {
        self.policy
    }

    /// Replace the suite policy. Tests only: a shipped daemon takes its policy from the
    /// environment alone, which cannot turn PQ groups off. Like the environment, it may only
    /// bring the classic cutoff forward, never push it past the compiled default.
    #[cfg(test)]
    pub fn set_suite_policy(&mut self, policy: SuitePolicy) -> Result<(), DaemonError> {
        if policy.classic_cutoff_ms > SuitePolicy::default().classic_cutoff_ms {
            return Err(DaemonError::Mls(format!(
                "{} may only bring the cutoff forward",
                comms_core::suite_policy::CLASSIC_CUTOFF_ENV
            )));
        }
        self.policy = policy;
        Ok(())
    }

    /// Owner decision 8: whether `gid`'s suite may be used now (send, add, invite).
    fn admit_group_suite(&self, gid: GroupId) -> Result<(), DaemonError> {
        let cp = self
            .group_ciphersuite(gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        self.policy.check_group(cp, wall_ms())?;
        Ok(())
    }

    /// L9-WP09: the ciphersuite code point of `gid` (0x0001 classic; this build's PQ code point,
    /// 0x004E on OpenMLS 0.9, see `comms_core::suite_policy`).
    pub fn group_ciphersuite(&self, gid: GroupId) -> Option<u16> {
        self.groups
            .iter()
            .find(|g| g.id == gid)
            .map(|g| g.handle.ciphersuite())
    }

    /// The owner's wallet address.
    pub fn owner(&self) -> WalletAddress {
        self.wallet.address()
    }

    fn tick(&mut self) -> u64 {
        self.now += 1;
        self.now
    }

    /// Create a group owned by this member. Returns its stable [`GroupId`].
    pub fn create_group(&mut self, name: impl Into<String>) -> Result<GroupId, DaemonError> {
        self.create_group_inner(name.into(), true)
    }

    /// `owned`: name this member as owner in the group context (GC-2). Always true outside
    /// tests; `false` reproduces a group made before 0.6.0.
    fn create_group_inner(&mut self, name: String, owned: bool) -> Result<GroupId, DaemonError> {
        // Fail fast, with no MLS state made, while the relay link is known to be down (a redial is
        // pending): the relay could not register the group, and a PQ group's keys take long enough
        // to make that an op would otherwise stall the caller (review P3-1).
        let link = self.relay.link_status();
        if link.retry_in_secs.is_some() {
            return Err(DaemonError::Relay(
                link.last_error
                    .unwrap_or_else(|| "the relay is not connected".to_string()),
            ));
        }
        let suite = if self.policy.new_group_is_pq(wall_ms()) {
            Suite::Pq
        } else {
            Suite::Classic
        };
        let handle = if owned {
            self.mls
                .create_group_owned_with(self.wallet.address().0, suite)
        } else {
            self.mls.create_group()
        }
        .map_err(|e| DaemonError::Mls(e.to_string()))?;
        let gid = GroupId(*blake3::hash(&handle.group_id()).as_bytes());
        let now = self.tick();
        self.relay
            .register_group(gid, self.wallet.address(), now)
            .map_err(|e| DaemonError::Relay(e.to_string()))?;
        let me = MemberInfo::new(self.wallet.address(), self.mls.sig_pubkey(), Role::Owner);
        self.groups
            .push(GroupState::new(gid, name, handle, 0, vec![me]));
        self.persist_state()?;
        Ok(gid)
    }

    /// The owner's groups, as `(id, name)`.
    pub fn list_groups(&self) -> Vec<(GroupId, String)> {
        self.groups.iter().map(|g| (g.id, g.name.clone())).collect()
    }

    /// The live MLS epoch of `gid`, read from the (possibly restored) group handle.
    /// After a restart this reflects the reloaded OpenMLS group state — proof that a
    /// persisted group came back as a real, usable MLS group and not just a registry
    /// row (issue #3).
    pub fn mls_epoch(&self, gid: GroupId) -> Result<u64, DaemonError> {
        self.groups
            .iter()
            .find(|g| g.id == gid)
            .map(|g| g.handle.epoch())
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))
    }

    /// Join a group this member was ADDED to on a shared relay (cross-node). Fetches the pending
    /// Welcome + the ratchet tree from the relay, joins the MLS group, and reconstructs the roster
    /// from the relay (addresses only — a joiner is not the admin, so it does not learn others'
    /// signature keys or roles). After this the member can decrypt group messages and address its own.
    pub fn join_group(&mut self, gid: GroupId, name: impl Into<String>) -> Result<(), DaemonError> {
        // The Welcome was delivered to this member's mailbox when the owner onboarded them.
        self.receive();
        let all: Vec<Envelope> = self
            .waiting()
            .filter(|e| e.group_id == gid)
            .cloned()
            .collect();
        let name = name.into();
        let mut first_err = None;
        // On an error the Welcome stays where it is, so a retry (e.g. after a transient relay
        // error fetching the tree) can still use it; a later one may work meanwhile.
        for welcome in all {
            match self.join_with_welcome(&welcome, name.clone(), false) {
                Ok(()) => return Ok(()),
                Err(why) => {
                    first_err.get_or_insert(why.into_error());
                }
            }
        }
        Err(first_err.unwrap_or_else(|| {
            DaemonError::Relay(format!(
                "no pending welcome for group {}",
                hex::encode(gid.0)
            ))
        }))
    }

    /// **Headless join.** Join EVERY group this member has a pending Welcome for, without the caller
    /// knowing the group ids. A human owner adds this member by address ("Add by address" in Commons)
    /// and the Welcome lands in this member's mailbox; a headless member (an ops bot) cannot be told
    /// the id out of band, so it accepts whatever it was added to. Returns the newly joined group
    /// ids (empty = nothing pending). Envelopes that are not join candidates stay buffered.
    ///
    /// Only an owner/admin of a group can produce a Welcome for it (the relay enforces that), so
    /// this admits the member to nothing a group's own owner did not choose.
    pub fn join_pending(&mut self) -> Result<Vec<GroupId>, DaemonError> {
        self.receive();
        let all: Vec<Envelope> = self.waiting().cloned().collect();
        let mut joined: Vec<GroupId> = Vec::new();
        let mut first_err = None;
        for e in all {
            if joined.contains(&e.group_id) {
                continue;
            }
            match self.join_with_welcome(&e, String::new(), false) {
                Ok(()) => joined.push(e.group_id),
                // A Welcome that can never work is not retried forever; surface the first
                // failure if nothing at all could be joined.
                Err(why) => {
                    if matches!(why, JoinFailure::Never(_)) {
                        self.discard_invitation(invitation_id(&e));
                    }
                    first_err.get_or_insert(why.into_error());
                }
            }
        }
        match (joined.is_empty(), first_err) {
            (true, Some(err)) => Err(err),
            _ => Ok(joined),
        }
    }

    /// The invitations that wait, oldest first: Welcomes for groups this member is not in.
    fn waiting(&self) -> impl Iterator<Item = &Envelope> {
        self.inbox.iter().filter(|e| {
            e.kind == EnvelopeKind::Welcome && !self.groups.iter().any(|g| g.id == e.group_id)
        })
    }

    /// Every invitation that waits, the oldest first. Fetches what the relay has, like a poll,
    /// and joins nothing: no Welcome is opened, so its key package stays unused.
    pub fn list_invitations(&mut self) -> Vec<Invitation> {
        self.receive();
        self.waiting()
            .map(|e| Invitation {
                id: invitation_id(e),
                group: e.group_id,
                from: e.sender,
            })
            .collect()
    }

    /// Join by exactly the invitation `id`. The sender the relay named and the group id are
    /// compared with the verified Welcome first; if one differs nothing is joined and the
    /// invitation is thrown away, as is any that can never work. After a failure that can pass
    /// it still waits. The group is on disk before this returns; asked again for the invitation
    /// it joined by, it is `Ok` again.
    pub fn accept_invitation(&mut self, id: [u8; 32]) -> Result<(), DaemonError> {
        if self.groups.iter().any(|g| g.invitation == Some(id)) {
            return Ok(());
        }
        self.receive();
        let welcome = self
            .waiting()
            .find(|e| invitation_id(e) == id)
            .cloned()
            .ok_or_else(|| DaemonError::NoInvitation(hex::encode(id)))?;
        self.join_with_welcome(&welcome, String::new(), true)
            .map_err(|why| {
                if matches!(why, JoinFailure::Never(_)) {
                    self.discard_invitation(id);
                }
                why.into_error()
            })
    }

    /// Throw the invitation `id` away unread, for good. The relay was told it may delete its
    /// copy when the invitation was fetched and stored; the sender is told nothing. `Ok` for an
    /// id that does not wait.
    pub fn drop_invitation(&mut self, id: [u8; 32]) -> Result<(), DaemonError> {
        if !self.waiting().any(|e| invitation_id(e) == id) {
            return Ok(());
        }
        let before = (self.inbox.clone(), self.dropped.clone());
        self.forget_invitations(|_, i| i == id);
        self.persist_state().inspect_err(|_| {
            (self.inbox, self.dropped) = before;
        })
    }

    /// [`Self::drop_invitation`] for one that can never work; a failed write is logged.
    fn discard_invitation(&mut self, id: [u8; 32]) {
        self.forget_invitations(|_, i| i == id);
        if let Err(e) = self.persist_state() {
            eprintln!("member-daemon: could not persist a discarded invitation, will retry: {e}");
        }
    }

    /// Take the Welcomes `gone` picks (by group and id) out of the inbox and remember their ids.
    fn forget_invitations(&mut self, gone: impl Fn(GroupId, [u8; 32]) -> bool) {
        let dropped = &mut self.dropped;
        self.inbox.retain(|e| {
            if e.kind != EnvelopeKind::Welcome {
                return true;
            }
            let id = invitation_id(e);
            if !gone(e.group_id, id) {
                return true;
            }
            remember_dropped(dropped, id);
            false
        });
        self.ask_again = true;
    }

    /// Forget an invitation once the same sender sent a newer one to the same group. MLS lets
    /// nobody be added twice, so that sender took the older one back in between.
    fn forget_superseded(&mut self) {
        let mut newest = std::collections::BTreeMap::new();
        for e in self.waiting() {
            let seq = newest.entry((e.group_id, e.sender)).or_insert(e.group_seq);
            *seq = (*seq).max(e.group_seq);
        }
        let dropped = &mut self.dropped;
        self.inbox.retain(|e| {
            let old = e.kind == EnvelopeKind::Welcome
                && newest
                    .get(&(e.group_id, e.sender))
                    .is_some_and(|seq| e.group_seq < *seq);
            if old {
                remember_dropped(dropped, invitation_id(e));
            }
            !old
        });
    }

    /// Process one Welcome: fetch the group's public ratchet tree, join the MLS group, and record
    /// the roster from the relay (addresses only — a joiner is not the admin, so it does not learn
    /// others' signature keys or roles), less anyone who is not in the MLS tree. `checked`: join
    /// only if the envelope's sender and group are the ones inside the Welcome. Other Welcomes
    /// for the group are thrown away. On a failure everything is as before.
    fn join_with_welcome(
        &mut self,
        e: &Envelope,
        name: String,
        checked: bool,
    ) -> Result<(), JoinFailure> {
        use JoinFailure::{Later, Never};
        let (gid, me) = (e.group_id, self.wallet.address());
        // Everything the relay has to say comes first: once the Welcome is opened nothing
        // depends on the relay any more.
        let tree = self
            .relay
            .ratchet_tree(gid)
            .map_err(|e| Later(DaemonError::Relay(e)))?
            .ok_or_else(|| Later(DaemonError::Relay("group has no ratchet tree".into())))?;
        // Owner decision 8: never join a classic group after the cutoff. Checked before OpenMLS
        // stages the group into the keystore.
        let cp = comms_core::mls::join_message_ciphersuite(&e.ciphertext)
            .map_err(|e| Never(DaemonError::Mls(e.to_string())))?;
        self.policy
            .check_group(cp, wall_ms())
            .map_err(|e| Never(e.into()))?;
        let roster = match self.relay.group_members(gid) {
            Ok(r) => r.unwrap_or_default(),
            // The invitation was taken back: this member was removed before it joined.
            Err(e) if not_a_member(&e) => return Err(Never(DaemonError::Relay(e))),
            Err(e) => return Err(Later(DaemonError::Relay(e))),
        };
        let before = zeroize::Zeroizing::new(
            self.mls
                .snapshot_storage()
                .map_err(|e| Later(DaemonError::Mls(e.to_string())))?,
        );
        let handle = match self.mls.join_if(&e.ciphertext, &tree, |origin| {
            !checked
                || (origin.sender_identity == e.sender.0
                    && *blake3::hash(&origin.group_id).as_bytes() == gid.0)
        }) {
            Ok(h) => h,
            Err(e) => {
                self.restore_mls(&before);
                return Err(Never(DaemonError::Mls(e.to_string())));
            }
        };
        let epoch = handle.epoch();
        let inside = handle.member_identities();
        let members = roster
            .into_iter()
            .filter(|w| inside.iter().any(|m| m[..] == w.0))
            .map(|w| {
                let sig = if w == me {
                    self.mls.sig_pubkey()
                } else {
                    Vec::new()
                };
                MemberInfo::new(w, sig, Role::Member)
            })
            .collect();
        let undo = (self.inbox.clone(), self.dropped.clone());
        let id = invitation_id(e);
        let mut group = GroupState::new(gid, name, handle, epoch, members);
        group.invitation = Some(id);
        self.groups.push(group);
        self.inbox
            .retain(|w| w.kind != EnvelopeKind::Welcome || invitation_id(w) != id);
        self.forget_invitations(|g, _| g == gid);
        record_consumed(self.consumed.entry(gid).or_default(), e);
        if let Err(err) = self.persist_state() {
            self.groups.pop();
            (self.inbox, self.dropped) = undo;
            self.restore_mls(&before);
            return Err(Later(err));
        }
        Ok(())
    }

    /// Put the MLS keystore back to a snapshot of its own taken a moment ago.
    fn restore_mls(&mut self, before: &[u8]) {
        match MlsMember::restore(&self.wallet.address().0, &self.mls.sig_pubkey(), before) {
            Ok(m) => self.mls = m,
            Err(e) => eprintln!("member-daemon: could not undo an MLS change: {e}"),
        }
    }

    /// Leave `gid`: ask the others to take this member out, then delete what is held of the
    /// group here. They stop showing and addressing it when they read the request, and one of
    /// them commits the removal, which gives the group new keys (see [`LEAVE_TURN_MS`]). The
    /// relay is not told to take this member off the group: it may still count them as a member.
    ///
    /// The owner cannot leave while others are in the group: its role would go with it. It
    /// hands the group over first ([`Self::transfer_ownership`]). That does not hand over adding
    /// by address and removing: the relay takes those from whoever made the group. If the request
    /// cannot be sent, this is an error and the member is still in the group.
    pub fn leave_group(&mut self, gid: GroupId) -> Result<(), DaemonError> {
        let me = self.wallet.address();
        let mut asked_at = None;
        // The request is read only by members in the same epoch. If a Commit got to the relay
        // before it, ask once more in the new epoch.
        for _ in 0..4 {
            self.read_ahead(gid)?;
            self.send_unsent_commit(gid)?;
            let now = self.tick();
            let mls = &self.mls;
            let g = self
                .groups
                .iter_mut()
                .find(|g| g.id == gid)
                .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
            let recipients = g.recipients(me);
            if recipients.is_empty() || asked_at == Some(g.epoch) {
                break;
            }
            if g.handle.owner() == Some(me.0) {
                return Err(DaemonError::Rbac(
                    "the owner cannot leave while others are in the group; transfer it first"
                        .into(),
                ));
            }
            let request = g
                .handle
                .request_leave(mls)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            let epoch = g.epoch;
            // As in `send`: the used generation is on disk before the relay sees the message.
            self.persist_state()?;
            let sent = self.relay.submit_as(
                me,
                Envelope {
                    group_id: gid,
                    epoch: EpochId(epoch),
                    kind: EnvelopeKind::Proposal,
                    sender: me,
                    recipients,
                    ciphertext: request,
                    group_seq: None,
                },
                now,
            );
            match sent {
                Ok(_) => asked_at = Some(epoch),
                // Taken out by somebody else already: there is nothing to ask for.
                Err(_) if matches!(self.relay.group_members(gid), Err(e) if not_a_member(&e)) => {
                    break
                }
                Err(e) => return Err(DaemonError::Relay(e)),
            }
        }
        self.delete_group(gid)
    }

    /// Read everything that waits for `gid`, keep the messages for the next poll, and take out
    /// who asked to leave. Whoever is about to change the group does this first: what waits
    /// belongs to the epoch the change ends.
    fn read_ahead(&mut self, gid: GroupId) -> Result<(), DaemonError> {
        self.retry_unsent_commit(gid);
        self.read_waiting(gid, true)?;
        if let Err(e) = self.finish_leaves(gid) {
            eprintln!("member-daemon: removing who left failed, will retry: {e}");
        }
        Ok(())
    }

    /// Before mail is read: learn whether an unconfirmed removal Commit was taken, because then
    /// the mail that follows is of the new epoch. While the relay cannot say, that mail is left
    /// in the inbox (see [`Self::read_waiting`]).
    fn retry_unsent_commit(&mut self, gid: GroupId) {
        if self.groups.iter().any(|g| g.id == gid) {
            if let Err(e) = self.send_unsent_commit(gid) {
                eprintln!("member-daemon: a removal is not confirmed yet, will retry: {e}");
            }
        }
    }

    /// Delete everything held of `gid`, in memory, in the keystore and on disk. If the disk
    /// refuses, the group is still there.
    fn delete_group(&mut self, gid: GroupId) -> Result<(), DaemonError> {
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let before = zeroize::Zeroizing::new(
            self.mls
                .snapshot_storage()
                .map_err(|e| DaemonError::Mls(e.to_string()))?,
        );
        let mls_id = self.groups[gi].handle.group_id();
        self.groups[gi]
            .handle
            .delete(&self.mls)
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        let mut group = self.groups.remove(gi);
        let undo = (
            self.inbox.clone(),
            self.dropped.clone(),
            self.consumed.remove(&gid),
            self.read_ahead.clone(),
        );
        self.read_ahead.retain(|m| m.group != gid);
        self.inbox.retain(|e| e.group_id != gid);
        if let Some(id) = group.invitation {
            remember_dropped(&mut self.dropped, id);
        }
        if let Err(e) = self.persist_state() {
            self.restore_mls(&before);
            group.handle = self
                .mls
                .load_group(&mls_id)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            self.groups.insert(gi, group);
            (self.inbox, self.dropped) = (undo.0, undo.1);
            self.consumed.extend(undo.2.map(|w| (gid, w)));
            self.read_ahead = undo.3;
            return Err(e);
        }
        self.ask_again = true;
        Ok(())
    }

    /// Commit the removal of members who asked to leave `gid`, if it is this member's turn
    /// ([`LEAVE_TURN_MS`]). A plain Commit: recipients come from the MLS
    /// tree, not from the relay's routing roster, so nobody addresses who left any more.
    fn finish_leaves(&mut self, gid: GroupId) -> Result<(), DaemonError> {
        self.send_unsent_commit(gid)?;
        let me = self.wallet.address();
        let (mls, turn_ms) = (&self.mls, self.leave_turn_ms);
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let owner = g.handle.owner();
        let before_me = g
            .members
            .iter()
            .map(|m| (Some(m.wallet.0) != owner, m.wallet.0))
            .filter(|m| *m < (Some(me.0) != owner, me.0))
            .count() as u64;
        let now = wall_ms();
        if !g
            .leaving
            .iter()
            .any(|l| now.saturating_sub(l.since_ms) >= before_me * turn_ms)
        {
            return Ok(());
        }
        let keys: Vec<Vec<u8>> = g.leaving.iter().map(|l| l.leaf_key.clone()).collect();
        let commit = g
            .handle
            .stage_removal(mls, &keys)
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        g.unsent_commit = Some(commit);
        if let Err(e) = self.persist_state() {
            self.drop_unsent_commit(gid)?;
            return Err(e);
        }
        self.send_unsent_commit(gid)
    }

    /// Give the relay the removal Commit of `gid` that it has not confirmed, if there is one,
    /// and move on to the new epoch once it has. Sending the same Commit twice is safe (the
    /// relay answers the second as the first), so a lost answer or a restart is made good here.
    fn send_unsent_commit(&mut self, gid: GroupId) -> Result<(), DaemonError> {
        let me = self.wallet.address();
        let Some(g) = self.groups.iter().find(|g| g.id == gid) else {
            return Err(DaemonError::NoGroup(hex::encode(gid.0)));
        };
        let Some(commit) = g.unsent_commit.clone() else {
            return Ok(());
        };
        let (epoch, recipients) = (g.epoch + 1, g.recipients(me));
        let now = self.tick();
        match submit_commit(self.relay.as_mut(), gid, me, epoch, commit, recipients, now) {
            Ok(()) => {}
            // Another member's Commit was first. It is in the mailbox and the next poll follows
            // it; whoever is still in the tree then is removed anew.
            Err(DaemonError::Relay(e)) if epoch_taken(&e) => {
                self.drop_unsent_commit(gid)?;
                return self.persist_state();
            }
            Err(e) => return Err(e),
        }
        // Whatever reached the relay before this Commit can only be read before the merge: a
        // request to leave or a message sent in the old epoch.
        self.read_waiting(gid, true)?;
        let mls = &self.mls;
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == gid) {
            g.handle
                .merge_pending(mls)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            g.epoch = g.handle.epoch();
            g.unsent_commit = None;
            reconcile_roster(g);
        }
        self.persist_state()
    }

    /// What [`Self::undo_if_refused`] needs to take a Commit back.
    fn before_commit(&self, gid: GroupId) -> Result<BeforeCommit, DaemonError> {
        let g = self
            .groups
            .iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        Ok(BeforeCommit {
            keys: zeroize::Zeroizing::new(
                self.mls
                    .snapshot_storage()
                    .map_err(|e| DaemonError::Mls(e.to_string()))?,
            ),
            epoch: g.epoch,
            members: g.members.clone(),
        })
    }

    /// The relay did not take a Commit that is merged here. If that is certain ([`never_taken`]),
    /// put the group back to where it was; if another member's Commit was first, the next poll
    /// follows that one. Returns `error`.
    fn undo_if_refused(
        &mut self,
        gid: GroupId,
        before: BeforeCommit,
        error: DaemonError,
    ) -> DaemonError {
        if !matches!(&error, DaemonError::Relay(e) if never_taken(e)) {
            return error;
        }
        self.restore_mls(&before.keys);
        let mls = &self.mls;
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == gid) {
            match mls.load_group(&g.handle.group_id()) {
                Ok(handle) => {
                    g.handle = handle;
                    g.epoch = before.epoch;
                    g.members = before.members;
                }
                Err(e) => eprintln!("member-daemon: could not reload the group: {e}"),
            }
        }
        if let Err(e) = self.persist_state() {
            eprintln!("member-daemon: could not persist an undone change, will retry: {e}");
        }
        error
    }

    fn drop_unsent_commit(&mut self, gid: GroupId) -> Result<(), DaemonError> {
        let mls = &self.mls;
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == gid) {
            g.unsent_commit = None;
            g.handle
                .discard_pending(mls)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
        }
        Ok(())
    }

    /// Everything waiting for this member: envelopes an earlier op fetched but did not consume,
    /// then whatever the relay has delivered since (in delivery order).
    ///
    /// GC-1 review P2: newly fetched envelopes go into the persisted inbox first, and only then
    /// is the relay told it may delete them, so a crash or a dropped socket anywhere in between
    /// leaves the relay's copy in place and it is sent again.
    fn take_inbox(&mut self) -> Vec<Envelope> {
        self.receive();
        std::mem::take(&mut self.inbox)
    }

    /// Fetch what the relay has delivered into the inbox.
    ///
    /// Some of it is left at the relay, to be sent again when it can be used: invitations beyond
    /// [`INVITATION_CAP`], so none that waits is pushed out; what is sent to a group whose
    /// invitation waits, so whoever accepts later can follow the group from there; and
    /// invitations to a group this member is in, for after it left.
    fn receive(&mut self) {
        let me = self.wallet.address();
        if std::mem::take(&mut self.ask_again) && !self.left_at_relay.is_empty() {
            match self.relay.redeliver() {
                Ok(()) => self.left_at_relay.clear(),
                Err(e) => {
                    self.ask_again = true;
                    eprintln!("member-daemon: could not ask the relay again, will retry: {e}");
                }
            }
        }
        let joined: BTreeSet<GroupId> = self.groups.iter().map(|g| g.id).collect();
        let used: BTreeSet<[u8; 32]> = self.groups.iter().filter_map(|g| g.invitation).collect();
        let mut held: BTreeSet<[u8; 32]> = self.waiting().map(invitation_id).collect();
        let mut later: BTreeSet<GroupId> = self.waiting().map(|e| e.group_id).collect();
        later.extend(&self.left_at_relay);
        let mut from: BTreeSet<(GroupId, WalletAddress)> =
            self.waiting().map(|e| (e.group_id, e.sender)).collect();
        let (left, consumed, dropped) = (&mut self.left_at_relay, &self.consumed, &self.dropped);
        let known = |e: &Envelope, id: &[u8; 32]| {
            is_copy(consumed.get(&e.group_id), e) || used.contains(id) || dropped.contains(id)
        };
        let mut count = held.len();
        let mut fresh = self.relay.fetch_if(&me, &mut |e| {
            let gid = e.group_id;
            let is_member = joined.contains(&gid);
            let take = if e.kind == EnvelopeKind::Welcome {
                let id = invitation_id(e);
                if known(e, &id) || held.contains(&id) {
                    return true;
                }
                // One that replaces an older one takes its place (`forget_superseded`).
                let replaces = from.contains(&(gid, e.sender));
                let room = !is_member && (replaces || count < INVITATION_CAP);
                if room {
                    held.insert(id);
                    from.insert((gid, e.sender));
                    count += usize::from(!replaces);
                }
                later.insert(gid);
                room
            } else {
                is_member || !later.contains(&gid)
            };
            if !take {
                left.insert(gid);
            }
            take
        });
        // comms #51 item 1: drop copies the relay resent (no ack reached it): already consumed,
        // already in the inbox, or twice in this batch. The ack below still covers them. Of two
        // in this batch the later one stays: it came in the relay's order, with everything the
        // relay still keeps for this member.
        let to_ack = !fresh.is_empty();
        let mut seen: BTreeSet<(GroupId, u64, [u8; 32])> = self
            .inbox
            .iter()
            .filter_map(|e| e.group_seq.map(|s| (e.group_id, s, ct_hash(e))))
            .collect();
        let mut seen_ids: BTreeSet<[u8; 32]> = self.waiting().map(invitation_id).collect();
        let before = fresh.len();
        fresh.reverse();
        fresh.retain(|e| {
            if e.kind == EnvelopeKind::Welcome {
                let id = invitation_id(e);
                if known(e, &id) || !seen_ids.insert(id) {
                    return false;
                }
            }
            match e.group_seq {
                Some(s) => {
                    !is_copy(consumed.get(&e.group_id), e)
                        && seen.insert((e.group_id, s, ct_hash(e)))
                }
                None => true,
            }
        });
        fresh.reverse();
        let copies = (before - fresh.len()) as u64;
        if copies > 0 {
            self.drops.copies += copies;
            eprintln!("member-daemon: dropped {copies} resent cop(ies) of consumed or held mail");
        }
        // Mail for a group that is neither joined nor waiting could never be used.
        fresh.retain(|e| e.kind == EnvelopeKind::Welcome || joined.contains(&e.group_id));
        if !fresh.is_empty() {
            self.inbox.extend(fresh);
            self.forget_superseded();
            if let Err(e) = self.persist_state() {
                eprintln!("member-daemon: inbox not persisted, not acknowledging: {e}");
                return;
            }
        }
        if to_ack {
            if let Err(e) = self.relay.ack_delivered() {
                eprintln!("member-daemon: relay ack failed, it will resend: {e}");
            }
        }
    }

    /// Put fetched-but-unconsumed envelopes back, keeping only those a later op can still use: any
    /// envelope for a group we are in (another group's poll consumes it), and Welcomes for groups
    /// we have not joined (join candidates). Anything else could never be consumed and is dropped.
    ///
    /// GC-1: whenever the inbox changes here it is persisted, so fetched-but-unconsumed mail
    /// survives a daemon restart. A failed write is logged and left for the next persist (the
    /// envelopes stay in memory meanwhile).
    fn stash(&mut self, envs: Vec<Envelope>) {
        let groups = &self.groups;
        let before = self.inbox.len();
        self.inbox.extend(envs.into_iter().filter(|e| {
            let joined = groups.iter().any(|g| g.id == e.group_id);
            joined != (e.kind == EnvelopeKind::Welcome)
        }));
        let mail = |e: &Envelope| e.kind != EnvelopeKind::Welcome;
        let mut excess = self.inbox.iter().filter(|e| mail(e)).count();
        excess = excess.saturating_sub(INBOX_CAP);
        if excess > 0 {
            self.inbox.retain(|e| {
                let drop = excess > 0 && mail(e);
                excess -= usize::from(drop);
                !drop
            });
        }
        if self.inbox.len() != before {
            if let Err(e) = self.persist_state() {
                eprintln!("member-daemon: could not persist the inbox, will retry: {e}");
            }
        }
    }

    /// **INVITE-S2 (owner mints).** Export this group's PUBLIC `GroupInfo` and publish a
    /// single-use, group-bound, owner-TTL'd invite to the relay under `token_hash`
    /// (`= BLAKE3(token)`, computed by the caller — the token itself never touches the
    /// relay). After this the owner can go OFFLINE: a token-holder self-admits by external
    /// commit with no further owner action.
    pub fn publish_invite(
        &mut self,
        gid: GroupId,
        token_hash: [u8; 32],
        expires_at: u64,
    ) -> Result<(), DaemonError> {
        let inviter = self.wallet.address();
        self.admit_group_suite(gid)?;
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let group_info = self.groups[gi]
            .handle
            .export_group_info(&self.mls)
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        self.relay
            .publish_invite(inviter, gid, token_hash, group_info, expires_at)
            .map_err(DaemonError::Relay)?;
        Ok(())
    }

    /// **INVITE-S2 (owner revokes).** Tombstone a previously-minted invite so every later
    /// redeem of it fails closed. With `report_used`, an invite that was already redeemed is
    /// refused with the relay's `INVITE_ALREADY_USED` message (passed through as
    /// [`DaemonError::Relay`]).
    pub fn revoke_invite(
        &mut self,
        token_hash: [u8; 32],
        report_used: bool,
    ) -> Result<(), DaemonError> {
        let caller = self.wallet.address();
        self.relay
            .revoke_invite(caller, token_hash, report_used)
            .map_err(DaemonError::Relay)
    }

    /// **INVITE-S2 (invitee self-admits).** Redeem an invite by its raw `token`: the relay
    /// validates + consumes it and returns the owner's PUBLIC `GroupInfo`; this member then
    /// self-admits by MLS external commit, publishes the resulting commit to the existing
    /// members, and records the joined group locally (durable via the Phase-1 persistence
    /// path, so the new group survives a restart). No owner action is required at join time.
    pub fn redeem_invite(
        &mut self,
        gid: GroupId,
        token: Vec<u8>,
        name: impl Into<String>,
    ) -> Result<(), DaemonError> {
        let joiner = self.wallet.address();
        let now = self.tick();
        // A fresh KeyPackage accompanies the redeem (mutates the keystore → persist below).
        let key_package = self
            .mls
            .fresh_key_package()
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        let (group_info, _mint_epoch) = self
            .relay
            .redeem_invite(joiner, gid, token, key_package, now)
            .map_err(DaemonError::Relay)?;
        // Self-admit by external commit — no owner participation.
        // Owner decision 8: never self-admit into a classic group after the cutoff (checked before
        // OpenMLS stages the external commit).
        let cp = comms_core::mls::join_message_ciphersuite(&group_info)
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        self.policy.check_group(cp, wall_ms())?;
        let (handle, commit) = self
            .mls
            .external_commit_join(&group_info)
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        let commit_epoch = handle.epoch();
        // The relay added us to the routing roster at redeem; learn the existing members so
        // the external commit fans out to them.
        let members = self
            .relay
            .group_members(gid)
            .map_err(DaemonError::Relay)?
            .unwrap_or_default();
        // The relay's roster is for routing; who is in the MLS tree is a member.
        let inside = handle.member_identities();
        let recipients: Vec<WalletAddress> = members
            .into_iter()
            .filter(|a| *a != joiner && inside.iter().any(|m| m[..] == a.0))
            .collect();
        submit_commit(
            self.relay.as_mut(),
            gid,
            joiner,
            commit_epoch,
            commit,
            recipients.clone(),
            now,
        )?;
        // Record local group state: existing members (addresses only — a joiner does not
        // learn others' MLS signature keys) + self.
        let mut member_infos: Vec<MemberInfo> = recipients
            .iter()
            .map(|w| MemberInfo::new(*w, Vec::new(), Role::Member))
            .collect();
        member_infos.push(MemberInfo::new(joiner, self.mls.sig_pubkey(), Role::Member));
        self.groups.push(GroupState::new(
            gid,
            name.into(),
            handle,
            commit_epoch,
            member_infos,
        ));
        self.persist_state()?;
        Ok(())
    }

    /// Add `member` to `gid`. Requires the member to have published a key package to the relay
    /// (they do so on their own startup). Produces the real MLS commit + welcome, submits the
    /// commit to existing members, and onboards the joiner. Returns the welcome material.
    pub fn add_member(
        &mut self,
        gid: GroupId,
        member: WalletAddress,
    ) -> Result<AddResult, DaemonError> {
        let owner = self.wallet.address();
        self.admit_group_suite(gid)?;
        self.read_ahead(gid)?;
        // Somebody who left and is invited again must be out of the tree first.
        self.finish_leaves(gid)?;
        let now = self.tick();
        // L9-WP09: a KeyPackage of the group's own suite (a PQ group takes only PQ packages).
        let suite = self
            .groups
            .iter()
            .find(|g| g.id == gid)
            .map(|g| g.handle.ciphersuite())
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let want = comms_core::suite_policy::is_pq(suite).then_some(suite);
        let kp = self
            .relay
            .take_key_package_for(&member, want)
            .map_err(DaemonError::Relay)?
            .ok_or_else(|| DaemonError::NoKeyPackage(hex::encode(member.0)))?;
        // The relay is untrusted (RFC 9420 §3; `01_SCOPE.md` §2). Verify HERE, in
        // the client admitting the member, that this KeyPackage genuinely belongs
        // to `member` before it is added and before its `mls_sig_pubkey` is trusted
        // as this member's identity. A hostile relay that skips its own check and
        // substitutes a KeyPackage is rejected here (CM2-B-A001).
        comms_core::mls::verify_incoming_key_package(&kp, &member)
            .map_err(|e| DaemonError::Mls(e.to_string()))?;
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        // Snapshot the recipients (existing members, minus the owner-sender) BEFORE the mutation.
        let commit_recipients = self.groups[gi].recipients(owner);
        let member_sig = kp.mls_sig_pubkey.clone();
        let before = self.before_commit(gid)?;
        // Disjoint field borrows: self.mls (immutable) + self.groups[gi] (mutable).
        let (commit, welcome, ratchet_tree, epoch) = {
            let mls = &self.mls;
            let g = &mut self.groups[gi];
            let out = g
                .handle
                .add(mls, &kp.key_package)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            g.epoch += 1;
            g.members
                .push(MemberInfo::new(member, member_sig, Role::Member));
            (out.commit, out.welcome, out.ratchet_tree, g.epoch)
        };
        // Deliver the commit to existing members, then onboard the joiner (welcome + tree).
        submit_commit(
            self.relay.as_mut(),
            gid,
            owner,
            epoch,
            commit,
            commit_recipients,
            now,
        )
        .map_err(|e| self.undo_if_refused(gid, before, e))?;
        onboard(
            self.relay.as_mut(),
            gid,
            owner,
            member,
            epoch,
            welcome.clone(),
            ratchet_tree.clone(),
            now,
        )?;
        self.persist_state()?;
        // L4-WP05: the joiner learns the names already set (once per epoch).
        if let Err(e) = self.maybe_resend_names(gid) {
            eprintln!("member-daemon: re-sending names after the add failed: {e}");
        }
        Ok(AddResult {
            member,
            welcome,
            ratchet_tree,
        })
    }

    /// Encrypt `text` to the group and submit it to the members (excluding the owner-sender).
    pub fn send(&mut self, gid: GroupId, text: &str) -> Result<(), DaemonError> {
        let owner = self.wallet.address();
        self.admit_group_suite(gid)?;
        self.send_unsent_commit(gid)?;
        let now = self.tick();
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let (ct, epoch, recipients) = {
            let mls = &self.mls;
            let g = &mut self.groups[gi];
            let ct = g
                .handle
                .send(mls, text.as_bytes())
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            let recipients = g.recipients(owner);
            (ct, g.epoch, recipients)
        };
        // `create_message` ratcheted the MLS message-generation state. Persist it BEFORE the
        // relay sees the ciphertext: if the relay took it but the answer was lost, or the daemon
        // died right after submitting, a restart must not encrypt again under the same
        // generation. A failed submit then only skips a generation, which receivers tolerate.
        self.persist_state()?;
        self.relay
            .submit_as(
                owner,
                Envelope {
                    group_id: gid,
                    epoch: EpochId(epoch),
                    kind: EnvelopeKind::Application,
                    sender: owner,
                    recipients,
                    ciphertext: ct,
                    group_seq: None,
                },
                now,
            )
            .map_err(|e| DaemonError::Relay(e.to_string()))?;
        Ok(())
    }

    /// Drain the owner's mailbox and decrypt the Application messages for `gid`. Incoming
    /// **Commit** envelopes (a membership change committed by another member — notably a
    /// self-admitted joiner's INVITE-S2 external commit) are merged here too, advancing this
    /// member to the shared epoch and reconciling the roster from the authenticated MLS tree
    /// (not relay metadata). Envelopes are processed in delivery order, so a Commit that
    /// precedes application traffic at the new epoch is applied first.
    pub fn poll_messages(&mut self, gid: GroupId) -> Result<Vec<Msg>, DaemonError> {
        self.retry_unsent_commit(gid);
        let new = self.read_waiting(gid, false)?;
        let mut out = self.take_read_ahead(gid);
        let mut stored = !out.is_empty();
        out.extend(new);
        // With everything read, take out who asked to leave.
        if let Err(e) = self.finish_leaves(gid) {
            eprintln!("member-daemon: removing who left failed, will retry: {e}");
        }
        let more = self.take_read_ahead(gid);
        stored |= !more.is_empty();
        out.extend(more);
        if stored {
            // They are handed out now. If this write fails they are only returned once more
            // after a restart.
            if let Err(e) = self.persist_state() {
                eprintln!("member-daemon: could not persist the returned messages: {e}");
            }
        }
        Ok(out)
    }

    fn take_read_ahead(&mut self, gid: GroupId) -> Vec<Msg> {
        let (out, rest) = std::mem::take(&mut self.read_ahead)
            .into_iter()
            .partition(|m| m.group == gid);
        self.read_ahead = rest;
        out
    }

    /// Read the mail for `gid` that is here or at the relay now, in one pass.
    ///
    /// For a poll (`store` false) it stops at the first envelope that cannot be read, which is
    /// consumed and the error; what was read before it goes to [`Self::read_ahead`]. With
    /// `store` it goes on past such envelopes and puts every message there. Either way that is
    /// on disk in the same write that marks the messages as read.
    fn read_waiting(&mut self, gid: GroupId, store: bool) -> Result<Vec<Msg>, DaemonError> {
        // Check membership BEFORE draining, so an unknown group id cannot eat other groups' mail.
        if !self.groups.iter().any(|g| g.id == gid) {
            return Err(DaemonError::NoGroup(hex::encode(gid.0)));
        }
        let envs = self.take_inbox();
        let now = self.tick();
        let mut rejected: Vec<String> = Vec::new();
        let mut out = Vec::new();
        let mut changed = false;
        // Envelopes for OTHER groups (and anything left after a failure) go back to the inbox
        // instead of being dropped: `fetch` drained them from the relay session.
        let mut keep = Vec::new();
        let mut failure = None;
        let mut unreadable = 0;
        let mut window = self.consumed.get(&gid).cloned().unwrap_or_default();
        let mut window_changed = false;
        let mut resend_due = false;
        {
            let mls = &self.mls;
            let g = self
                .groups
                .iter_mut()
                .find(|g| g.id == gid)
                .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
            let mut iter = envs.into_iter();
            for e in iter.by_ref() {
                // Mail from after our own Commit, which the relay took but has not confirmed: it
                // can be read once that is merged. A rival's Commit names the same epoch.
                let ahead = g.epoch + u64::from(e.kind == EnvelopeKind::Commit);
                if e.group_id != gid || (g.unsent_commit.is_some() && e.epoch.0 > ahead) {
                    keep.push(e);
                    continue;
                }
                // comms #51 item 1 / #55: an exact copy of something already consumed is
                // dropped unread; anything else is recorded as consumed before processing.
                if is_copy(Some(&window), &e) {
                    self.drops.copies += 1;
                    continue;
                }
                if e.group_seq.is_some() {
                    record_consumed(&mut window, &e);
                    window_changed = true;
                }
                match e.kind {
                    EnvelopeKind::Commit => {
                        // Merge an incoming membership commit (e.g. a self-admitted joiner).
                        let owner_before = g.handle.owner();
                        if let Err(err) = g.handle.process_commit(mls, &e.ciphertext) {
                            failure = Some(DaemonError::Mls(err.to_string()));
                            unreadable += 1;
                            if store {
                                continue;
                            }
                            break;
                        }
                        g.epoch = g.handle.epoch();
                        if !g.handle.has_pending() {
                            // Merging this Commit discarded our own for the same epoch.
                            g.unsent_commit = None;
                        }
                        resend_due |= reconcile_roster(g);
                        let owner_after = g.handle.owner();
                        if owner_after != owner_before {
                            apply_owner_change(g, owner_before, owner_after);
                        }
                        changed = true;
                    }
                    EnvelopeKind::Application => {
                        let received = match g.handle.receive(mls, &e.ciphertext) {
                            Ok(r) => r,
                            Err(err) => {
                                failure = Some(DaemonError::Mls(err.to_string()));
                                unreadable += 1;
                                if store {
                                    continue;
                                }
                                break;
                            }
                        };
                        changed = true;
                        // L4-WP06: the receive time is this daemon's clock at decrypt.
                        let received_at_ms = wall_ms();
                        let body = match String::from_utf8(received.plaintext) {
                            Ok(b) => b,
                            Err(_) => {
                                failure = Some(DaemonError::BadUtf8);
                                unreadable += 1;
                                if store {
                                    continue;
                                }
                                break;
                            }
                        };
                        // Attribute from the authenticated MLS credential, not the
                        // relay-controlled `e.sender` routing field (CM2-B-A002).
                        let sender = match WalletAddress::from_identity(&received.sender_identity) {
                            Some(s) => s,
                            None => {
                                failure = Some(DaemonError::Mls(
                                    "authenticated sender identity is not a wallet".into(),
                                ));
                                unreadable += 1;
                                if store {
                                    continue;
                                }
                                break;
                            }
                        };
                        // GC-2: a role grant is applied (or refused), never shown as chat.
                        if let Some(parsed) = grants::decode_grant_message(&body) {
                            match parsed
                                .and_then(|a| check_grant(g, gid, sender, &a, now).map(|()| a))
                            {
                                Ok(a) => {
                                    if let Some(m) =
                                        g.members.iter_mut().find(|m| m.wallet == a.subject)
                                    {
                                        m.role = a.role;
                                    }
                                }
                                Err(why) => rejected.push(why),
                            }
                            continue;
                        }
                        // L4-WP05: a name is applied (or refused), never shown as chat.
                        if let Some(parsed) = names::decode_name_message(&body) {
                            let now_ms = wall_ms();
                            match parsed
                                .and_then(|a| check_name(g, gid, sender, &a, now_ms).map(|()| a))
                            {
                                Ok(a) => {
                                    apply_name(g, &a);
                                }
                                Err(why) => rejected.push(why),
                            }
                            continue;
                        }
                        // L4-WP06: unwrap a send-time frame only after the control branches,
                        // so a framed body is always chat and never a grant or a name.
                        let (body, sent_at_ms) = frame::unwrap_frame(body);
                        out.push(Msg {
                            group: gid,
                            sender,
                            body,
                            sent_at_ms,
                            received_at_ms,
                        });
                    }
                    EnvelopeKind::Proposal => {
                        match g.handle.leave_request(mls, &e.ciphertext) {
                            Ok(Some(r)) => note_leave(g, r, wall_ms()),
                            Ok(None) => {}
                            Err(err) => eprintln!("member-daemon: skipped a proposal: {err}"),
                        }
                        changed = true;
                    }
                    // A Welcome is not consumed here.
                    EnvelopeKind::Welcome => continue,
                }
            }
            // On failure the failing envelope is consumed (retrying it cannot succeed); the ones
            // after it are kept for the next poll.
            keep.extend(iter);
        }
        if !window.is_empty() {
            self.consumed.insert(gid, window);
        }
        // Dropped as unreadable (distinct from a copy): a poll reports it.
        self.drops.unreadable += unreadable;
        if store && unreadable > 0 {
            eprintln!("member-daemon: skipped {unreadable} unreadable envelope(s) reading ahead");
            failure = None;
        }
        // Before the first write that has these messages as read.
        if store || failure.is_some() {
            self.keep_for_next_poll(&mut out);
        }
        // Persist the consumed window on every advance (#55 review).
        changed |= window_changed;
        self.stash(keep);
        for why in rejected {
            eprintln!("member-daemon: {why}");
            self.grant_log.push(why);
        }
        if self.grant_log.len() > GRANT_LOG_CAP {
            let excess = self.grant_log.len() - GRANT_LOG_CAP;
            self.grant_log.drain(..excess);
        }
        // Processing advanced the inbound ratchet / epoch; persist so the restored state
        // reflects what was already consumed. Skip the write if nothing changed.
        if changed {
            if let Err(e) = self.persist_state() {
                self.keep_for_next_poll(&mut out);
                return Err(e);
            }
        }
        // L4-WP05: someone joined through a commit this poll merged; send them the names.
        if resend_due {
            if let Err(e) = self.maybe_resend_names(gid) {
                eprintln!("member-daemon: re-sending names after a join failed: {e}");
            }
        }
        match failure {
            Some(err) => Err(err),
            None => Ok(out),
        }
    }

    /// Append to [`Self::read_ahead`], which has the bound of the inbox the messages came from.
    fn keep_for_next_poll(&mut self, msgs: &mut Vec<Msg>) {
        self.read_ahead.append(msgs);
        let excess = self.read_ahead.len().saturating_sub(INBOX_CAP);
        self.read_ahead.drain(..excess);
    }

    /// The group roster: `(wallet, role)` for every current member (owner first).
    /// CONNECT-S1 — submit a sealed claim to the relay's server-blind claims-inbox (invitee side).
    pub fn submit_claim(
        &mut self,
        token_hash: [u8; 32],
        ciphertext: Vec<u8>,
    ) -> Result<(), DaemonError> {
        self.relay
            .as_mut()
            .submit_claim(
                self.wallet.address(),
                ClaimSubmission {
                    token_hash,
                    ciphertext,
                },
            )
            .map_err(DaemonError::Relay)
    }

    /// CONNECT-S1 — poll the relay's claims-inbox by invite token hash (owner side).
    pub fn poll_claims(&mut self, token_hash: [u8; 32]) -> Result<Vec<Vec<u8>>, DaemonError> {
        let claims = self
            .relay
            .as_mut()
            .poll_claims(self.wallet.address(), token_hash)
            .map_err(DaemonError::Relay)?;
        Ok(claims.into_iter().map(|c| c.ciphertext).collect())
    }

    pub fn roster(&self, gid: GroupId) -> Result<Vec<(WalletAddress, Role)>, DaemonError> {
        let g = self
            .groups
            .iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        Ok(g.members.iter().map(|m| (m.wallet, m.role)).collect())
    }

    /// L4-WP05: the roster with names. A nickname is listed only while its issuer may still set
    /// it (owner, or admin over a role below admin); otherwise it lapses at read time.
    pub fn roster_names(&self, gid: GroupId) -> Result<Vec<RosterName>, DaemonError> {
        let g = self
            .groups
            .iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        Ok(g.members
            .iter()
            .map(|m| {
                let target = effective_role(g, m.wallet);
                let holds = m
                    .nick_by
                    .is_some_and(|by| names::can_nick(effective_role(g, by), target));
                RosterName {
                    wallet: m.wallet,
                    role: m.role,
                    name: m.name.clone(),
                    nick: if holds { m.nick.clone() } else { None },
                    nick_by: if holds { m.nick_by } else { None },
                }
            })
            .collect())
    }

    /// L4-WP05: set (or with `None` clear) this member's own name in `gid`. Signed with the comms
    /// key, sent to the group, and applied here once it went out.
    pub fn set_name(&mut self, gid: GroupId, name: Option<&str>) -> Result<(), DaemonError> {
        let me = self.wallet.address();
        let g = self
            .groups
            .iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let at = next_name_at(g, me, names::NameKind::SelfName, wall_ms());
        let a =
            names::sign_name_assertion(&self.wallet, gid, me, names::NameKind::SelfName, name, at)
                .map_err(DaemonError::Name)?;
        self.send_name(gid, &a)
    }

    /// L4-WP05: set (or with `None` clear) `member`'s nickname in `gid`. The owner nicknames
    /// anyone but itself; an admin nicknames roles below admin. Every receiver checks again.
    pub fn set_nick(
        &mut self,
        gid: GroupId,
        member: WalletAddress,
        nick: Option<&str>,
    ) -> Result<(), DaemonError> {
        let me = self.wallet.address();
        let g = self
            .groups
            .iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        if !g.members.iter().any(|m| m.wallet == member) {
            return Err(DaemonError::NoMember(hex::encode(member.0)));
        }
        let (by, on) = (effective_role(g, me), effective_role(g, member));
        if !names::can_nick(by, on) {
            return Err(DaemonError::Name(format!(
                "{by:?} may not set a nickname on {on:?}"
            )));
        }
        let at = next_name_at(g, member, names::NameKind::Nick, wall_ms());
        let a =
            names::sign_name_assertion(&self.wallet, gid, member, names::NameKind::Nick, nick, at)
                .map_err(DaemonError::Name)?;
        self.send_name(gid, &a)
    }

    /// Send a signed name assertion to the group, then apply it locally and persist.
    fn send_name(&mut self, gid: GroupId, a: &names::NameAssertion) -> Result<(), DaemonError> {
        // #69 (review of #74): the same future bound as every receiver, less a margin, so this
        // member never applies (and shows) a name its group refuses.
        let limit = wall_ms()
            .saturating_add(names::NAME_MAX_FUTURE_MS)
            .saturating_sub(names::NAME_SEND_MARGIN_MS);
        if a.issued_at_ms > limit {
            let wait_min = (a.issued_at_ms - limit).div_ceil(60_000).max(1);
            return Err(DaemonError::Name(format!(
                "a newer name from a clock ahead of this device is in place; try again in {wait_min} min"
            )));
        }
        self.send(gid, &names::encode_name_message(a))?;
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == gid) {
            apply_name(g, a);
        }
        self.persist_state()
    }

    /// L4-WP05: after someone joins, re-send this member's own name and the nicknames it set
    /// (and may still set), at most once per epoch. Returns how many messages went out.
    pub(crate) fn maybe_resend_names(&mut self, gid: GroupId) -> Result<usize, DaemonError> {
        let me = self.wallet.address();
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let g = &self.groups[gi];
        let epoch = g.handle.epoch();
        if g.names_sent_epoch == Some(epoch) {
            return Ok(0);
        }
        let my_role = effective_role(g, me);
        // #69: a re-send is the same assertion again, with its original issue time, so it never
        // overrides a newer name the joiner (or anyone) has. A row from before the stamps were
        // kept re-sends at time 0: it fills an empty row and loses to any stamped one.
        let at_of = |s: Option<names::NameStamp>| s.map_or(0, |s| s.at);
        let mut out = Vec::new();
        for m in &g.members {
            if m.wallet == me {
                if let Some(n) = &m.name {
                    out.push((
                        me,
                        names::NameKind::SelfName,
                        n.clone(),
                        at_of(m.name_stamp),
                    ));
                }
            }
            if m.nick_by == Some(me) && names::can_nick(my_role, effective_role(g, m.wallet)) {
                if let Some(n) = &m.nick {
                    out.push((
                        m.wallet,
                        names::NameKind::Nick,
                        n.clone(),
                        at_of(m.nick_stamp),
                    ));
                }
            }
        }
        let sent = out.len();
        for (subject, kind, value, at) in out {
            let a = names::sign_name_assertion(&self.wallet, gid, subject, kind, Some(&value), at)
                .map_err(DaemonError::Name)?;
            self.send(gid, &names::encode_name_message(&a))?;
        }
        self.groups[gi].names_sent_epoch = Some(epoch);
        Ok(sent)
    }

    /// Apply an owner/admin-signed role grant. The daemon VERIFIES ONLY — it never signs (Rule 3):
    /// the caller (citrate-core's SignatureCeremony) produced the signature. Verifies the grant chain
    /// against this group's owner, checks the assertion is scoped to this group (if scoped) and names
    /// a current member, then records the role. Rejects any unverifiable / expired / escalating /
    /// wrong-scope / non-member assertion (reusing comms-core `rbac`).
    pub fn assign_role(
        &mut self,
        gid: GroupId,
        assertion: &RoleAssertion,
    ) -> Result<(), DaemonError> {
        let owner = self.wallet.address();
        let now = self.tick();
        rbac::verify_grant_chain(assertion, assertion.subject, owner, now)
            .map_err(|e| DaemonError::Rbac(format!("{e:?}")))?;
        if let Some(scope) = assertion.scope {
            if scope != gid {
                return Err(DaemonError::Rbac(format!(
                    "assertion scope {} is not this group",
                    hex::encode(scope.0)
                )));
            }
        }
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let mi = g
            .members
            .iter_mut()
            .find(|m| m.wallet == assertion.subject)
            .ok_or_else(|| DaemonError::NoMember(hex::encode(assertion.subject.0)))?;
        mi.role = assertion.role;
        self.persist_state()?;
        Ok(())
    }

    /// Revoke/demote a subject's role via an owner/admin-signed assertion (the caller sets the
    /// assertion's `role` to the demoted role, e.g. `Member`). Daemon VERIFIES ONLY — same grant-chain
    /// check as `assign_role`; the verb documents intent (a demotion) while sharing the keyless path.
    pub fn revoke_role(
        &mut self,
        gid: GroupId,
        assertion: &RoleAssertion,
    ) -> Result<(), DaemonError> {
        let owner = self.wallet.address();
        let now = self.tick();
        rbac::verify_grant_chain(assertion, assertion.subject, owner, now)
            .map_err(|e| DaemonError::Rbac(format!("{e:?}")))?;
        if let Some(scope) = assertion.scope {
            if scope != gid {
                return Err(DaemonError::Rbac(format!(
                    "assertion scope {} is not this group",
                    hex::encode(scope.0)
                )));
            }
        }
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        let mi = g
            .members
            .iter_mut()
            .find(|m| m.wallet == assertion.subject)
            .ok_or_else(|| DaemonError::NoMember(hex::encode(assertion.subject.0)))?;
        mi.role = assertion.role;
        self.persist_state()?;
        Ok(())
    }

    /// Offboard `member` from `gid`: a real MLS Remove commit (rotates the group secret) + the
    /// relay-side atomic offboard (drops the roster + refreshes the tree in one epoch, so the
    /// removed member cannot decrypt anything from the new epoch forward). The owner is the relay's
    /// trust anchor, so no admin assertion is needed.
    pub fn offboard(&mut self, gid: GroupId, member: WalletAddress) -> Result<(), DaemonError> {
        let owner = self.wallet.address();
        self.read_ahead(gid)?;
        self.send_unsent_commit(gid)?;
        let now = self.tick();
        let gi = self
            .groups
            .iter()
            .position(|g| g.id == gid)
            .ok_or_else(|| DaemonError::NoGroup(hex::encode(gid.0)))?;
        // Map the member's wallet → their MLS leaf via the tracked signature key.
        let sig = self.groups[gi]
            .members
            .iter()
            .find(|m| m.wallet == member)
            .map(|m| m.sig_pubkey.clone())
            .ok_or_else(|| DaemonError::NoMember(hex::encode(member.0)))?;
        let before = self.before_commit(gid)?;
        let (remove_commit, ratchet_tree, epoch) = {
            let mls = &self.mls;
            let g = &mut self.groups[gi];
            let leaf = g.handle.member_index_by_sig(&sig).ok_or_else(|| {
                DaemonError::NoMember(format!("no MLS leaf for {}", hex::encode(member.0)))
            })?;
            let out = g
                .handle
                .remove(mls, leaf)
                .map_err(|e| DaemonError::Mls(e.to_string()))?;
            g.epoch += 1;
            g.members.retain(|m| m.wallet != member);
            (out.commit, out.ratchet_tree, g.epoch)
        };
        let remaining = self.groups[gi].recipients(owner);
        let remove_commit_env = Envelope {
            group_id: gid,
            epoch: EpochId(epoch),
            kind: EnvelopeKind::Commit,
            sender: owner,
            recipients: remaining,
            ciphertext: remove_commit,
            group_seq: None,
        };
        self.relay
            .offboard(gid, owner, member, remove_commit_env, ratchet_tree, now)
            .map_err(|e| self.undo_if_refused(gid, before, DaemonError::Relay(e)))?;
        self.persist_state()?;
        Ok(())
    }

    /// Test/next-increment accessor: the relay seam (the round-trip test drives a second member
    /// through it).
    pub fn relay_mut(&mut self) -> &mut dyn Relay {
        self.relay.as_mut()
    }
    /// The relay domain (a joining member must match it in its SIWE/key-package publication).
    pub fn domain(&self) -> &str {
        &self.domain
    }
    /// Flag-A — whether the relay link is currently usable (in-process is always up; a networked
    /// `WsRelay` reports its live socket). Surfaced over IPC as `relayStatus` so citrate-core reports
    /// a relay DROP instead of a false "healthy". Cheap + bounded (see [`Relay::is_connected`]).
    pub fn relay_connected(&self) -> bool {
        self.relay.is_connected()
    }

    /// The relay link's state while it is down: when it next redials and why the last try failed.
    pub fn relay_link_status(&self) -> LinkStatus {
        self.relay.link_status()
    }

    /// Finish a session the relay's background supervisor redialed and signed in on its own:
    /// republish this member's KeyPackage, exactly as at startup, then tell the relay the session is
    /// fully up (only then does its backoff start again from the minimum). The relay sends any mail
    /// still unacknowledged again at sign-in, so nothing delivered while the link was down is lost.
    /// A no-op while nothing was redialed, and for the in-process relay. Never blocks on a redial:
    /// that runs in the background, and a down link fails relayed ops at once.
    pub fn ensure_relay(&mut self) {
        if !self.relay.take_fresh_session() {
            return;
        }
        self.now = self.now.max(wall_ms()) + 1;
        let mut now = self.now;
        let republished = if self.persist.is_some() {
            replenish_persistent(
                self.relay.as_mut(),
                &self.wallet,
                &mut self.mls,
                &self.domain,
                &mut now,
                &self.policy,
            )
        } else {
            publish_member_kps(
                self.relay.as_mut(),
                &self.wallet,
                &self.mls,
                &self.domain,
                &mut now,
                &self.policy,
            )
        };
        self.now = now;
        match republished {
            Ok(()) => {
                self.now += 1;
                self.relay.session_ready();
                if let Err(e) = self.persist_state() {
                    eprintln!("comms-member-daemon: saving state after reconnect: {e}");
                }
                eprintln!("comms-member-daemon: relay reconnected");
            }
            Err(e) => {
                let why = format!("republishing the key package after reconnect failed: {e}");
                eprintln!("comms-member-daemon: relay {why}");
                self.relay.mark_down(&why);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Relay handshake helpers (mirrors comms-client::backend's login/publish_kp/submit/onboard).
// ---------------------------------------------------------------------------

/// Wall-clock milliseconds since the Unix epoch (0 if the clock is before it).
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// SIWE login: the wallet signs the relay's challenge nonce.
pub fn login(
    relay: &mut dyn Relay,
    w: &EthWallet,
    domain: &str,
    now: u64,
) -> Result<(), DaemonError> {
    let nonce = relay.issue_challenge(now).map_err(DaemonError::Relay)?;
    let msg = relay::siwe_message(domain, w.address(), nonce, now);
    let sig = w.sign_siwe(&msg);
    relay
        .authenticate(&msg, &sig, now)
        .map(|_| ())
        .map_err(|e| DaemonError::Relay(e.to_string()))
}

/// Publish `w`'s MLS key package to the relay (wallet-bound), so others can add them.
pub fn publish_kp(
    relay: &mut dyn Relay,
    w: &EthWallet,
    m: &MlsMember,
    domain: &str,
    now: u64,
) -> Result<(), DaemonError> {
    publish_kp_for(relay, w, m, domain, now, Suite::Classic)
}

/// Owner decision 8: publish what a current member publishes: a classic KeyPackage while classic
/// groups may still be used (so an admin that has not moved yet can add this member), then a PQ
/// one, always. Each publish takes its own tick of `now`.
pub fn publish_member_kps(
    relay: &mut dyn Relay,
    w: &EthWallet,
    m: &MlsMember,
    domain: &str,
    now: &mut u64,
    policy: &SuitePolicy,
) -> Result<(), DaemonError> {
    if policy.publish_classic_key_package(wall_ms()) {
        publish_kp_for(relay, w, m, domain, *now, Suite::Classic)?;
        *now += 1;
    }
    publish_kp_for(relay, w, m, domain, *now, Suite::Pq)
}

/// L9-WP09: [`publish_kp`] for `suite` (a PQ group can add only a member with a PQ package).
pub fn publish_kp_for(
    relay: &mut dyn Relay,
    w: &EthWallet,
    m: &MlsMember,
    domain: &str,
    now: u64,
    suite: Suite,
) -> Result<(), DaemonError> {
    let pubn = prepare_package(relay, w, m, domain, now, suite)?;
    relay
        .publish_key_package(pubn, now)
        .map_err(DaemonError::Relay)
}

fn prepare_package(
    relay: &mut dyn Relay,
    w: &EthWallet,
    m: &MlsMember,
    domain: &str,
    now: u64,
    suite: Suite,
) -> Result<KeyPackagePublication, DaemonError> {
    let sig_pub = m.sig_pubkey();
    let nonce = relay.issue_challenge(now).map_err(DaemonError::Relay)?;
    let pubn = KeyPackagePublication {
        wallet: w.address(),
        key_package: m
            .fresh_key_package_for(suite)
            .map_err(|e| DaemonError::Mls(e.to_string()))?,
        mls_sig_pubkey: sig_pub.clone(),
        binding_attestation: w.sign_binding(&sig_pub, domain, &nonce).to_vec(),
        nonce,
        relay_domain: domain.into(),
    };
    Ok(pubn)
}

// The deployed relay returns a text error. Match only the publication response,
// never a login, nonce, network or storage error. Do not infer invite readiness.
fn directory_full(error: &str) -> bool {
    matches!(
        error,
        "server error: key package quota exceeded for wallet (max 64)"
            | "key package quota exceeded for wallet (max 64)"
    )
}

// A full directory prevents replenishment, not use of an authenticated session.
// Checkpoint per suite so the last free slot can be filled without losing the
// accepted package or persisting new, rejected private material on each restart.
fn replenish_persistent(
    relay: &mut dyn Relay,
    w: &EthWallet,
    m: &mut MlsMember,
    domain: &str,
    now: &mut u64,
    policy: &SuitePolicy,
) -> Result<(), DaemonError> {
    let classic = policy.publish_classic_key_package(wall_ms());
    for suite in [Suite::Classic, Suite::Pq] {
        if suite == Suite::Classic && !classic {
            continue;
        }
        let before = zeroize::Zeroizing::new(
            m.snapshot_storage()
                .map_err(|e| DaemonError::Mls(e.to_string()))?,
        );
        let pubn = prepare_package(relay, w, m, domain, *now, suite)?;
        match relay.publish_key_package(pubn, *now) {
            Ok(()) => {
                if suite == Suite::Classic {
                    *now += 1;
                }
            }
            Err(e) if directory_full(&e) => {
                *m = MlsMember::restore(&w.address().0, &m.sig_pubkey(), &before)
                    .map_err(|e| DaemonError::Mls(e.to_string()))?;
                eprintln!(
                    "comms-member-daemon: key package directory full, replenishment deferred"
                );
                break;
            }
            Err(e) => return Err(DaemonError::Relay(e)),
        }
    }
    Ok(())
}

/// Reconcile a group's tracked roster against the authenticated MLS membership after an
/// incoming Commit (INVITE-S2 external commit, or any other member-driven change): add any
/// newly-present wallet, and backfill an MLS signature key we did not previously hold (so a
/// later Remove can still map the wallet to its leaf). Attribution is from the MLS tree —
/// never relay metadata (CM2-B-A002). Whoever is no longer in the tree, or asked to leave, is
/// taken off. Returns whether anyone new joined (L4-WP05: names are then re-sent to them).
fn reconcile_roster(g: &mut GroupState) -> bool {
    let mut grew = false;
    let handle = &g.handle;
    // Who was made owner while its request was under way was told that an owner cannot leave.
    let owner = handle.owner();
    g.leaving
        .retain(|l| handle.has_leaf(&l.leaf_key) && Some(l.wallet.0) != owner);
    let mut inside = Vec::new();
    for (identity, sig) in g.handle.authenticated_members() {
        let Some(wallet) = WalletAddress::from_identity(&identity) else {
            continue;
        };
        if g.leaving.iter().any(|l| l.wallet == wallet) {
            continue;
        }
        inside.push(wallet);
        match g.members.iter_mut().find(|m| m.wallet == wallet) {
            Some(existing) => {
                if existing.sig_pubkey.is_empty() && !sig.is_empty() {
                    existing.sig_pubkey = sig;
                }
            }
            None => {
                g.members.push(MemberInfo::new(wallet, sig, Role::Member));
                grew = true;
            }
        }
    }
    g.members.retain(|m| inside.contains(&m.wallet));
    grew
}

/// A member asked to leave: off the roster (and so out of every recipient list) at once. An
/// owner's request is ignored; an owner transfers the group first.
fn note_leave(g: &mut GroupState, r: comms_core::mls::LeaveRequest, now_ms: u64) {
    let Some(wallet) = WalletAddress::from_identity(&r.identity) else {
        return;
    };
    let known = g.leaving.iter().any(|l| l.leaf_key == r.leaf_key);
    if known || g.handle.owner() == Some(wallet.0) {
        return;
    }
    g.leaving.push(persist::Leaving {
        wallet,
        leaf_key: r.leaf_key,
        since_ms: now_ms,
    });
    g.members.retain(|m| m.wallet != wallet);
}

/// Remember a dropped invitation's id, forgetting the oldest beyond [`DROPPED_CAP`].
fn remember_dropped(dropped: &mut Vec<[u8; 32]>, id: [u8; 32]) {
    if !dropped.contains(&id) {
        dropped.push(id);
    }
    if dropped.len() > DROPPED_CAP {
        dropped.remove(0);
    }
}

/// The relay answers a roster question only to members of the group.
fn not_a_member(error: &str) -> bool {
    error.ends_with("not a member of this group")
}

/// The relay's own words in an error of [`Relay`]: a networked relay's come with a prefix.
fn relay_said(error: &str) -> &str {
    error.strip_prefix("server error: ").unwrap_or(error)
}

/// The relay refused a Commit because the group is past its epoch, so it never took it. (It
/// answers a Commit it did take with its number again.)
fn epoch_taken(error: &str) -> bool {
    let said = relay_said(error);
    (said.starts_with("epoch ")
        && said.ends_with(" already has a different accepted commit (first-writer-wins)"))
        || said.starts_with("non-contiguous commit epoch: ")
}

/// The relay certainly did not take the Commit this is the answer to: it was not sent, or it was
/// refused by a check the relay makes before it stores anything. Anything else (a lost answer, a
/// storage error at the relay) is not certain. The wire carries a refusal only as text, so a
/// test holds these against the relay's own errors.
fn never_taken(error: &str) -> bool {
    let said = relay_said(error);
    error.starts_with(relay::LINK_DOWN)
        || epoch_taken(error)
        || said.starts_with("too many recipients: ")
        || said.starts_with("ciphertext too large: ")
        || [
            "relay is paused",
            "not authenticated",
            "session not authenticated (SIWE handshake required)",
            "actor not authorized for this membership operation",
            "unknown group",
            "sender is not a member of the group",
            "a recipient is not a member of the group",
        ]
        .contains(&said)
}

fn submit_commit(
    relay: &mut dyn Relay,
    gid: GroupId,
    admin: WalletAddress,
    epoch: u64,
    commit: Vec<u8>,
    recipients: Vec<WalletAddress>,
    now: u64,
) -> Result<(), DaemonError> {
    relay
        .submit_as(
            admin,
            Envelope {
                group_id: gid,
                epoch: EpochId(epoch),
                kind: EnvelopeKind::Commit,
                sender: admin,
                recipients,
                ciphertext: commit,
                group_seq: None,
            },
            now,
        )
        .map(|_| ())
        .map_err(|e| DaemonError::Relay(e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn onboard(
    relay: &mut dyn Relay,
    gid: GroupId,
    admin: WalletAddress,
    joiner: WalletAddress,
    epoch: u64,
    welcome: Vec<u8>,
    tree: Vec<u8>,
    now: u64,
) -> Result<(), DaemonError> {
    relay
        .onboard(
            gid,
            admin,
            joiner,
            Envelope {
                group_id: gid,
                epoch: EpochId(epoch),
                kind: EnvelopeKind::Welcome,
                sender: admin,
                recipients: vec![joiner],
                ciphertext: welcome,
                group_seq: None,
            },
            tree,
            now,
        )
        .map_err(DaemonError::Relay)
}

#[cfg(test)]
mod tests {
    include!("daemon_tests.rs");
}

#[cfg(test)]
mod invitation_tests {
    include!("invitation_tests.rs");
}
