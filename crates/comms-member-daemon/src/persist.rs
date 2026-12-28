//! Durable MLS + group-registry persistence for the member daemon (issue #3).
//!
//! The daemon holds every MLS secret and its group registry in RAM and re-inits
//! empty on each launch, so `list_groups` returns nothing after a restart. This
//! module snapshots both — the `MlsMember` provider keystore (all MLS secrets) and
//! the RAM group registry — to a single **encrypted** file under a state directory,
//! and rehydrates them on startup so groups survive a full restart with NO re-create.
//!
//! ## Security
//!
//! * **Never plaintext.** Every write seals the whole snapshot as one **CPS-1** value
//!   (`citrate_pqc::sym`, L9-WP12 part 2): `"CPS1" | 0x01 | salt(32) | nonce(12) | ct | tag`,
//!   a per-value AES-256-GCM key from HKDF-SHA-256 over a fresh 256-bit salt, and a
//!   mandatory AAD ([`AEAD_AAD_V2`]) that binds the blob to this format. NIST-approved
//!   primitives only (SP 800-38D, SP 800-56C / RFC 5869).
//! * **Key.** 32 bytes derived from the daemon's identity seed with HKDF-SHA-256 under
//!   [`KDF_INFO_V2`], kept wiped on drop. The seed is the sole identity anchor (it already
//!   survives restarts); the state key is a pure function of it, so no new long-term
//!   secret is introduced.
//! * **Older files.** A file written before part 2 (format v1: AES-256-GCM-SIV under a
//!   `blake3::derive_key` key, `nonce(12) | ct`) still opens, read only; the next save
//!   rewrites it as CPS-1. Nothing new is ever written in the v1 format.
//! * **Fail-closed.** A present-but-undecryptable/corrupt state file is a hard error
//!   at startup (wrong seed, truncation, tamper) — the daemon must NOT silently start
//!   empty and lose the operator's groups.
//! * **Pure Rust.** CPS-1 (aes-gcm + hkdf + sha2) for writes, AES-GCM-SIV + BLAKE3 to read v1, getrandom and ciborium — no RocksDB,
//!   no C deps — so the daemon keeps cross-compiling to `x86_64-pc-windows-*`.
//!
//! This does not alter the CM2-B-A009 zeroization residual: the live OpenMLS heap
//! copies are still not wiped on drop. Persistence only adds an *encrypted-at-rest*
//! copy; the snapshot bytes are held in `Zeroizing` buffers while in this process.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use aes_gcm_siv::aead::{Aead, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Key, KeyInit, Nonce};
use comms_proto::{GroupId, Role, WalletAddress};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// State file basename inside the state directory.
pub const STATE_FILE_NAME: &str = "mls-state.bin";

/// v1 (read only): the BLAKE3 KDF context that bound the old state key to the seed.
const KDF_CONTEXT: &str = "citrate-comms daemon mls-state v1";

/// v2: the HKDF-SHA-256 info that binds the state key to this exact use of the seed.
pub const KDF_INFO_V2: &[u8] = b"citrate-comms daemon mls-state v2";

/// v2: the CPS-1 associated data of every state file.
pub const AEAD_AAD_V2: &[u8] = b"citrate-comms daemon mls-state v2";

/// v1 (read only): the AEAD associated data of a GCM-SIV state file.
/// Mandatory AEAD associated data — a version/context tag. Present on every seal and
/// required on every open, so a blob from another context/version fails to decrypt.
const AEAD_AAD: &[u8] = b"citrate-comms daemon mls-state v1";

/// On-disk format version (the plaintext record's own tag, distinct from the AAD).
/// 2 (L4-WP05): members carry `name`, `nick` and `nick_by`. Version 1 files are read by the
/// explicit v1 reader in [`load_state`] (no names). The next format change chains from 2.
const STATE_VERSION: u32 = 2;

/// The version-1 format: the same record without member names.
const STATE_VERSION_V1: u32 = 1;

/// AES-256-GCM-SIV nonce length (96-bit).
const NONCE_LEN: usize = 12;

#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    #[error("state i/o error: {0}")]
    Io(String),
    #[error("state encode error: {0}")]
    Encode(String),
    #[error("state decode error: {0}")]
    Decode(String),
    #[error("rng failure")]
    Rng,
    #[error("state file could not be decrypted (wrong seed or tampered/corrupt file)")]
    Crypto,
    #[error("state file is corrupt (truncated)")]
    Corrupt,
    #[error("state file belongs to a different identity than the seed")]
    IdentityMismatch,
}

/// A group member as persisted (mirror of the daemon's in-RAM `MemberInfo`), so
/// roles and the wallet→leaf signature mapping survive a restart intact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedMember {
    pub wallet: WalletAddress,
    pub sig_pubkey: Vec<u8>,
    pub role: Role,
    /// L4-WP05 (state v2): the member's own name, a nickname and who set it. Absent in v1.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub nick: Option<String>,
    #[serde(default)]
    pub nick_by: Option<WalletAddress>,
    /// #69: the issue time and issuer of the applied self name and nickname. Additive (serde
    /// default), so the state version is unchanged and a reader without them ignores them.
    #[serde(default)]
    pub name_stamp: Option<crate::names::NameStamp>,
    #[serde(default)]
    pub nick_stamp: Option<crate::names::NameStamp>,
}

/// One group as persisted: the daemon's public [`GroupId`], the raw MLS group id
/// needed to reload the OpenMLS group from the rehydrated keystore, the friendly
/// name, the current epoch, and the full roster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedGroup {
    pub id: GroupId,
    pub mls_group_id: Vec<u8>,
    pub name: String,
    pub epoch: u64,
    pub members: Vec<PersistedMember>,
    /// The id of the invitation this group was joined by. This and the two fields below are
    /// additive (serde default): older files load without them, older readers ignore them.
    #[serde(default)]
    pub invitation: Option<[u8; 32]>,
    /// Members who asked to leave and are not removed from the MLS group yet.
    #[serde(default)]
    pub leaving: Vec<Leaving>,
    /// The Commit that removes them, not yet confirmed by the relay.
    #[serde(default)]
    pub unsent_commit: Option<Vec<u8>>,
}

/// A member who asked to leave a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaving {
    pub wallet: WalletAddress,
    /// The leaf the request is about, by its HPKE public key.
    pub leaf_key: Vec<u8>,
    /// When this member read the request (ms since the Unix epoch).
    pub since_ms: u64,
}

/// One group's consumed window as persisted: `(group, [(group_seq, BLAKE3(ciphertext))])`.
pub type PersistedWindow = (GroupId, Vec<(u64, [u8; 32])>);

/// The full daemon snapshot: MLS secrets + group registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateFile {
    pub version: u32,
    /// The owner wallet-address bytes — checked against the seed-derived wallet on
    /// load so a state file cannot be paired with the wrong identity.
    pub identity: Vec<u8>,
    /// The MLS signature public key, used to re-read the signer from the keystore.
    pub sig_pubkey: Vec<u8>,
    /// The `MlsMember` provider keystore snapshot (all MLS secrets).
    pub mls_snapshot: Vec<u8>,
    /// The group registry.
    pub groups: Vec<PersistedGroup>,
    /// GC-1: envelopes fetched from the relay but not consumed yet (ciphertext; the relay has
    /// deleted its copy). `#[serde(default)]` so state files written before this field load with
    /// an empty inbox.
    #[serde(default)]
    pub inbox: Vec<comms_proto::Envelope>,
    /// comms #51 item 1 / #55: per group, the consumed window `(group_seq, BLAKE3(ciphertext))`,
    /// so only an exact resent copy is dropped. `#[serde(default)]` for older state files.
    #[serde(default)]
    pub consumed: Vec<PersistedWindow>,
    /// Ids of dropped invitations, so none is listed again. `#[serde(default)]` for older files.
    #[serde(default)]
    pub dropped: Vec<[u8; 32]>,
    /// Messages already decrypted (which works only once) and not returned by a poll yet.
    /// `#[serde(default)]` for older files.
    #[serde(default)]
    pub read_ahead: Vec<crate::Msg>,
}

impl StateFile {
    pub fn new(
        identity: Vec<u8>,
        sig_pubkey: Vec<u8>,
        mls_snapshot: Vec<u8>,
        groups: Vec<PersistedGroup>,
    ) -> Self {
        Self {
            version: STATE_VERSION,
            identity,
            sig_pubkey,
            mls_snapshot,
            groups,
            inbox: Vec::new(),
            consumed: Vec::new(),
            dropped: Vec::new(),
            read_ahead: Vec::new(),
        }
    }
}

/// The state keys derived from the identity seed: the CPS-1 key every write uses, and the v1
/// key, kept only to open a file written before L9-WP12 part 2. Both are wiped on drop.
pub struct StateKey {
    cps1: citrate_pqc::sym::SymKey,
    v1: Zeroizing<[u8; 32]>,
}

impl StateKey {
    /// The v1 (GCM-SIV) key, for the tests that write a v1 file. Test-only: no caller outside
    /// this module ever gets raw key bytes.
    #[cfg(test)]
    fn v1(&self) -> &[u8; 32] {
        &self.v1
    }
}

impl std::fmt::Debug for StateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StateKey(<redacted>)")
    }
}

/// Derive the state keys from the identity seed. Pure functions of the seed: the CPS-1 key is
/// HKDF-SHA-256(ikm = seed, no salt, info = [`KDF_INFO_V2`]); the v1 key is BLAKE3
/// `derive_key` under [`KDF_CONTEXT`] as before.
pub fn derive_state_key(seed: &[u8]) -> StateKey {
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, seed)
        .expand(KDF_INFO_V2, &mut okm[..])
        .expect("32 bytes is a valid HKDF-SHA-256 output length");
    let cps1 = citrate_pqc::sym::SymKey::from_bytes(&okm[..])
        .expect("an HKDF output of 32 bytes is a valid key");
    StateKey {
        cps1,
        v1: Zeroizing::new(blake3::derive_key(KDF_CONTEXT, seed)),
    }
}

/// Seal a state snapshot as one CPS-1 value (the only format written).
fn seal_v2(key: &StateKey, plaintext: &[u8]) -> Result<Vec<u8>, PersistError> {
    citrate_pqc::sym::seal_value(&key.cps1, AEAD_AAD_V2, plaintext)
        .map_err(|_| PersistError::Crypto)
}

/// Open a state file: CPS-1 first (by its prefix), then the v1 layout. A v1 file whose random
/// nonce happens to start with "CPS1" fails the CPS-1 open and is then read as v1.
fn open_any(key: &StateKey, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, PersistError> {
    if blob.starts_with(&citrate_pqc::sym::CPS1_MAGIC) {
        if let Ok(pt) = citrate_pqc::sym::open_value(&key.cps1, AEAD_AAD_V2, blob) {
            return Ok(pt);
        }
    }
    open(&key.v1, blob)
}

/// The state file path inside `dir`.
pub fn state_file_path(dir: &Path) -> PathBuf {
    dir.join(STATE_FILE_NAME)
}

fn cipher(key: &[u8; 32]) -> Aes256GcmSiv {
    Aes256GcmSiv::new(Key::<Aes256GcmSiv>::from_slice(key))
}

/// v1 (tests only now): seal `plaintext` → `nonce ‖ ciphertext` under `key` with the v1 AAD.
/// Nothing in the daemon writes v1 any more; the tests use it to make v1 files.
#[cfg(test)]
fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, PersistError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| PersistError::Rng)?;
    let ct = cipher(key)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: AEAD_AAD,
            },
        )
        .map_err(|_| PersistError::Crypto)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a `nonce ‖ ciphertext` blob. Fails closed on any auth failure.
fn open(key: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, PersistError> {
    if blob.len() < NONCE_LEN {
        return Err(PersistError::Corrupt);
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let pt = cipher(key)
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: AEAD_AAD,
            },
        )
        .map_err(|_| PersistError::Crypto)?;
    Ok(Zeroizing::new(pt))
}

/// Create the state directory if absent (0700 on unix).
pub fn ensure_state_dir(dir: &Path) -> Result<(), PersistError> {
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir)
        .map_err(|e| PersistError::Io(format!("create {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| PersistError::Io(format!("chmod 0700 {}: {e}", dir.display())))?;
    }
    Ok(())
}

/// Encrypt `state` and write it atomically to `dir/mls-state.bin` (temp file in the
/// same directory + rename; 0600 on unix). The plaintext CBOR is held only in a
/// `Zeroizing` buffer.
pub fn write_state(dir: &Path, key: &StateKey, state: &StateFile) -> Result<(), PersistError> {
    ensure_state_dir(dir)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    ciborium::into_writer(state, &mut *plaintext)
        .map_err(|e| PersistError::Encode(e.to_string()))?;
    let sealed = seal_v2(key, &plaintext)?;

    let final_path = state_file_path(dir);
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|_| PersistError::Rng)?;
    let tmp_path = dir.join(format!("{STATE_FILE_NAME}.tmp.{}", hex::encode(nonce)));

    // Write + fsync the temp file, then atomically rename over the target.
    {
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| PersistError::Io(format!("create tmp {}: {e}", tmp_path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| PersistError::Io(format!("chmod 0600 tmp: {e}")))?;
        }
        f.write_all(&sealed)
            .map_err(|e| PersistError::Io(format!("write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| PersistError::Io(format!("fsync tmp: {e}")))?;
    }
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        // Best-effort cleanup of the temp file on a failed rename.
        let _ = fs::remove_file(&tmp_path);
        PersistError::Io(format!("rename into place: {e}"))
    })?;
    Ok(())
}

/// Load + decrypt the state file if present. `Ok(None)` means "no state file — first
/// run" (behave as today, empty). `Ok(Some(_))` is a fully verified snapshot. Any
/// present-but-bad file is an `Err` (fail closed — never a silent empty start).
///
/// `expected_identity` is the seed-derived wallet-address bytes; a mismatch is a hard
/// error so a state file cannot be silently paired with a different seed.
pub fn load_state(
    dir: &Path,
    key: &StateKey,
    expected_identity: &[u8],
) -> Result<Option<StateFile>, PersistError> {
    let path = state_file_path(dir);
    let blob = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(PersistError::Io(format!("read {}: {e}", path.display()))),
    };
    let plaintext = open_any(key, &blob)?;
    let mut state: StateFile =
        ciborium::from_reader(&plaintext[..]).map_err(|e| PersistError::Decode(e.to_string()))?;
    match state.version {
        STATE_VERSION => {}
        // The v1 reader: v1 has no member names, so a v1 file that carries any is not one.
        STATE_VERSION_V1 => {
            let named = state.groups.iter().flat_map(|g| &g.members).any(|m| {
                m.name.is_some()
                    || m.nick.is_some()
                    || m.nick_by.is_some()
                    || m.name_stamp.is_some()
                    || m.nick_stamp.is_some()
            });
            if named {
                return Err(PersistError::Decode(
                    "a version 1 state file carries member names".into(),
                ));
            }
            state.version = STATE_VERSION;
        }
        v => {
            return Err(PersistError::Decode(format!(
                "unsupported state version {v} (expected {STATE_VERSION_V1} or {STATE_VERSION})"
            )))
        }
    }
    if state.identity != expected_identity {
        return Err(PersistError::IdentityMismatch);
    }
    Ok(Some(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir() -> PathBuf {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).unwrap();
        std::env::temp_dir().join(format!("comms-persist-test-{}", hex::encode(rnd)))
    }

    fn sample(identity: &[u8]) -> StateFile {
        StateFile::new(
            identity.to_vec(),
            vec![1, 2, 3, 4],
            vec![9, 9, 9],
            vec![PersistedGroup {
                id: GroupId([7u8; 32]),
                mls_group_id: vec![1, 2, 3],
                name: "deals".into(),
                epoch: 2,
                members: vec![PersistedMember {
                    wallet: WalletAddress([0xabu8; 20]),
                    sig_pubkey: vec![5, 6],
                    role: Role::Owner,
                    name: None,
                    nick: None,
                    nick_by: None,
                    name_stamp: None,
                    nick_stamp: None,
                }],
                invitation: None,
                leaving: Vec::new(),
                unsent_commit: None,
            }],
        )
    }

    #[test]
    fn roundtrips_through_disk() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed-material-A");
        let st = sample(&[0xab; 20]);
        write_state(&dir, &key, &st).expect("write");

        let got = load_state(&dir, &key, &[0xab; 20])
            .expect("load ok")
            .expect("present");
        assert_eq!(got.groups.len(), 1);
        assert_eq!(got.groups[0].name, "deals");
        assert_eq!(got.groups[0].epoch, 2);
        assert_eq!(got.groups[0].members[0].role, Role::Owner);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_state_file_from_before_the_inbox_field_loads_with_an_empty_inbox() {
        // GC-1 added `inbox`; files written by earlier daemons must still load.
        #[derive(Serialize)]
        struct StateFileV1NoInbox {
            version: u32,
            identity: Vec<u8>,
            sig_pubkey: Vec<u8>,
            mls_snapshot: Vec<u8>,
            groups: Vec<PersistedGroup>,
        }
        let dir = tmp_dir();
        let key = derive_state_key(b"seed-material-old");
        let id = [0x11u8; 20];
        let old = sample(&id);
        let legacy = StateFileV1NoInbox {
            version: old.version,
            identity: old.identity.clone(),
            sig_pubkey: old.sig_pubkey.clone(),
            mls_snapshot: old.mls_snapshot.clone(),
            groups: old.groups.clone(),
        };
        let mut pt = Vec::new();
        ciborium::into_writer(&legacy, &mut pt).unwrap();
        ensure_state_dir(&dir).unwrap();
        fs::write(state_file_path(&dir), seal(key.v1(), &pt).unwrap()).unwrap();
        let back = load_state(&dir, &key, &id).unwrap().expect("loads");
        assert!(back.inbox.is_empty());
        assert!(
            back.consumed.is_empty(),
            "no consumed marks in an older file"
        );
        assert_eq!(back.groups.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_inbox_roundtrips_through_disk() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed-material-inbox");
        let id = [0x22u8; 20];
        let mut state = sample(&id);
        state.inbox = vec![comms_proto::Envelope {
            group_id: GroupId([3u8; 32]),
            epoch: comms_proto::EpochId(4),
            kind: comms_proto::EnvelopeKind::Application,
            sender: WalletAddress([5u8; 20]),
            recipients: vec![WalletAddress([6u8; 20])],
            ciphertext: b"opaque".to_vec(),
            group_seq: Some(9),
        }];
        state.consumed = vec![(GroupId([3u8; 32]), vec![(9, [7u8; 32])])];
        state.dropped = vec![[8u8; 32]];
        state.groups[0].invitation = Some([9u8; 32]);
        state.groups[0].leaving = vec![Leaving {
            wallet: WalletAddress([1u8; 20]),
            leaf_key: vec![2, 3],
            since_ms: 4,
        }];
        state.groups[0].unsent_commit = Some(vec![5, 6]);
        write_state(&dir, &key, &state).unwrap();
        let back = load_state(&dir, &key, &id).unwrap().expect("loads");
        assert_eq!(back.inbox, state.inbox);
        assert_eq!(back.consumed, state.consumed);
        assert_eq!(back.dropped, state.dropped);
        let (got, want) = (&back.groups[0], &state.groups[0]);
        assert_eq!(got.invitation, want.invitation);
        assert_eq!(got.leaving, want.leaving);
        assert_eq!(got.unsent_commit, want.unsent_commit);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_v1_file_loads_into_v2_with_no_names() {
        // L4-WP05: a file written by a version-1 daemon (no name fields anywhere) loads under the
        // explicit v1 reader, with no names, roles and groups intact.
        #[derive(Serialize)]
        struct MemberV1 {
            wallet: WalletAddress,
            sig_pubkey: Vec<u8>,
            role: Role,
        }
        #[derive(Serialize)]
        struct GroupV1 {
            id: GroupId,
            mls_group_id: Vec<u8>,
            name: String,
            epoch: u64,
            members: Vec<MemberV1>,
        }
        #[derive(Serialize)]
        struct StateV1 {
            version: u32,
            identity: Vec<u8>,
            sig_pubkey: Vec<u8>,
            mls_snapshot: Vec<u8>,
            groups: Vec<GroupV1>,
            inbox: Vec<comms_proto::Envelope>,
            consumed: Vec<PersistedWindow>,
        }
        let dir = tmp_dir();
        let key = derive_state_key(b"seed-material-v1");
        let id = [0x33u8; 20];
        let v1 = StateV1 {
            version: 1,
            identity: id.to_vec(),
            sig_pubkey: vec![1, 2],
            mls_snapshot: vec![3],
            groups: vec![GroupV1 {
                id: GroupId([7u8; 32]),
                mls_group_id: vec![1],
                name: "deals".into(),
                epoch: 3,
                members: vec![MemberV1 {
                    wallet: WalletAddress([0xabu8; 20]),
                    sig_pubkey: vec![5],
                    role: Role::Admin,
                }],
            }],
            inbox: Vec::new(),
            consumed: Vec::new(),
        };
        let mut pt = Vec::new();
        ciborium::into_writer(&v1, &mut pt).unwrap();
        ensure_state_dir(&dir).unwrap();
        fs::write(state_file_path(&dir), seal(key.v1(), &pt).unwrap()).unwrap();
        let back = load_state(&dir, &key, &id)
            .unwrap()
            .expect("a v1 file loads");
        assert_eq!(
            back.version, STATE_VERSION,
            "migrated to the current version in memory"
        );
        assert_eq!(STATE_VERSION, 2);
        let m = &back.groups[0].members[0];
        assert_eq!(m.role, Role::Admin);
        assert_eq!((&m.name, &m.nick, &m.nick_by), (&None, &None, &None));
        // Nor does it know invitations or leaving members.
        assert!(back.dropped.is_empty() && back.read_ahead.is_empty());
        let g = &back.groups[0];
        assert!(g.invitation.is_none() && g.leaving.is_empty() && g.unsent_commit.is_none());
        // Written back, it is a v2 file with the names it now carries.
        let mut st = back;
        st.groups[0].members[0].name = Some("Ana".into());
        write_state(&dir, &key, &st).unwrap();
        let again = load_state(&dir, &key, &id).unwrap().expect("v2 loads");
        assert_eq!(again.groups[0].members[0].name.as_deref(), Some("Ana"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_v2_loaded_by_reader_that_ignores_names() {
        // Rollback (L4-WP05 risks): a v2 reader that does not know the name fields still loads a
        // v2 file with names in it; the fields are simply ignored.
        #[derive(Deserialize)]
        struct MemberNoNames {
            wallet: WalletAddress,
            role: Role,
        }
        #[derive(Deserialize)]
        struct GroupNoNames {
            members: Vec<MemberNoNames>,
        }
        #[derive(Deserialize)]
        struct StateNoNames {
            version: u32,
            groups: Vec<GroupNoNames>,
        }
        let mut st = sample(&[0x44; 20]);
        st.groups[0].members[0].name = Some("Ana".into());
        st.groups[0].members[0].nick = Some("Gardener".into());
        st.groups[0].members[0].nick_by = Some(WalletAddress([0x55; 20]));
        let mut pt = Vec::new();
        ciborium::into_writer(&st, &mut pt).unwrap();
        let back: StateNoNames = ciborium::from_reader(&pt[..]).expect("names are ignored");
        assert_eq!(back.version, 2);
        assert_eq!(
            back.groups[0].members[0].wallet,
            WalletAddress([0xabu8; 20])
        );
        assert_eq!(back.groups[0].members[0].role, Role::Owner);
    }

    #[test]
    fn an_unknown_state_version_fails_closed() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed-material-v9");
        let id = [0x66u8; 20];
        let mut st = sample(&id);
        st.version = 9;
        let mut pt = Vec::new();
        ciborium::into_writer(&st, &mut pt).unwrap();
        ensure_state_dir(&dir).unwrap();
        fs::write(state_file_path(&dir), seal(key.v1(), &pt).unwrap()).unwrap();
        let err = load_state(&dir, &key, &id).expect_err("an unknown version is refused");
        assert!(matches!(err, PersistError::Decode(_)), "got {err:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_file_is_none() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed");
        assert!(load_state(&dir, &key, &[0u8; 20]).expect("ok").is_none());
    }

    #[test]
    fn wrong_seed_fails_closed() {
        let dir = tmp_dir();
        let key = derive_state_key(b"correct-seed");
        write_state(&dir, &key, &sample(&[0xab; 20])).expect("write");

        let wrong = derive_state_key(b"attacker-seed");
        let err = load_state(&dir, &wrong, &[0xab; 20]).expect_err("must fail closed");
        assert!(matches!(err, PersistError::Crypto), "got {err:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupt_file_fails_closed() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed");
        write_state(&dir, &key, &sample(&[0xab; 20])).expect("write");
        // Flip a byte in the ciphertext body (past the nonce).
        let path = state_file_path(&dir);
        let mut bytes = std::fs::read(&path).unwrap();
        let idx = bytes.len() - 1;
        bytes[idx] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();

        let err = load_state(&dir, &key, &[0xab; 20]).expect_err("must fail closed");
        assert!(matches!(err, PersistError::Crypto), "got {err:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn identity_mismatch_fails_closed() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed");
        write_state(&dir, &key, &sample(&[0xab; 20])).expect("write");
        let err = load_state(&dir, &key, &[0xcd; 20]).expect_err("must reject foreign identity");
        assert!(matches!(err, PersistError::IdentityMismatch), "got {err:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn on_disk_bytes_are_not_plaintext() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed");
        // A recognizable marker inside the group name.
        let mut st = sample(&[0xab; 20]);
        st.groups[0].name = "SECRET-GROUP-NAME-marker".into();
        write_state(&dir, &key, &st).expect("write");
        let raw = std::fs::read(state_file_path(&dir)).unwrap();
        assert!(
            !raw.windows(b"SECRET-GROUP-NAME-marker".len())
                .any(|w| w == b"SECRET-GROUP-NAME-marker"),
            "group name must not appear in cleartext on disk"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- L9-WP12 part 2: CPS-1 at rest (red first: these fail on the GCM-SIV/BLAKE3 writer) ----

    #[test]
    fn new_writes_are_cps1() {
        let dir = tmp_dir();
        let key = derive_state_key(b"seed-cps1");
        write_state(&dir, &key, &sample(b"id")).unwrap();
        let raw = fs::read(state_file_path(&dir)).unwrap();
        assert_eq!(&raw[..4], b"CPS1", "the state file is a CPS-1 value");
        assert_eq!(raw[4], 0x01);
        // It opens as CPS-1 under the v2 AAD, and not under the v1 key.
        assert!(citrate_pqc::sym::open_value(&key.cps1, AEAD_AAD_V2, &raw).is_ok());
        assert!(open(key.v1(), &raw).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_key_is_hkdf_not_blake3_for_v2() {
        let seed = b"seed-kdf";
        let key = derive_state_key(seed);
        let mut want = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(None, seed)
            .expand(b"citrate-comms daemon mls-state v2", &mut want)
            .unwrap();
        assert_eq!(key.cps1.as_bytes(), &want);
        assert_eq!(key.v1(), &blake3::derive_key(KDF_CONTEXT, seed));
        assert_ne!(key.cps1.as_bytes(), key.v1());
    }

    #[test]
    fn v1_snapshot_loads_after_upgrade_and_the_next_save_is_cps1() {
        let dir = tmp_dir();
        ensure_state_dir(&dir).unwrap();
        let key = derive_state_key(b"seed-upgrade");
        let state = sample(b"owner");
        let mut pt = Vec::new();
        ciborium::into_writer(&state, &mut pt).unwrap();
        fs::write(state_file_path(&dir), seal(key.v1(), &pt).unwrap()).unwrap();
        let loaded = load_state(&dir, &key, b"owner")
            .unwrap()
            .expect("v1 file loads");
        assert_eq!(loaded.groups.len(), state.groups.len());
        write_state(&dir, &key, &loaded).unwrap();
        assert_eq!(&fs::read(state_file_path(&dir)).unwrap()[..4], b"CPS1");
        let again = load_state(&dir, &key, b"owner")
            .unwrap()
            .expect("cps1 file loads");
        assert_eq!(again.groups.len(), state.groups.len());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cps1_state_file_under_another_seed_fails_closed() {
        let dir = tmp_dir();
        write_state(&dir, &derive_state_key(b"right"), &sample(b"id")).unwrap();
        assert!(matches!(
            load_state(&dir, &derive_state_key(b"wrong"), b"id"),
            Err(PersistError::Crypto)
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
