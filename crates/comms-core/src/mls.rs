//! `mls` — the OpenMLS group engine (feature `mls`).
//!
//! This is the ONLY module that holds MLS group secrets. The relay depends on
//! `comms-core` with `default-features = false`, so this module is not compiled
//! into the relay at all — the server-blind invariant, enforced by the build graph
//! (`PLANSET/02_ARCHITECTURE.md` §1).
//!
//! Ciphersuite: see [`CIPHERSUITE`]. The planset originally named a non-existent
//! suite (`MLS_256_DHKEMX25519_AES256GCM_SHA512_Ed25519`); RFC 9420 has no X25519
//! suite at the 256-bit AEAD level, so we use the strongest *X25519 + Ed25519*
//! standard suite (matching the chain's curve choices) and keep the AES-256-GCM
//! "chain grade" at the at-rest storage layer. See `PLANSET/00` + `02` (reconciled).
//!
//! ## Zeroization residual (CM2-B-A009) — accepted, documented
//!
//! The MLS key schedule — the Ed25519 signing key ([`SignatureKeyPair`]) and every
//! epoch/exporter/encryption secret and HPKE private key held inside the
//! [`OpenMlsRustCrypto`] in-memory provider — is owned by OpenMLS and its crypto
//! provider. Those upstream types do NOT implement `Zeroize`/`ZeroizeOnDrop` and
//! expose no hook to wipe their heap on drop, so this module cannot zeroize them
//! without a bespoke storage provider. This is an **accepted residual**: the
//! wallet-key hops the workspace controls directly ARE wiped (the member daemon's
//! seed, `keyvault`'s master key, `EthWallet::secret_bytes`, and the encrypted
//! store's master + derived keys all use `Zeroizing`). A zeroizing OpenMLS storage
//! provider is the roadmap fix (`PLANSET/07`). `reach=local` — this matters only to
//! an attacker who can already read this process's memory.

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::mls_suite::{self, Suite};
use crate::pq_sig::{self, Label, PqSigError, PqSigner, MLDSA65_PK_LEN, PQ_SIG_EXTENSION_TYPE};

/// Where a member's ML-DSA-65 seed lives in its own provider keystore, so the existing encrypted
/// keystore snapshot carries it across restarts (same at-rest protection as every MLS secret).
const PQ_SEED_STORAGE_KEY: &[u8] = b"citrate-comms/pq-sig-seed/v1";

/// The live transport ciphersuite: X25519 KEM · AES-128-GCM · SHA-256 · Ed25519.
/// Strongest standard MLS suite over the chain's X25519/Ed25519 curves — fully
/// **classical**. There is NO post-quantum protection of message content today.
/// Since openmls 0.9 (L9-WP23) PQ primitives (ml-kem, x-wing, ml-dsa) are linked
/// through openmls_rust_crypto, but no PQ ciphersuite is selected or negotiated:
/// the transport stays classical. A future ratified X25519+ML-KEM-768
/// hybrid MLS suite is roadmap-only (the envelope reserves a `ciphersuite_id` so
/// groups can migrate epoch-by-epoch when one exists). Do NOT describe the live
/// transport as post-quantum.
///
/// L9-WP09: [`crate::mls_suite`] adds the PQ suite 0x004E for groups created with it
/// ([`MlsMember::create_group_owned_with`]); this default, and every group created without it,
/// stays 0x0001. Nothing in the daemon selects the PQ suite yet (flag `CITRATE_COMMS_PQ_MLS`).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// GC-2: the private-use (RFC 9420 §17.3, 0xF000..=0xFFFF) group-context extension that
/// holds the group owner's 20-byte address.
///
/// That address is the owner's **comms identity** (the device-sealed comms key's address, the
/// identity in its MLS credential), NOT the member's custody wallet. A wallet↔comms link is a
/// separate attestation (GC-3).
pub const OWNER_EXTENSION_TYPE: u16 = 0xF0C1;

/// A member's MLS keys + credential + its own crypto provider (keystore).
pub struct MlsMember {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    /// Owner decision round 4: the member's ML-DSA-65 key ([`crate::pq_sig`]).
    pq: PqSigner,
}

/// What `add` produces: the messages the relay must route (opaque to it).
pub struct AddOutput {
    /// MLS Commit — fanned out to existing members.
    pub commit: Vec<u8>,
    /// MLS Welcome — routed to the new joiner.
    pub welcome: Vec<u8>,
    /// The ratchet tree the joiner needs (sent alongside the Welcome).
    pub ratchet_tree: Vec<u8>,
}

/// What `remove` produces: the Commit removing a member (no Welcome). Applying it
/// rotates the group secret so the removed member loses access to future epochs.
pub struct RemoveOutput {
    /// MLS Commit — fanned out to the REMAINING members.
    pub commit: Vec<u8>,
    /// The new public ratchet tree at the post-removal epoch.
    pub ratchet_tree: Vec<u8>,
}

impl MlsMember {
    /// Create a member with the given credential identity bytes (for citrate-comms
    /// this is the canonical CBOR of `{ wallet_address, mls_sig_pubkey }`).
    pub fn new(identity: &[u8]) -> Result<Self, MlsError> {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
            .map_err(|e| MlsError::Crypto(format!("signer gen: {e:?}")))?;
        signer
            .store(provider.storage())
            .map_err(|e| MlsError::Crypto(format!("signer store: {e:?}")))?;
        let credential = BasicCredential::new(identity.to_vec());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };
        let pq = PqSigner::generate().map_err(pq_err)?;
        store_pq_seed(&provider, &pq)?;
        Ok(Self {
            provider,
            signer,
            credential_with_key,
            pq,
        })
    }

    /// Owner decision round 4: this member's ML-DSA-65 verification key (the one its leaf nodes
    /// carry in [`PQ_SIG_EXTENSION_TYPE`]).
    pub fn pq_public_key(&self) -> Result<Vec<u8>, MlsError> {
        self.pq.public_key().map_err(pq_err)
    }

    /// The leaf-node extensions every leaf of this member carries: its ML-DSA-65 key.
    fn pq_leaf_extensions(&self) -> Result<Extensions<LeafNode>, MlsError> {
        Extensions::single(Extension::Unknown(
            PQ_SIG_EXTENSION_TYPE,
            UnknownExtension(self.pq_public_key()?),
        ))
        .map_err(|e| MlsError::Crypto(format!("pq leaf extension: {e:?}")))
    }

    /// The MLS signature public key — bound to the wallet by the attestation.
    pub fn sig_pubkey(&self) -> Vec<u8> {
        self.signer.public().to_vec()
    }

    /// Snapshot this member's entire provider keystore (every MLS secret it holds:
    /// the signer, KeyPackage private material, and — once groups exist — the group
    /// epoch/exporter secrets and ratchet state OpenMLS persists to its storage) to
    /// opaque bytes.
    ///
    /// The [`OpenMlsRustCrypto`] provider keeps its keystore in an in-memory
    /// `MemoryStorage`, whose `values` map (`HashMap<Vec<u8>, Vec<u8>>`) is a public
    /// field. We copy that map out verbatim; the daemon encrypts the result at rest
    /// (never plaintext) and re-imports it via [`Self::restore`] after a restart.
    ///
    /// Note on the CM2-B-A009 residual: this does NOT change the zeroization posture.
    /// These bytes are the same secrets already resident in the provider's heap that
    /// OpenMLS does not wipe on drop; snapshotting them to an encrypted-at-rest blob
    /// is orthogonal to whether the live heap copies are zeroized (they still are not
    /// — the accepted residual documented at the top of this module stands). The
    /// daemon holds the snapshot bytes in a wiped-on-drop buffer at the call site.
    pub fn snapshot_storage(&self) -> Result<Vec<u8>, MlsError> {
        let guard = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| MlsError::Crypto("keystore lock poisoned".into()))?;
        let pairs: Vec<(Vec<u8>, Vec<u8>)> =
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut buf = Vec::new();
        ciborium::into_writer(&pairs, &mut buf)
            .map_err(|e| MlsError::Codec(format!("keystore snapshot encode: {e:?}")))?;
        Ok(buf)
    }

    /// Reconstruct a member whose provider keystore is rehydrated from a
    /// [`Self::snapshot_storage`] blob — the restart path.
    ///
    /// `identity` and `sig_pubkey` must be exactly those captured at first creation
    /// (the daemon re-derives them from the persisted, seed-anchored wallet and the
    /// persisted `sig_pubkey`). The signer is re-read from the rehydrated keystore
    /// (it was stored there by [`Self::new`] via `signer.store`), so no private key
    /// travels outside the snapshot. Fails closed if the keystore does not contain
    /// the expected signer (corrupt/foreign snapshot).
    pub fn restore(identity: &[u8], sig_pubkey: &[u8], snapshot: &[u8]) -> Result<Self, MlsError> {
        let provider = OpenMlsRustCrypto::default();
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = ciborium::from_reader(snapshot)
            .map_err(|e| MlsError::Codec(format!("keystore snapshot decode: {e:?}")))?;
        {
            let mut guard = provider
                .storage()
                .values
                .write()
                .map_err(|_| MlsError::Crypto("keystore lock poisoned".into()))?;
            for (k, v) in pairs {
                guard.insert(k, v);
            }
        }
        let signer = SignatureKeyPair::read(
            provider.storage(),
            sig_pubkey,
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| {
            MlsError::Crypto("restored keystore does not contain the expected signer".into())
        })?;
        let credential = BasicCredential::new(identity.to_vec());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };
        // Owner decision round 4: the ML-DSA seed comes back from the same keystore. A snapshot
        // from before it existed gets a fresh key: such a member has no PQ-signed leaf yet, and
        // its pre-existing PQ groups (if any) must move (their leaves cannot verify).
        let stored = provider
            .storage()
            .values
            .read()
            .map_err(|_| MlsError::Crypto("keystore lock poisoned".into()))?
            .get(PQ_SEED_STORAGE_KEY)
            .map(|v| zeroize::Zeroizing::new(v.clone()));
        let pq = match stored {
            Some(seed) => PqSigner::from_seed(&seed).map_err(pq_err)?,
            None => {
                let pq = PqSigner::generate().map_err(pq_err)?;
                store_pq_seed(&provider, &pq)?;
                pq
            }
        };
        Ok(Self {
            provider,
            signer,
            credential_with_key,
            pq,
        })
    }

    /// Reload a group this member belongs to from its (rehydrated) provider keystore,
    /// by the MLS group id. Rebuilds a live [`GroupHandle`] with the full epoch
    /// secrets — after this the member can send/receive and change membership exactly
    /// as before the restart. Returns [`MlsError::Group`] if no such group is present
    /// in the keystore.
    pub fn load_group(&self, mls_group_id: &[u8]) -> Result<GroupHandle, MlsError> {
        let group_id = GroupId::from_slice(mls_group_id);
        let group = MlsGroup::load(self.provider.storage(), &group_id)
            .map_err(|e| MlsError::Group(format!("group load: {e:?}")))?
            .ok_or_else(|| {
                MlsError::Group(format!(
                    "no persisted group {} in keystore",
                    hex::encode(mls_group_id)
                ))
            })?;
        GroupHandle::accepted(group)
    }

    /// Build a fresh single-use KeyPackage; private parts are kept in this
    /// member's keystore so it can later join from the Welcome. Returns the
    /// TLS-serialized public KeyPackage to publish to the relay directory.
    pub fn fresh_key_package(&self) -> Result<Vec<u8>, MlsError> {
        self.fresh_key_package_for(Suite::Classic)
    }

    /// L9-WP09: [`Self::fresh_key_package`] for `suite`. A KeyPackage joins only groups of its
    /// own suite, so a member that may be added to PQ groups publishes one of each.
    pub fn fresh_key_package_for(&self, suite: Suite) -> Result<Vec<u8>, MlsError> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .leaf_node_extensions(self.pq_leaf_extensions()?)
            .build(
                suite.ciphersuite(),
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| MlsError::Crypto(format!("key package build: {e:?}")))?;
        let kp = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("kp serialize: {e:?}")))?;
        // Owner decision round 4: a PQ KeyPackage carries the required ML-DSA-65 signature over
        // all of it. A classic one stays bare, so a classic admin from before this change can
        // still parse it until the cutoff.
        if suite == Suite::Pq {
            return pq_sig::attach(&self.pq, Label::KeyPackage, 0, b"", &kp).map_err(pq_err);
        }
        Ok(kp)
    }

    /// Create a new MLS group (the creator becomes its first member).
    ///
    /// **External-join enabled (INVITE-S2).** The group is minted with the ratchet-tree
    /// extension turned on (`use_ratchet_tree_extension(true)`). That makes the public
    /// group state a token-holder needs to self-admit by *external commit* travel inside
    /// the [`GroupHandle::export_group_info`] blob (and inside Welcomes) rather than out
    /// of band, so the owner can mint an invite and go offline. It changes NOTHING about
    /// the existing add/Welcome path: when the tree is carried in an extension OpenMLS
    /// uses it and simply ignores the tree passed to [`Self::join`] (see
    /// `into_staged_welcome_inner`), so both resolve to the identical ratchet tree.
    ///
    /// This applies to NEWLY-minted groups only. A group created before this change has
    /// no external-join extension and opts in the next time it is (re)created — live
    /// groups are NOT migrated here.
    pub fn create_group(&self) -> Result<GroupHandle, MlsError> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .capabilities(capabilities())
            .with_leaf_node_extensions(self.pq_leaf_extensions()?)
            .map_err(|e| MlsError::Group(format!("create leaf extensions: {e:?}")))?
            .build();
        let group = MlsGroup::new(
            &self.provider,
            &self.signer,
            &config,
            self.credential_with_key.clone(),
        )
        .map_err(|e| MlsError::Group(format!("create: {e:?}")))?;
        Ok(GroupHandle { group })
    }

    /// GC-2: create a group whose authenticated group context names `owner` (the 20-byte
    /// comms-identity address, not a custody wallet) in the [`OWNER_EXTENSION_TYPE`] extension. Every member reads the
    /// owner from the group context, which the key schedule binds, so the role-grant
    /// chain has an anchor no relay can change.
    pub fn create_group_owned(&self, owner: [u8; 20]) -> Result<GroupHandle, MlsError> {
        self.create_group_owned_with(owner, Suite::Classic)
    }

    /// L9-WP09: [`Self::create_group_owned`] on `suite`. The suite is fixed for the group's
    /// life; members join with a KeyPackage of the same suite.
    pub fn create_group_owned_with(
        &self,
        owner: [u8; 20],
        suite: Suite,
    ) -> Result<GroupHandle, MlsError> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(suite.ciphersuite())
            .use_ratchet_tree_extension(true)
            .capabilities(capabilities())
            .with_group_context_extensions(owner_extensions(owner)?)
            .with_leaf_node_extensions(self.pq_leaf_extensions()?)
            .map_err(|e| MlsError::Group(format!("create leaf extensions: {e:?}")))?
            .build();
        let group = MlsGroup::new(
            &self.provider,
            &self.signer,
            &config,
            self.credential_with_key.clone(),
        )
        .map_err(|e| MlsError::Group(format!("create: {e:?}")))?;
        Ok(GroupHandle { group })
    }

    /// **INVITE-S2 (joiner).** Self-admit into a group by MLS **external commit**, using
    /// only the public [`GroupInfo`](GroupHandle::export_group_info) the owner published
    /// to the relay — no Welcome, no owner action at join time. Returns a live
    /// [`GroupHandle`] (the joiner is now a full member at the post-commit epoch) plus
    /// the TLS-serialized Commit the joiner must publish to the existing members, who
    /// merge it with [`GroupHandle::process_commit`] to reach the shared epoch.
    ///
    /// `group_info` is the exact byte blob from [`GroupHandle::export_group_info`]: an
    /// `MlsMessage` wrapping a `GroupInfo` that carries BOTH the ratchet-tree extension
    /// (so the joiner can rebuild the public tree) and the `external_pub` extension (the
    /// HPKE public key an external joiner needs). Because both are embedded, no separate
    /// ratchet tree is required. The joiner's own KeyPackage material in this member's
    /// keystore supplies its new leaf.
    ///
    /// Fails closed on any malformed / non-GroupInfo / wrong-ciphersuite blob.
    pub fn external_commit_join(
        &self,
        group_info: &[u8],
    ) -> Result<(GroupHandle, Vec<u8>), MlsError> {
        let msg = MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| MlsError::Codec(format!("group_info deser: {e:?}")))?;
        let verifiable_group_info = match msg.extract() {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            other => {
                return Err(MlsError::Group(format!(
                    "expected GroupInfo, got {other:?}"
                )))
            }
        };
        // L9-WP09: refuse another suite before OpenMLS stages anything into the keystore (the
        // suite here is unverified; the post-join check below reads the verified group).
        mls_suite::from_ciphersuite(verifiable_group_info.ciphersuite())?;
        // Mirror the create-side config so the joiner's group keeps the ratchet-tree
        // extension (symmetric with the owner) and the same wire-format policy.
        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        // The openmls external-commit builder sequence (0.8.1, unchanged in 0.9.2: the
        // same credential goes to build_group and leaf_node_parameters, as #2149 requires) (see the crate KAT
        // `group/tests_and_kats/tests/external_commit_builder.rs`): build_group →
        // load_psks → build → finalize. The ratchet tree comes from the GroupInfo
        // extensions, so `with_ratchet_tree` is not needed.
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_config)
            .build_group(
                &self.provider,
                verifiable_group_info,
                self.credential_with_key.clone(),
            )
            .map_err(|e| MlsError::Group(format!("external commit build_group: {e:?}")))?
            // GC-2: the joiner's leaf must support the owner extension in the group context.
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_credential_with_key(self.credential_with_key.clone())
                    .with_capabilities(capabilities())
                    .with_extensions(self.pq_leaf_extensions()?)
                    .build(),
            )
            .load_psks(self.provider.storage())
            .map_err(|e| MlsError::Group(format!("external commit load_psks: {e:?}")))?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(|e| MlsError::Group(format!("external commit build: {e:?}")))?
            .finalize(&self.provider)
            .map_err(|e| MlsError::Group(format!("external commit finalize: {e:?}")))?;
        let handle = GroupHandle::accepted(group)?;
        let commit = bundle
            .into_commit()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("external commit serialize: {e:?}")))?;
        let commit = handle.seal_as(self, Label::Commit, pq_sig::NEW_MEMBER, commit)?;
        Ok((handle, commit))
    }

    /// Join a group from a Welcome + ratchet tree (the onboarding path).
    pub fn join(
        &self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
    ) -> Result<GroupHandle, MlsError> {
        // Owner decision round 4: a PQ Welcome must carry the adder's ML-DSA-65 signature.
        let (welcome_bytes, pq_sig) = match pq_sig::split(welcome_bytes) {
            Ok(m) => (m.body, Some(m)),
            Err(PqSigError::Missing) => (welcome_bytes, None),
            Err(e) => return Err(pq_err(e)),
        };
        let msg = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| MlsError::Codec(format!("welcome deser: {e:?}")))?;
        let welcome = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            other => return Err(MlsError::Group(format!("expected Welcome, got {other:?}"))),
        };
        // L9-WP09: refuse another suite before OpenMLS stages anything into the keystore.
        let suite = mls_suite::from_ciphersuite(welcome.ciphersuite())?;
        if suite == Suite::Pq && pq_sig.is_none() {
            return Err(pq_err(PqSigError::Missing));
        }
        let ratchet_tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree_bytes)
            .map_err(|e| MlsError::Codec(format!("ratchet tree deser: {e:?}")))?;
        let staged = StagedWelcome::new_from_welcome(
            &self.provider,
            &MlsGroupJoinConfig::default(),
            welcome,
            Some(ratchet_tree),
        )
        .map_err(|e| MlsError::Group(format!("staged welcome: {e:?}")))?;
        if let (Suite::Pq, Some(m)) = (suite, pq_sig) {
            if staged.welcome_sender_index().u32() != m.signer {
                return Err(pq_err(PqSigError::Invalid));
            }
            let sender = staged
                .welcome_sender()
                .map_err(|e| MlsError::Group(format!("welcome sender: {e:?}")))?;
            let pk = pq_key_of(sender).ok_or(pq_err(PqSigError::BadKey))?;
            pq_sig::verify(
                pk,
                Label::Welcome,
                staged.group_context().group_id().as_slice(),
                &m,
            )
            .map_err(pq_err)?;
        }
        let group = staged
            .into_group(&self.provider)
            .map_err(|e| MlsError::Group(format!("into_group: {e:?}")))?;
        let handle = GroupHandle::accepted(group)?;
        // Every member of a PQ group must carry an ML-DSA key, or its commits could never verify.
        handle.require_pq_leaves()?;
        Ok(handle)
    }
}

/// The (unverified) ciphersuite code point of a serialized Welcome or GroupInfo `MlsMessage`,
/// read without staging anything into a keystore, so a caller's suite policy can refuse the join
/// first (owner decision 8). OpenMLS still checks the suite against the verified group on join.
pub fn join_message_ciphersuite(message: &[u8]) -> Result<u16, MlsError> {
    let message = match pq_sig::split(message) {
        Ok(m) => m.body,
        Err(_) => message,
    };
    let msg = MlsMessageIn::tls_deserialize_exact(message)
        .map_err(|e| MlsError::Codec(format!("join message deser: {e:?}")))?;
    match msg.extract() {
        MlsMessageBodyIn::Welcome(w) => Ok(w.ciphersuite() as u16),
        MlsMessageBodyIn::GroupInfo(gi) => Ok(gi.ciphersuite() as u16),
        other => Err(MlsError::Group(format!(
            "expected Welcome or GroupInfo, got {other:?}"
        ))),
    }
}

/// A decrypted application message plus the authenticated MLS sender identity.
///
/// `sender_identity` comes from the MLS credential that signed the message
/// (`ProcessedMessage::credential()`), which OpenMLS verifies during
/// `process_message`. It is the ONLY trustworthy attribution: the relay-controlled
/// `Envelope.sender` routing field can name anyone (finding CM2-B-A002), so callers
/// MUST attribute from this value — recover it with
/// [`WalletAddress::from_identity`](comms_proto::WalletAddress::from_identity).
pub struct ReceivedMessage {
    /// The authenticated sender's credential identity (the 20 wallet-address bytes).
    pub sender_identity: Vec<u8>,
    /// The decrypted application plaintext.
    pub plaintext: Vec<u8>,
}

/// A member's view of one MLS group. Holds epoch secrets — never leaves the client.
pub struct GroupHandle {
    group: MlsGroup,
}

/// Extract the BasicCredential identity bytes from an authenticated MLS credential.
/// For citrate-comms this is the member's 20-byte wallet address.
fn basic_credential_identity(credential: &Credential) -> Result<Vec<u8>, MlsError> {
    let basic = BasicCredential::try_from(credential.clone())
        .map_err(|e| MlsError::Group(format!("non-basic credential: {e:?}")))?;
    Ok(basic.identity().to_vec())
}

impl GroupHandle {
    pub fn group_id(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// L9-WP09: the group's ciphersuite codepoint (0x0001 classic, 0x004E PQ).
    pub fn ciphersuite(&self) -> u16 {
        self.group.ciphersuite() as u16
    }

    /// Wrap a joined or loaded group, refusing any suite but the two accepted ones (a Welcome,
    /// GroupInfo or keystore for another suite is an error, never a usable group).
    fn accepted(group: MlsGroup) -> Result<Self, MlsError> {
        mls_suite::from_ciphersuite(group.ciphersuite())?;
        Ok(GroupHandle { group })
    }

    /// Owner decision round 4: whether this group requires ML-DSA-65 signatures (the PQ suite).
    pub fn requires_pq_sig(&self) -> bool {
        matches!(mls_suite::from_ciphersuite(self.group.ciphersuite()), Ok(Suite::Pq))
    }

    /// `bytes` with `member`'s ML-DSA-65 signature attached when this group requires one, signed
    /// as this member's own leaf. Call it with the leaf index from BEFORE the merge of the commit
    /// (see [`Self::seal_as`]).
    fn seal(&self, member: &MlsMember, label: Label, bytes: Vec<u8>) -> Result<Vec<u8>, MlsError> {
        let me = self.group.own_leaf_index().u32();
        self.seal_as(member, label, me, bytes)
    }

    fn seal_as(
        &self,
        member: &MlsMember,
        label: Label,
        signer: u32,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>, MlsError> {
        if !self.requires_pq_sig() {
            return Ok(bytes);
        }
        pq_sig::attach(&member.pq, label, signer, self.group.group_id().as_slice(), &bytes)
            .map_err(pq_err)
    }

    /// Every leaf of a PQ group carries a well-formed ML-DSA-65 key.
    fn require_pq_leaves(&self) -> Result<(), MlsError> {
        if !self.requires_pq_sig() {
            return Ok(());
        }
        for m in self.group.members() {
            let leaf = self.group.public_group().leaf(m.index);
            if leaf.and_then(pq_key_of).is_none() {
                return Err(MlsError::PqSig(format!(
                    "member at leaf {} has no ML-DSA-65 key",
                    m.index.u32()
                )));
            }
        }
        Ok(())
    }

    /// A KeyPackage for this group, as bare MLS bytes: in a PQ group its ML-DSA-65 signature must
    /// verify under the key its own leaf carries (which the leaf's Ed25519 signature binds to the
    /// credential), so the two signatures cover each other.
    fn open_key_package<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], MlsError> {
        if !self.requires_pq_sig() {
            return Ok(bytes);
        }
        open_pq_key_package(bytes)
    }

    /// **INVITE-S2 (owner).** Export this group's public [`GroupInfo`] so a token-holder
    /// can self-admit by external commit while the owner is offline (`external_commit_join`).
    ///
    /// The blob is an `MlsMessage`-wrapped `GroupInfo` exported with `with_ratchet_tree =
    /// true`, so it carries the ratchet-tree extension AND the `external_pub` extension —
    /// everything an external joiner needs, and nothing else. This is **public group
    /// state only**: no epoch/exporter secret and no HPKE private key leave the member,
    /// so it is safe to hand to the (untrusted, server-blind) relay to store and serve.
    /// The signature is made by `owner`'s MLS signing key over the current epoch state.
    pub fn export_group_info(&self, owner: &MlsMember) -> Result<Vec<u8>, MlsError> {
        let msg = self
            .group
            .export_group_info(owner.provider.crypto(), &owner.signer, true)
            .map_err(|e| MlsError::Group(format!("export_group_info: {e:?}")))?;
        msg.tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("group_info serialize: {e:?}")))
    }

    /// The authenticated `(wallet-identity, mls_sig_pubkey)` of every current member,
    /// taken from the MLS ratchet tree (never relay metadata). Used to reconcile a
    /// client's roster after it processes an *incoming* Commit — an external joiner's
    /// self-admit adds a leaf this member did not itself commit, so the wallet→leaf
    /// signature mapping (needed for a later Remove) must be read back from MLS.
    pub fn authenticated_members(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.group
            .members()
            .filter_map(|m| {
                basic_credential_identity(&m.credential)
                    .ok()
                    .map(|id| (id, m.signature_key.as_slice().to_vec()))
            })
            .collect()
    }

    /// Add a member by their published KeyPackage. Returns the Commit + Welcome +
    /// ratchet tree the relay routes. The caller (an admin) merges the commit so
    /// its own view advances to the new epoch.
    pub fn add(
        &mut self,
        owner: &MlsMember,
        joiner_key_package: &[u8],
    ) -> Result<AddOutput, MlsError> {
        let joiner_key_package = self.open_key_package(joiner_key_package)?;
        let kp_in = KeyPackageIn::tls_deserialize_exact(joiner_key_package)
            .map_err(|e| MlsError::Codec(format!("kp deser: {e:?}")))?;
        let kp = kp_in
            .validate(owner.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| MlsError::Group(format!("kp validate: {e:?}")))?;
        let (commit, welcome, _group_info) = self
            .group
            .add_members(&owner.provider, &owner.signer, &[kp])
            .map_err(|e| MlsError::Group(format!("add_members: {e:?}")))?;
        self.group
            .merge_pending_commit(&owner.provider)
            .map_err(|e| MlsError::Group(format!("merge commit: {e:?}")))?;
        let commit = commit
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("commit serialize: {e:?}")))?;
        let welcome = welcome
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("welcome serialize: {e:?}")))?;
        let commit = self.seal(owner, Label::Commit, commit)?;
        let welcome = self.seal(owner, Label::Welcome, welcome)?;
        let ratchet_tree = self
            .group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("ratchet tree serialize: {e:?}")))?;
        Ok(AddOutput {
            commit,
            welcome,
            ratchet_tree,
        })
    }

    /// Add SEVERAL members in ONE Commit. Returns a single Commit + Welcome +
    /// ratchet tree covering all of them.
    ///
    /// This is not an optimisation, it is the correct shape, and calling
    /// [`add`](Self::add) in a loop is subtly wrong: each add produces its own
    /// epoch, its own Welcome and its own ratchet tree, while the relay keeps ONE
    /// tree per group. The second joiner then fetches a tree from a later epoch
    /// than its Welcome and fails validation with `TreeHashMismatch` — so a room
    /// with three or more members could never be joined. Found by citrate-quorum's
    /// QRM-S3 exit gate (two humans + two agents), which is the first thing in the
    /// federation to put four members in one group; every test before it added
    /// exactly one peer, which is the one case the loop gets right.
    ///
    /// An empty `joiners` list is an error rather than a no-op commit: committing
    /// nothing still burns an epoch, and a caller asking to add nobody has a bug.
    pub fn add_many(
        &mut self,
        owner: &MlsMember,
        joiner_key_packages: &[Vec<u8>],
    ) -> Result<AddOutput, MlsError> {
        if joiner_key_packages.is_empty() {
            return Err(MlsError::Group("add_many: no joiners".into()));
        }
        let mut kps = Vec::with_capacity(joiner_key_packages.len());
        for bytes in joiner_key_packages {
            let bytes = self.open_key_package(bytes)?;
            let kp_in = KeyPackageIn::tls_deserialize_exact(bytes)
                .map_err(|e| MlsError::Codec(format!("kp deser: {e:?}")))?;
            kps.push(
                kp_in
                    .validate(owner.provider.crypto(), ProtocolVersion::Mls10)
                    .map_err(|e| MlsError::Group(format!("kp validate: {e:?}")))?,
            );
        }
        let (commit, welcome, _group_info) = self
            .group
            .add_members(&owner.provider, &owner.signer, &kps)
            .map_err(|e| MlsError::Group(format!("add_members: {e:?}")))?;
        self.group
            .merge_pending_commit(&owner.provider)
            .map_err(|e| MlsError::Group(format!("merge commit: {e:?}")))?;
        let commit = commit
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("commit serialize: {e:?}")))?;
        let welcome = welcome
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("welcome serialize: {e:?}")))?;
        let commit = self.seal(owner, Label::Commit, commit)?;
        let welcome = self.seal(owner, Label::Welcome, welcome)?;
        let ratchet_tree = self
            .group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("ratchet tree serialize: {e:?}")))?;
        Ok(AddOutput {
            commit,
            welcome,
            ratchet_tree,
        })
    }

    /// The authenticated credential identities (20-byte wallet addresses) of every
    /// current group member, taken from the MLS ratchet tree — NOT from any
    /// relay-supplied routing metadata. The correct source for a client's roster
    /// after a membership change (finding CM2-B-A002): a hostile relay cannot inject
    /// a phantom wallet, because every entry here is an authenticated MLS credential.
    pub fn member_identities(&self) -> Vec<Vec<u8>> {
        self.group
            .members()
            .filter_map(|m| basic_credential_identity(&m.credential).ok())
            .collect()
    }

    /// Find a member's leaf index by their MLS signature public key (the value
    /// bound to their wallet by the attestation). Returns `None` if not a member.
    pub fn member_index_by_sig(&self, sig_pubkey: &[u8]) -> Option<u32> {
        self.group
            .members()
            .find(|m| m.signature_key.as_slice() == sig_pubkey)
            .map(|m| m.index.u32())
    }

    /// Remove a member by leaf index (offboarding). Produces a Commit with a path
    /// update — the new epoch secret is unknown to the removed member, so from the
    /// next epoch forward they cannot decrypt. The admin merges the commit so its
    /// own view advances.
    pub fn remove(&mut self, admin: &MlsMember, leaf_index: u32) -> Result<RemoveOutput, MlsError> {
        let (commit, _welcome, _group_info) = self
            .group
            .remove_members(
                &admin.provider,
                &admin.signer,
                &[LeafNodeIndex::new(leaf_index)],
            )
            .map_err(|e| MlsError::Group(format!("remove_members: {e:?}")))?;
        self.group
            .merge_pending_commit(&admin.provider)
            .map_err(|e| MlsError::Group(format!("merge remove commit: {e:?}")))?;
        let commit = commit
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("remove commit serialize: {e:?}")))?;
        let commit = self.seal(admin, Label::Commit, commit)?;
        let ratchet_tree = self
            .group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("ratchet tree serialize: {e:?}")))?;
        Ok(RemoveOutput {
            commit,
            ratchet_tree,
        })
    }

    /// Apply an incoming Commit (a membership/epoch change from another member).
    pub fn process_commit(
        &mut self,
        member: &MlsMember,
        commit_bytes: &[u8],
    ) -> Result<(), MlsError> {
        // Owner decision round 4: in a PQ group a Commit without a valid ML-DSA-65 signature of
        // its committer is refused before anything is merged.
        let signed = if self.requires_pq_sig() {
            Some(pq_sig::split(commit_bytes).map_err(pq_err)?)
        } else {
            None
        };
        // A member's Commit is verified BEFORE OpenMLS processes it (which consumes the handshake
        // ratchet), under the key of the leaf the trailer names.
        if let Some(m) = signed.filter(|m| m.signer != pq_sig::NEW_MEMBER) {
            let pk = self
                .group
                .public_group()
                .leaf(LeafNodeIndex::new(m.signer))
                .and_then(pq_key_of)
                .ok_or(pq_err(PqSigError::BadKey))?;
            pq_sig::verify(pk, Label::Commit, self.group.group_id().as_slice(), &m)
                .map_err(pq_err)?;
        }
        let commit_bytes = signed.map(|m| m.body).unwrap_or(commit_bytes);
        let processed = self.process(member, commit_bytes)?;
        let committer = basic_credential_identity(processed.credential())?;
        let sender = processed.sender().clone();
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if let Some(m) = signed {
                    match (&sender, m.signer) {
                        // Verified above; the authenticated MLS sender must be that leaf.
                        (Sender::Member(i), s) if s != pq_sig::NEW_MEMBER && i.u32() == s => {}
                        // An external commit is a PublicMessage (nothing consumed): verify now,
                        // under the key in the joiner's own new leaf.
                        (Sender::NewMemberCommit, pq_sig::NEW_MEMBER) => {
                            let pk = staged
                                .update_path_leaf_node()
                                .and_then(pq_key_of)
                                .ok_or(pq_err(PqSigError::BadKey))?;
                            pq_sig::verify(pk, Label::Commit, self.group.group_id().as_slice(), &m)
                                .map_err(pq_err)?;
                        }
                        _ => return Err(pq_err(PqSigError::Invalid)),
                    }
                    // The committer's signature covers the Adds; each new leaf must still carry
                    // an ML-DSA key, and so must the committer's own new leaf.
                    for add in staged.add_proposals() {
                        if pq_key_of(add.add_proposal().key_package().leaf_node()).is_none() {
                            return Err(MlsError::PqSig("an added member has no ML-DSA-65 key".into()));
                        }
                    }
                    if let Some(leaf) = staged.update_path_leaf_node() {
                        if pq_key_of(leaf).is_none() {
                            return Err(MlsError::PqSig(
                                "the committer's new leaf has no ML-DSA-65 key".into(),
                            ));
                        }
                    }
                }
                // GC-2: the owner in the group context changes only by a commit from the
                // current owner. OpenMLS accepts a GroupContextExtensions commit from any
                // member, so this is checked here, before the merge.
                let before = self.owner();
                let after = owner_in(staged.group_context().extensions());
                if after != before && before.map(|o| o.to_vec()) != Some(committer) {
                    return Err(MlsError::Group(
                        "owner change not committed by the current owner".into(),
                    ));
                }
                self.group
                    .merge_staged_commit(&member.provider, *staged)
                    .map_err(|e| MlsError::Group(format!("merge staged: {e:?}")))?;
                Ok(())
            }
            other => Err(MlsError::Group(format!(
                "expected Commit, got {}",
                content_kind(&other)
            ))),
        }
    }

    /// GC-2: the group owner's wallet from the group context, or `None` for a group
    /// created without the owner extension (before 0.6.0).
    pub fn owner(&self) -> Option<[u8; 20]> {
        owner_in(self.group.extensions())
    }

    /// GC-2: hand the group to `new_owner`. Only the current owner may do this; the
    /// change is a Commit with a GroupContextExtensions proposal, merged here. Returns
    /// the TLS-serialized Commit for the other members.
    pub fn transfer_owner(
        &mut self,
        member: &MlsMember,
        new_owner: [u8; 20],
    ) -> Result<Vec<u8>, MlsError> {
        let current = self
            .owner()
            .ok_or_else(|| MlsError::Group("this group has no owner extension".into()))?;
        if basic_credential_identity(&member.credential_with_key.credential)? != current {
            return Err(MlsError::Group(
                "only the current owner can transfer the group".into(),
            ));
        }
        let (commit, _welcome, _gi) = self
            .group
            .update_group_context_extensions(
                &member.provider,
                owner_extensions(new_owner)?,
                &member.signer,
            )
            .map_err(|e| MlsError::Group(format!("owner transfer: {e:?}")))?;
        self.group
            .merge_pending_commit(&member.provider)
            .map_err(|e| MlsError::Group(format!("merge commit: {e:?}")))?;
        let commit = commit
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("commit serialize: {e:?}")))?;
        self.seal(member, Label::Commit, commit)
    }

    /// Encrypt an application message. Returns opaque ciphertext bytes.
    pub fn send(&mut self, member: &MlsMember, plaintext: &[u8]) -> Result<Vec<u8>, MlsError> {
        let out = self
            .group
            .create_message(&member.provider, &member.signer, plaintext)
            .map_err(|e| MlsError::Group(format!("create_message: {e:?}")))?;
        out.tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("app serialize: {e:?}")))
    }

    /// Decrypt an incoming application message. Returns the plaintext together with
    /// the *authenticated* sender identity (the MLS credential OpenMLS verified), so
    /// callers never attribute from the relay-controlled `Envelope.sender`
    /// (finding CM2-B-A002).
    pub fn receive(
        &mut self,
        member: &MlsMember,
        ciphertext: &[u8],
    ) -> Result<ReceivedMessage, MlsError> {
        let processed = self.process(member, ciphertext)?;
        // Capture the authenticated sender identity BEFORE consuming the message.
        let sender_identity = basic_credential_identity(processed.credential())?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(ReceivedMessage {
                sender_identity,
                plaintext: app.into_bytes(),
            }),
            other => Err(MlsError::Group(format!(
                "expected Application, got {}",
                content_kind(&other)
            ))),
        }
    }

    fn process(&mut self, member: &MlsMember, bytes: &[u8]) -> Result<ProcessedMessage, MlsError> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|e| MlsError::Codec(format!("msg deser: {e:?}")))?;
        let protocol = msg
            .try_into_protocol_message()
            .map_err(|e| MlsError::Group(format!("not a protocol message: {e:?}")))?;
        self.group
            .process_message(&member.provider, protocol)
            .map_err(|e| MlsError::Group(format!("process_message: {e:?}")))
    }
}

/// GC-2: our leaf capabilities, advertising the owner extension type (RFC 9420 requires
/// every member to support each group-context extension).
///
/// L9-WP09: the leaf advertises exactly the two accepted suites, never every suite the
/// provider compiles in (with the PQ feature on that list includes suites we refuse).
fn capabilities() -> Capabilities {
    let suites = mls_suite::ACCEPTED.map(Suite::ciphersuite);
    Capabilities::new(
        None,
        Some(&suites),
        Some(&[
            ExtensionType::Unknown(OWNER_EXTENSION_TYPE),
            ExtensionType::Unknown(PQ_SIG_EXTENSION_TYPE),
        ]),
        None,
        None,
    )
}

/// The owner named by `ext`, if it carries a well-formed owner extension.
fn owner_in(ext: &Extensions<GroupContext>) -> Option<[u8; 20]> {
    ext.unknown(OWNER_EXTENSION_TYPE)
        .and_then(|u| <[u8; 20]>::try_from(u.0.as_slice()).ok())
}

/// The group-context extensions that name `owner` (GC-2).
///
/// The group context also requires the owner extension type of every member
/// (RequiredCapabilities), so a member whose client cannot read the owner cannot join, and
/// OpenMLS accepts a later GroupContextExtensions commit that changes the owner.
pub(crate) fn owner_extensions(owner: [u8; 20]) -> Result<Extensions<GroupContext>, MlsError> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(OWNER_EXTENSION_TYPE)],
            &[],
            &[],
        )),
        Extension::Unknown(OWNER_EXTENSION_TYPE, UnknownExtension(owner.to_vec())),
    ])
    .map_err(|e| MlsError::Group(format!("owner extension: {e:?}")))
}

/// Client-side gate that a KeyPackage handed back by the (untrusted) relay
/// genuinely belongs to the wallet we intend to admit — the security boundary for
/// KeyPackage substitution (finding `CM2-B-A001`).
///
/// RFC 9420 §3 treats the Delivery Service (here, the relay) as untrusted, and
/// `01_SCOPE.md` §2 names the relay operator an in-scope attacker for this
/// server-blind asset. The relay's own `publish_key_package` attestation check
/// therefore runs *inside the component it must defend against*: it is a courtesy
/// pre-filter only. THIS function — run by the client that is about to add the
/// member — is the authority. Three independent bindings must all hold, or a
/// hostile relay substitutes its own KeyPackage, is admitted as a full MLS member,
/// and decrypts the group:
///
/// 1. **Roster binding** — the publication claims the wallet we asked to add. A
///    relay that hands back its *own* validly-attested KeyPackage is caught here.
/// 2. **Wallet→MLS attestation** — the claimed wallet's secp256k1 key signed the
///    binding over `mls_sig_pubkey`. A relay that mints an MLS key in the victim's
///    name is caught here: it does not hold the victim's wallet secret.
/// 3. **KeyPackage↔attestation consistency** — the signature key and credential
///    identity actually inside the TLS-serialized KeyPackage equal the attested
///    `mls_sig_pubkey` and wallet. A relay that keeps a genuine attestation but
///    swaps the KeyPackage bytes under it is caught here.
///
/// Refuses on any mismatch. Public-key verification over public data only — no
/// group secret is touched, so this is safe to run before any MLS state change.
pub fn verify_incoming_key_package(
    pubn: &comms_proto::KeyPackagePublication,
    expected_wallet: &comms_proto::WalletAddress,
) -> Result<(), MlsError> {
    // (1) Roster binding: the relay must return the wallet we asked for.
    if pubn.wallet != *expected_wallet {
        return Err(MlsError::Binding(format!(
            "relay returned a KeyPackage for {} but {} was requested",
            hex::encode(pubn.wallet.0),
            hex::encode(expected_wallet.0),
        )));
    }
    // (2) Wallet→MLS binding attestation. The client is the authority here; the
    //     relay running the identical check cannot defend against the relay itself.
    crate::identity::verify_binding_attestation(pubn)
        .map_err(|e| MlsError::Binding(format!("binding attestation failed: {e}")))?;
    // (3) The KeyPackage bytes must actually carry the attested signature key and
    //     wallet identity, or a relay could keep a real attestation and swap the
    //     package under it.
    // (4) Owner decision round 4: a PQ KeyPackage must carry a valid ML-DSA-65 signature.
    let kp_bytes = match crate::kp_header::suite_of(&pubn.key_package) {
        Some(s) if crate::suite_policy::is_pq(s) => open_pq_key_package(&pubn.key_package)?,
        _ => pubn.key_package.as_slice(),
    };
    let provider = OpenMlsRustCrypto::default();
    let kp_in = KeyPackageIn::tls_deserialize_exact(kp_bytes)
        .map_err(|e| MlsError::Codec(format!("kp deser: {e:?}")))?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| MlsError::Group(format!("kp validate: {e:?}")))?;
    let leaf = kp.leaf_node();
    if leaf.signature_key().as_slice() != pubn.mls_sig_pubkey.as_slice() {
        return Err(MlsError::Binding(
            "KeyPackage signature key does not match the attested mls_sig_pubkey".into(),
        ));
    }
    let credential = BasicCredential::try_from(leaf.credential().clone())
        .map_err(|e| MlsError::Binding(format!("non-basic credential: {e:?}")))?;
    if credential.identity() != expected_wallet.0 {
        return Err(MlsError::Binding(
            "KeyPackage credential identity does not match the claimed wallet".into(),
        ));
    }
    Ok(())
}

fn pq_err(e: PqSigError) -> MlsError {
    MlsError::PqSig(e.to_string())
}

fn store_pq_seed(provider: &OpenMlsRustCrypto, pq: &PqSigner) -> Result<(), MlsError> {
    provider
        .storage()
        .values
        .write()
        .map_err(|_| MlsError::Crypto("keystore lock poisoned".into()))?
        .insert(PQ_SEED_STORAGE_KEY.to_vec(), pq.export_seed().to_vec());
    Ok(())
}

/// The ML-DSA-65 key a leaf carries, if well formed.
fn pq_key_of(leaf: &LeafNode) -> Option<&[u8]> {
    leaf.extensions()
        .unknown(PQ_SIG_EXTENSION_TYPE)
        .map(|u| u.0.as_slice())
        .filter(|k| k.len() == MLDSA65_PK_LEN)
}

/// Split a PQ KeyPackage's trailer and verify it under the key its own leaf carries.
fn open_pq_key_package(bytes: &[u8]) -> Result<&[u8], MlsError> {
    let signed = pq_sig::split(bytes).map_err(pq_err)?;
    if signed.signer != 0 {
        return Err(pq_err(PqSigError::Malformed));
    }
    let body = signed.body;
    let kp = KeyPackageIn::tls_deserialize_exact(body)
        .map_err(|e| MlsError::Codec(format!("kp deser: {e:?}")))?;
    let provider = OpenMlsRustCrypto::default();
    let kp = kp
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| MlsError::Group(format!("kp validate: {e:?}")))?;
    let pk = pq_key_of(kp.leaf_node()).ok_or(pq_err(PqSigError::BadKey))?;
    pq_sig::verify(pk, Label::KeyPackage, b"", &signed).map_err(pq_err)?;
    Ok(body)
}

fn content_kind(c: &ProcessedMessageContent) -> &'static str {
    match c {
        ProcessedMessageContent::ApplicationMessage(_) => "Application",
        ProcessedMessageContent::ProposalMessage(_) => "Proposal",
        ProcessedMessageContent::ExternalJoinProposalMessage(_) => "ExternalJoinProposal",
        ProcessedMessageContent::StagedCommitMessage(_) => "StagedCommit",
        // openmls 0.9 returns these where 0.8 returned an error (our own Commit
        // echoed back while it is still pending; our own PrivateMessage echoed
        // back, which cannot be decrypted and carries an unauthenticated sender:
        // openmls decides "own" from the sender leaf index alone, which any member
        // can set). Every caller rejects any kind it did not ask for, so both stay
        // errors, as they were on 0.8; never turn them into a silent skip (L9-WP23).
        ProcessedMessageContent::OwnPendingCommit => "OwnPendingCommit",
        ProcessedMessageContent::OwnPrivateMessage => "OwnPrivateMessage",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MlsError {
    #[error("mls crypto error: {0}")]
    Crypto(String),
    #[error("mls codec error: {0}")]
    Codec(String),
    #[error("mls group error: {0}")]
    Group(String),
    #[error("keypackage binding rejected: {0}")]
    Binding(String),
    /// L9-WP09: a ciphersuite other than the two accepted ones (see `mls_suite`).
    #[error("mls ciphersuite {0:#06x} is not accepted")]
    UnsupportedSuite(u16),
    /// A PQ code point citrate-comms recognizes (`suite_policy::classify`) that this build's
    /// OpenMLS does not put on the wire (0x0011 on OpenMLS 0.9, or 0x004E once OpenMLS moves to
    /// the draft-08 code points). The group must move to this build's PQ suite, or the member
    /// must update.
    #[error("mls ciphersuite {0:#06x} is recognized but not available in this build; update or move the group")]
    SuiteNotInThisBuild(u16),
    /// Owner decision round 4: the required ML-DSA-65 signature is missing or does not verify.
    #[error("post-quantum signature refused: {0}")]
    PqSig(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_supports_our_ciphersuite() {
        let provider = OpenMlsRustCrypto::default();
        let supported = provider.crypto().supported_ciphersuites();
        // Document what the RustCrypto provider actually offers (informs the
        // ciphersuite reconciliation in PLANSET/00 + 02).
        println!("supported ciphersuites: {supported:?}");
        assert!(
            supported.contains(&CIPHERSUITE),
            "provider must support {CIPHERSUITE:?}"
        );
    }

    // ── CM2-B-A001 tripwire: the CLIENT is the authority on KeyPackage binding ──
    //
    // A hostile relay is the in-scope attacker for this server-blind asset (RFC 9420
    // §3). The relay's own `publish_key_package` attestation check is inside the
    // component it must defend against, so it is not the boundary. These tests pin
    // that `verify_incoming_key_package` — run client-side before a member is
    // admitted — accepts a genuine member and rejects every relay substitution.

    use crate::identity::EthWallet;
    use comms_proto::KeyPackagePublication;

    const RELAY_DOMAIN: &str = "relay.citrate.ai";
    const NONCE: &str = "nonce-abc";

    /// Build the KeyPackage publication a genuine `wallet` would publish: a fresh
    /// MLS KeyPackage whose credential identity is the wallet address, plus the
    /// wallet's secp256k1 attestation over that MLS signature key.
    fn genuine_publication(wallet: &EthWallet) -> KeyPackagePublication {
        let member = MlsMember::new(&wallet.address().0).unwrap();
        let key_package = member.fresh_key_package().unwrap();
        let mls_sig_pubkey = member.sig_pubkey();
        let binding = wallet
            .sign_binding(&mls_sig_pubkey, RELAY_DOMAIN, NONCE)
            .to_vec();
        KeyPackagePublication {
            wallet: wallet.address(),
            key_package,
            mls_sig_pubkey,
            binding_attestation: binding,
            nonce: NONCE.into(),
            relay_domain: RELAY_DOMAIN.into(),
        }
    }

    #[test]
    fn genuine_member_is_accepted_client_side() {
        let bob = EthWallet::generate();
        let pubn = genuine_publication(&bob);
        // GREEN: the honest member the client asked for is admitted.
        verify_incoming_key_package(&pubn, &bob.address())
            .expect("a genuine member's KeyPackage must be accepted");
    }

    #[test]
    fn relay_substituted_keypackage_is_rejected_client_side() {
        // Alice wants to add Bob. The relay (attacker) instead mints its OWN MLS
        // key but labels the publication with Bob's wallet — the executed A001 PoC.
        // The relay cannot forge Bob's secp256k1 attestation, so the client rejects.
        let bob = EthWallet::generate();
        let relay = EthWallet::generate();
        let relay_member = MlsMember::new(&bob.address().0).unwrap(); // relay controls this key
        let forged = KeyPackagePublication {
            wallet: bob.address(), // claims to be Bob
            key_package: relay_member.fresh_key_package().unwrap(),
            mls_sig_pubkey: relay_member.sig_pubkey(),
            // Relay can only sign with ITS key — recovers to relay, not Bob.
            binding_attestation: relay
                .sign_binding(&relay_member.sig_pubkey(), RELAY_DOMAIN, NONCE)
                .to_vec(),
            nonce: NONCE.into(),
            relay_domain: RELAY_DOMAIN.into(),
        };
        let err = verify_incoming_key_package(&forged, &bob.address())
            .expect_err("a KeyPackage the claimed wallet never attested must be rejected");
        assert!(matches!(err, MlsError::Binding(_)), "got {err:?}");
    }

    #[test]
    fn relays_own_validly_attested_keypackage_is_rejected_for_the_wrong_wallet() {
        // The relay returns its OWN fully valid publication (valid attestation) when
        // Alice asked for Bob. Attestation verifies, but the roster binding does not.
        let bob = EthWallet::generate();
        let relay = EthWallet::generate();
        let relay_pubn = genuine_publication(&relay);
        let err = verify_incoming_key_package(&relay_pubn, &bob.address())
            .expect_err("a KeyPackage for a different wallet than requested must be rejected");
        assert!(matches!(err, MlsError::Binding(_)), "got {err:?}");
    }

    #[test]
    fn swapped_keypackage_under_a_genuine_attestation_is_rejected() {
        // The relay keeps Bob's genuine attestation but swaps the KeyPackage bytes
        // (and mls_sig_pubkey field) for a different member it controls. The
        // KeyPackage↔attestation consistency check catches the swap.
        let bob = EthWallet::generate();
        let genuine = genuine_publication(&bob);
        let other = MlsMember::new(&bob.address().0).unwrap();
        let swapped = KeyPackagePublication {
            // Keep Bob's wallet, his real mls_sig_pubkey, and his real attestation
            // (steps 1 & 2 pass) — only the KeyPackage bytes are swapped for a
            // package carrying a DIFFERENT signature key. Step 3 must catch it.
            key_package: other.fresh_key_package().unwrap(),
            ..genuine
        };
        let err = verify_incoming_key_package(&swapped, &bob.address())
            .expect_err("a KeyPackage whose key differs from the attested one must be rejected");
        assert!(matches!(err, MlsError::Binding(_)), "got {err:?}");
    }

    /// RED witness for CM2-B-A001. Demonstrates the exact PoC primitive: the raw
    /// MLS add path the client used *before* this fix accepts a relay-substituted
    /// KeyPackage, the relay-controlled member joins from the Welcome and reads
    /// Alice's plaintext — and then that the new client gate refuses the very same
    /// publication. Kept as a permanent witness of why the gate must run.
    #[test]
    fn red_witness_forged_keypackage_joins_and_reads_then_gate_rejects() {
        let alice_wallet = EthWallet::generate();
        let bob = EthWallet::generate();
        let relay = EthWallet::generate();

        // Relay mints an MLS key it controls, but labels the publication as Bob.
        let relay_member = MlsMember::new(&bob.address().0).unwrap();
        let forged = KeyPackagePublication {
            wallet: bob.address(),
            key_package: relay_member.fresh_key_package().unwrap(),
            mls_sig_pubkey: relay_member.sig_pubkey(),
            binding_attestation: relay
                .sign_binding(&relay_member.sig_pubkey(), RELAY_DOMAIN, NONCE)
                .to_vec(),
            nonce: NONCE.into(),
            relay_domain: RELAY_DOMAIN.into(),
        };

        // RED: the pre-fix path (add straight from the relay's bytes) accepts it.
        let alice = MlsMember::new(&alice_wallet.address().0).unwrap();
        let mut alice_group = alice.create_group().unwrap();
        let add = alice_group
            .add_many(&alice, std::slice::from_ref(&forged.key_package))
            .expect("raw MLS add accepts the forged KeyPackage — the A001 primitive");
        let mut relay_group = relay_member.join(&add.welcome, &add.ratchet_tree).unwrap();
        let secret = b"acquisition price is 240M, do not forward";
        let ct = alice_group.send(&alice, secret).unwrap();
        let read = relay_group.receive(&relay_member, &ct).unwrap();
        assert_eq!(
            read.plaintext, secret,
            "RED CONFIRMED: without the client gate the relay reads plaintext"
        );

        // GREEN: the client gate refuses the identical publication, so it never
        // reaches `add_many`.
        let err = verify_incoming_key_package(&forged, &bob.address())
            .expect_err("GREEN: the client gate must reject the forged KeyPackage");
        assert!(matches!(err, MlsError::Binding(_)), "got {err:?}");
    }

    // ── Issue #3: snapshot/restore the keystore + reload a group after a "restart" ──

    #[test]
    fn snapshot_restore_reloads_a_usable_group() {
        // Alice creates a group and adds Bob (epoch 1), then we SNAPSHOT her keystore —
        // exactly what the daemon persists across a restart.
        let alice = MlsMember::new(b"alice-identity").unwrap();
        let alice_sig = alice.sig_pubkey();
        let bob = MlsMember::new(b"bob-identity").unwrap();
        let bob_kp = bob.fresh_key_package().unwrap();

        let mut alice_group = alice.create_group().unwrap();
        let mls_gid = alice_group.group_id();
        alice_group.add(&alice, &bob_kp).unwrap();
        assert_eq!(alice_group.epoch(), 1);

        let snapshot = alice.snapshot_storage().expect("snapshot");
        // Drop the live member + group — simulate a full process restart.
        drop(alice_group);
        drop(alice);

        // Restore Alice from the snapshot alone (identity + sig pubkey are the persisted
        // anchors) and reload the group by its MLS id.
        let alice2 = MlsMember::restore(b"alice-identity", &alice_sig, &snapshot).expect("restore");
        let mut group2 = alice2.load_group(&mls_gid).expect("reload group");
        assert_eq!(group2.group_id(), mls_gid);
        assert_eq!(
            group2.epoch(),
            1,
            "reloaded group is at the pre-restart epoch"
        );

        // USABLE: the restored member can still commit a NEW member (Carol) — this needs
        // the live signer + epoch secrets — and Carol joins from the produced Welcome.
        let carol = MlsMember::new(b"carol-identity").unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let add = group2.add(&alice2, &carol_kp).expect("add after restore");
        assert_eq!(group2.epoch(), 2, "the post-restore add advanced the epoch");
        let carol_group = carol
            .join(&add.welcome, &add.ratchet_tree)
            .expect("carol joins");
        assert_eq!(carol_group.group_id(), mls_gid);
    }

    #[test]
    fn restore_with_the_wrong_signer_pubkey_fails() {
        let alice = MlsMember::new(b"alice-identity").unwrap();
        let snapshot = alice.snapshot_storage().unwrap();
        // A sig pubkey that is not in the keystore ⇒ no signer to read ⇒ hard error.
        // (`MlsMember` is not `Debug`, so match rather than `expect_err`.)
        match MlsMember::restore(b"alice-identity", &[0u8; 32], &snapshot) {
            Err(MlsError::Crypto(_)) => {}
            Ok(_) => panic!("a signer absent from the keystore must fail closed"),
            Err(other) => panic!("expected Crypto error, got {other:?}"),
        }
    }

    #[test]
    fn two_member_group_exchanges_a_message() {
        let alice = MlsMember::new(b"alice-identity").unwrap();
        let bob = MlsMember::new(b"bob-identity").unwrap();

        let bob_kp = bob.fresh_key_package().unwrap();
        let mut alice_group = alice.create_group().unwrap();
        assert_eq!(alice_group.epoch(), 0);

        let add = alice_group.add(&alice, &bob_kp).unwrap();
        assert_eq!(
            alice_group.epoch(),
            1,
            "epoch advances by exactly 1 after the add commit"
        );

        let mut bob_group = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
        assert_eq!(bob_group.group_id(), alice_group.group_id());
        assert_eq!(bob_group.epoch(), 1);

        // Alice → Bob.
        let ciphertext = alice_group.send(&alice, b"hello from alice").unwrap();
        assert_ne!(
            &ciphertext, b"hello from alice",
            "wire bytes are ciphertext, not plaintext"
        );
        let received = bob_group.receive(&bob, &ciphertext).unwrap();
        assert_eq!(received.plaintext, b"hello from alice");
        // The authenticated sender identity is Alice's wallet credential, recovered
        // from the MLS message itself (not any routing metadata) — CM2-B-A002.
        assert_eq!(
            received.sender_identity, b"alice-identity",
            "sender attributed from the authenticated MLS credential"
        );

        // Bob → Alice (bidirectional).
        let ct2 = bob_group.send(&bob, b"hi alice").unwrap();
        let back = alice_group.receive(&alice, &ct2).unwrap();
        assert_eq!(back.plaintext, b"hi alice");
        assert_eq!(back.sender_identity, b"bob-identity");
    }

    // ── GC-2: the group owner lives in the authenticated group context ──

    const ALICE: [u8; 20] = [0xa1; 20];
    const BOB: [u8; 20] = [0xb0; 20];

    /// Alice (owner) + Bob, both joined, at epoch 1.
    fn owned_pair() -> (MlsMember, GroupHandle, MlsMember, GroupHandle) {
        let alice = MlsMember::new(&ALICE).unwrap();
        let bob = MlsMember::new(&BOB).unwrap();
        let mut ag = alice.create_group_owned(ALICE).unwrap();
        let add = ag.add(&alice, &bob.fresh_key_package().unwrap()).unwrap();
        let bg = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
        (alice, ag, bob, bg)
    }

    #[test]
    fn the_owner_is_in_the_group_context_and_every_member_reads_it() {
        let (_a, ag, _b, bg) = owned_pair();
        assert_eq!(ag.owner(), Some(ALICE));
        assert_eq!(
            bg.owner(),
            Some(ALICE),
            "a joiner reads the owner from the Welcome"
        );
        // A group made the old way has no owner: role grants are not available there.
        let legacy = MlsMember::new(b"legacy").unwrap().create_group().unwrap();
        assert_eq!(legacy.owner(), None);
    }

    #[test]
    fn the_owner_can_transfer_the_group_and_members_follow() {
        let (alice, mut ag, bob, mut bg) = owned_pair();
        let commit = ag.transfer_owner(&alice, BOB).expect("owner transfers");
        assert_eq!(ag.owner(), Some(BOB));
        bg.process_commit(&bob, &commit)
            .expect("member accepts the owner's change");
        assert_eq!(bg.owner(), Some(BOB));
        assert_eq!(bg.epoch(), ag.epoch());
    }

    #[test]
    fn an_owner_change_not_committed_by_the_current_owner_is_refused() {
        // Bob is a member, not the owner. He builds a GroupContextExtensions commit naming
        // himself, straight through OpenMLS (no daemon check in the way), as a hostile
        // member would.
        let (alice, mut ag, bob, mut bg) = owned_pair();
        let forged = bg
            .group
            .update_group_context_extensions(
                &bob.provider,
                owner_extensions(BOB).unwrap(),
                &bob.signer,
            )
            .expect("OpenMLS lets any member propose this")
            .0
            .tls_serialize_detached()
            .unwrap();
        let err = ag.process_commit(&alice, &forged).expect_err("refused");
        assert!(err.to_string().contains("current owner"), "{err}");
        assert_eq!(ag.owner(), Some(ALICE), "the owner is unchanged");
        // And bob's own API refuses before building anything.
        let mut bg2 = owned_pair().3;
        assert!(
            bg2.transfer_owner(&bob, BOB).is_err(),
            "a non-owner cannot transfer"
        );
    }

    // ── INVITE-S2: external-commit self-admit (no owner action at join) ──

    #[test]
    fn external_commit_self_admit_then_exchange_a_message() {
        // Alice creates an external-join-enabled group and exports its public GroupInfo —
        // exactly what the owner mints into an invite, then goes OFFLINE.
        let alice = MlsMember::new(b"alice-identity").unwrap();
        let mut alice_group = alice.create_group().unwrap();
        assert_eq!(alice_group.epoch(), 0);
        let group_info = alice_group
            .export_group_info(&alice)
            .expect("export group info");

        // Bob (a fresh identity that the owner never added) self-admits by external commit,
        // using ONLY the public GroupInfo. No Welcome, no owner participation.
        let bob = MlsMember::new(b"bob-identity").unwrap();
        let (mut bob_group, commit) = bob
            .external_commit_join(&group_info)
            .expect("bob self-admits by external commit");
        assert_eq!(bob_group.group_id(), alice_group.group_id());
        assert_eq!(
            bob_group.epoch(),
            1,
            "external commit advanced the epoch to 1"
        );

        // The existing member (Alice) merges Bob's published external commit — the only
        // step that touches the owner, and it is passive message processing, not an admit.
        alice_group
            .process_commit(&alice, &commit)
            .expect("alice merges the external commit");
        assert_eq!(alice_group.epoch(), 1, "alice advanced to the shared epoch");

        // Same group, same epoch → they exchange an ENCRYPTED message both ways.
        let ct = alice_group
            .send(&alice, b"welcome, self-admitted bob")
            .unwrap();
        let got = bob_group.receive(&bob, &ct).unwrap();
        assert_eq!(got.plaintext, b"welcome, self-admitted bob");
        assert_eq!(
            got.sender_identity, b"alice-identity",
            "sender attributed from the authenticated MLS credential"
        );

        let ct2 = bob_group.send(&bob, b"thanks - glad to be in").unwrap();
        let back = alice_group.receive(&alice, &ct2).unwrap();
        assert_eq!(back.plaintext, b"thanks - glad to be in");
        assert_eq!(back.sender_identity, b"bob-identity");

        // The reconciled roster (read from MLS, not relay metadata) names both wallets.
        let ids: Vec<Vec<u8>> = alice_group
            .authenticated_members()
            .into_iter()
            .map(|(id, _sig)| id)
            .collect();
        assert!(ids.iter().any(|id| id == b"alice-identity"));
        assert!(ids.iter().any(|id| id == b"bob-identity"));
    }

    #[test]
    fn external_commit_join_rejects_a_non_group_info_blob() {
        let bob = MlsMember::new(b"bob-identity").unwrap();
        // A KeyPackage is a valid MlsMessage but NOT a GroupInfo — must fail closed.
        let not_group_info = bob.fresh_key_package().unwrap();
        match bob.external_commit_join(&not_group_info) {
            Err(MlsError::Group(_)) | Err(MlsError::Codec(_)) => {}
            Ok(_) => panic!("a non-GroupInfo blob must not yield an external-commit join"),
            Err(other) => panic!("expected Group/Codec error, got {other:?}"),
        }
    }

    // ── L9-WP23: openmls 0.9 own-message variants stay errors ──
    //
    // openmls 0.9 returns OwnPrivateMessage / OwnPendingCommit where 0.8 errored.
    // OwnPrivateMessage carries an unauthenticated sender claim, so receive() must
    // never turn it into a ReceivedMessage, and process_commit() must not accept
    // our own commit echoed back.

    #[test]
    fn own_application_message_echo_is_rejected_not_received() {
        let alice = MlsMember::new(b"alice").unwrap();
        let bob = MlsMember::new(b"bob").unwrap();
        let mut alice_g = alice.create_group().unwrap();
        let add = alice_g
            .add(&alice, &bob.fresh_key_package().unwrap())
            .unwrap();
        let _bob_g = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
        let ct = alice_g.send(&alice, b"to the relay and back").unwrap();
        assert!(
            alice_g.receive(&alice, &ct).is_err(),
            "our own echoed message must not be accepted as received"
        );
        // The group is still usable afterwards.
        let ct = alice_g.send(&alice, b"still sending").unwrap();
        assert!(!ct.is_empty());
    }

    #[test]
    fn own_commit_echo_is_rejected_by_process_commit() {
        let alice = MlsMember::new(b"alice").unwrap();
        let bob = MlsMember::new(b"bob").unwrap();
        let carol = MlsMember::new(b"carol").unwrap();
        let mut alice_g = alice.create_group().unwrap();
        let add = alice_g
            .add(&alice, &bob.fresh_key_package().unwrap())
            .unwrap();
        let mut bob_g = bob.join(&add.welcome, &add.ratchet_tree).unwrap();
        let add2 = alice_g
            .add(&alice, &carol.fresh_key_package().unwrap())
            .unwrap();
        let epoch = alice_g.epoch();
        assert!(
            alice_g.process_commit(&alice, &add2.commit).is_err(),
            "our own commit echoed back must not be processed again"
        );
        assert_eq!(
            alice_g.epoch(),
            epoch,
            "a rejected echo must not move the epoch"
        );
        // Bob merges it normally and the two still agree.
        bob_g.process_commit(&bob, &add2.commit).unwrap();
        let ct = alice_g.send(&alice, b"after the echo").unwrap();
        assert_eq!(
            bob_g.receive(&bob, &ct).unwrap().plaintext,
            b"after the echo"
        );
    }
}
