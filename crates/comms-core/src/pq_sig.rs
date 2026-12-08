//! `pq_sig`: the REQUIRED ML-DSA-65 signature on post-quantum MLS groups (owner decision
//! round 4, 2026-12-08).
//!
//! MLS 0x0011 / 0x004E protects group secrets with X-Wing, but its signatures are Ed25519 only.
//! Until OpenMLS ships an ML-DSA suite (draft-ietf-mls-pq-ciphersuites 0x0021), citrate-comms adds
//! an ML-DSA-65 (FIPS 204) signature that its clients REQUIRE, next to the MLS Ed25519 one. Both
//! must verify: neither alone is enough.
//!
//! ## Key and binding
//! Each member holds one ML-DSA-65 key, generated from a 32-byte seed (FIPS 204 `xi`) kept in a
//! wiped-on-drop buffer. Its verification key travels in the member's MLS **leaf node** as the
//! private-use extension [`PQ_SIG_EXTENSION_TYPE`]. The leaf node is signed by the member's MLS
//! Ed25519 key together with its BasicCredential (the member's comms address), and every leaf is
//! bound into the group's tree hash, so the ML-DSA key is bound to the credential by MLS itself.
//! The ML-DSA signature over the whole KeyPackage then proves possession of the ML-DSA key and
//! covers the Ed25519 key and credential in the other direction.
//!
//! ## Wire format
//! The signature rides as a fixed-length trailer after the MLS bytes, so the relay (which reads
//! only a KeyPackage's first four header bytes, and never parses MLS) is unchanged:
//!
//! ```text
//! mls_bytes || signer (u32, leaf index) || sig (3309 bytes) || alg (0x01 = ML-DSA-65) || "CTMLDSA1"
//! ```
//!
//! The signed message is `label (1 byte) || u32 signer || u32 len || group_id || u32 len ||
//! mls_bytes`, with the FIPS 204 context string [`CONTEXT`], so a signature for one label, signer,
//! group or message never verifies for another. KeyPackages use signer 0 and an empty group id.
//! The signer index lets a receiver verify a member's Commit BEFORE OpenMLS decrypts it: OpenMLS
//! consumes the handshake ratchet when it processes a PrivateMessage, so verifying afterwards
//! would let a member burn another member's genuine Commit with a forged copy delivered first.
//! After processing, the receiver also requires the authenticated MLS sender to be that leaf.
//!
//! Verification works on public data only (keys, messages, signatures), so no secret-dependent
//! branch is introduced; signing uses libcrux's hedged ML-DSA with 32 bytes of OS randomness.

use libcrux_ml_dsa::ml_dsa_65;
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// FIPS 204 context string of every citrate-comms MLS signature (domain separation).
pub const CONTEXT: &[u8] = b"citrate-comms/mls-pq-sig/v1";

/// The private-use leaf-node extension (RFC 9420 section 17.3) that carries the member's ML-DSA-65
/// verification key. Next to the GC-2 owner extension 0xF0C1.
pub const PQ_SIG_EXTENSION_TYPE: u16 = 0xF0C2;

/// ML-DSA-65 verification key length.
pub const MLDSA65_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIG_LEN: usize = 3309;
/// The trailer's algorithm byte for ML-DSA-65 (the citrate-pqc `PqSigAlg::MlDsa65` code).
pub const ALG_MLDSA65: u8 = 0x01;
/// The last 8 bytes of a signed message.
pub const TRAILER_MAGIC: [u8; 8] = *b"CTMLDSA1";
/// Signer index + signature + algorithm byte + magic.
pub const TRAILER_LEN: usize = 4 + MLDSA65_SIG_LEN + 1 + TRAILER_MAGIC.len();

/// The signer index of a message whose signer has no leaf yet (an external commit; its key is
/// read from the commit's own new leaf after processing).
pub const NEW_MEMBER: u32 = u32::MAX;

/// A message split into its MLS bytes and its PQ signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed<'a> {
    pub body: &'a [u8],
    pub signer: u32,
    pub sig: &'a [u8],
}

/// What is signed. Frozen values.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    KeyPackage = 1,
    Commit = 2,
    Welcome = 3,
}

/// Why a PQ signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PqSigError {
    #[error("the required ML-DSA-65 signature is missing")]
    Missing,
    #[error("the ML-DSA-65 signature trailer is malformed")]
    Malformed,
    #[error("the ML-DSA-65 verification key is missing or malformed")]
    BadKey,
    #[error("the ML-DSA-65 signature does not verify")]
    Invalid,
    #[error("ML-DSA-65 signing failed")]
    Signing,
}

/// A member's ML-DSA-65 signing key, held as its 32-byte seed (wiped on drop). The expanded
/// signing key exists only for the duration of one signature and is wiped after it.
pub struct PqSigner {
    seed: Zeroizing<[u8; 32]>,
}

impl PqSigner {
    /// A fresh key from OS randomness.
    pub fn generate() -> Result<Self, PqSigError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| PqSigError::Signing)?;
        Ok(PqSigner { seed })
    }

    /// The key of a stored seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, PqSigError> {
        let s: [u8; 32] = seed.try_into().map_err(|_| PqSigError::BadKey)?;
        Ok(PqSigner {
            seed: Zeroizing::new(s),
        })
    }

    /// The seed, for storage at rest (the caller keeps it encrypted).
    pub fn export_seed(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.to_vec())
    }

    /// The verification key (public).
    pub fn public_key(&self) -> Result<Vec<u8>, PqSigError> {
        let mut kp = ml_dsa_65::generate_key_pair(*self.seed);
        let pk = kp.verification_key.as_slice().to_vec();
        kp.signing_key.as_mut_slice().zeroize();
        Ok(pk)
    }

    fn sign(
        &self,
        label: Label,
        signer: u32,
        group_id: &[u8],
        mls: &[u8],
    ) -> Result<Vec<u8>, PqSigError> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(rnd.as_mut())
            .map_err(|_| PqSigError::Signing)?;
        let mut kp = ml_dsa_65::generate_key_pair(*self.seed);
        let msg = message(label, signer, group_id, mls);
        let out = ml_dsa_65::sign(&kp.signing_key, &msg, CONTEXT, *rnd)
            .map(|s| s.as_slice().to_vec())
            .map_err(|_| PqSigError::Signing);
        kp.signing_key.as_mut_slice().zeroize();
        out
    }
}

/// The signed message: `label || u32 signer || u32 len || group_id || u32 len || mls`.
fn message(label: Label, signer: u32, group_id: &[u8], mls: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(13 + group_id.len() + mls.len());
    m.push(label as u8);
    m.extend_from_slice(&signer.to_be_bytes());
    m.extend_from_slice(&(group_id.len() as u32).to_be_bytes());
    m.extend_from_slice(group_id);
    m.extend_from_slice(&(mls.len() as u32).to_be_bytes());
    m.extend_from_slice(mls);
    m
}

/// `mls || signature trailer`, signed as leaf `signer_index` (0 for a KeyPackage).
pub fn attach(
    signer: &PqSigner,
    label: Label,
    signer_index: u32,
    group_id: &[u8],
    mls: &[u8],
) -> Result<Vec<u8>, PqSigError> {
    let sig = signer.sign(label, signer_index, group_id, mls)?;
    if sig.len() != MLDSA65_SIG_LEN {
        return Err(PqSigError::Signing);
    }
    let mut out = Vec::with_capacity(mls.len() + TRAILER_LEN);
    out.extend_from_slice(mls);
    out.extend_from_slice(&signer_index.to_be_bytes());
    out.extend_from_slice(&sig);
    out.push(ALG_MLDSA65);
    out.extend_from_slice(&TRAILER_MAGIC);
    Ok(out)
}

/// Split `bytes` into the MLS bytes, the signer index and the signature.
/// [`PqSigError::Missing`] when there is no trailer at all; [`PqSigError::Malformed`] when the
/// magic is there but the rest is not.
pub fn split(bytes: &[u8]) -> Result<Signed<'_>, PqSigError> {
    if bytes.len() < TRAILER_MAGIC.len() || bytes[bytes.len() - TRAILER_MAGIC.len()..] != TRAILER_MAGIC {
        return Err(PqSigError::Missing);
    }
    if bytes.len() <= TRAILER_LEN {
        return Err(PqSigError::Malformed);
    }
    let alg_at = bytes.len() - TRAILER_MAGIC.len() - 1;
    if bytes[alg_at] != ALG_MLDSA65 {
        return Err(PqSigError::Malformed);
    }
    let sig_at = alg_at - MLDSA65_SIG_LEN;
    let signer_at = sig_at - 4;
    let signer = u32::from_be_bytes([
        bytes[signer_at],
        bytes[signer_at + 1],
        bytes[signer_at + 2],
        bytes[signer_at + 3],
    ]);
    Ok(Signed {
        body: &bytes[..signer_at],
        signer,
        sig: &bytes[sig_at..alg_at],
    })
}

/// Verify a split message's signature for `label` and `group_id` under the ML-DSA-65 key `pk`.
pub fn verify(pk: &[u8], label: Label, group_id: &[u8], m: &Signed<'_>) -> Result<(), PqSigError> {
    if pk.len() != MLDSA65_PK_LEN {
        return Err(PqSigError::BadKey);
    }
    let msg = message(label, m.signer, group_id, m.body);
    if mldsa65_verify(pk, &msg, CONTEXT, m.sig) {
        Ok(())
    } else {
        Err(PqSigError::Invalid)
    }
}

/// Raw ML-DSA-65 verification (FIPS 204 `Verify` with context), for the Wycheproof vectors. Any
/// wrong length is a refusal, never a panic.
pub fn mldsa65_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; MLDSA65_PK_LEN]>::try_from(pk),
        <[u8; MLDSA65_SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    if ctx.len() > 255 {
        return false;
    }
    ml_dsa_65::verify(
        &ml_dsa_65::MLDSA65VerificationKey::new(pk),
        msg,
        ctx,
        &ml_dsa_65::MLDSA65Signature::new(sig),
    )
    .is_ok()
}
