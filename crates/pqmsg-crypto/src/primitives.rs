//! Thin wrappers over the RustCrypto and dalek crates, so the rest of the
//! crate works with plain byte arrays.
//!
//! Every key is generated from a seed we draw from the OS, which keeps key
//! storage to a few fixed-size byte strings.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit as _, Payload};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::signature::{Signer as _, Verifier as _};
use ml_dsa::{Keypair as _, MlDsa65};
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::Error;

// ---------------------------------------------------------------- sizes

pub const X25519_LEN: usize = 32;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
/// ML-KEM-768 encapsulation (public) key.
pub const MLKEM_PK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext.
pub const MLKEM_CT_LEN: usize = 1088;
/// ML-KEM decapsulation keys are stored as their 64-byte seed.
pub const MLKEM_SEED_LEN: usize = 64;
/// ML-DSA-65 verifying key.
pub const MLDSA_PK_LEN: usize = 1952;
/// ML-DSA-65 signature.
pub const MLDSA_SIG_LEN: usize = 3309;
pub const AEAD_TAG_LEN: usize = 16;

// ---------------------------------------------------------------- randomness

/// Fills `buf` from the operating system's random source.
pub fn random_fill(buf: &mut [u8]) {
    getrandom::fill(buf).expect("the OS random source failed");
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    random_fill(&mut b);
    b
}

// ---------------------------------------------------------------- hashing and KDFs

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HKDF-SHA256 into a fixed-size output.
pub fn hkdf<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut out).expect("HKDF output length is valid");
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Constant-time comparison of two byte strings of equal length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

// ---------------------------------------------------------------- AEAD

/// ChaCha20-Poly1305 encryption.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), Payload { msg: plaintext, aad })
        .expect("ChaCha20-Poly1305 encryption does not fail for in-memory buffers")
}

/// ChaCha20-Poly1305 decryption; fails if the tag does not match.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    ChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: ciphertext, aad })
        .map_err(|_| Error::Decrypt)
}

// ---------------------------------------------------------------- X25519

/// An X25519 key pair, stored as its 32-byte secret.
#[derive(Clone)]
pub struct DhKey {
    secret: StaticSecret,
    public: [u8; 32],
}

impl DhKey {
    pub fn generate() -> Self {
        Self::from_secret(random())
    }

    pub fn from_secret(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// X25519 with an all-zero output check: a low-order peer key would
    /// give a predictable secret, so it is refused.
    pub fn dh(&self, their_public: &[u8; 32]) -> Result<[u8; 32], Error> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*their_public));
        if !shared.was_contributory() {
            return Err(Error::BadKey("low-order X25519 point"));
        }
        Ok(shared.to_bytes())
    }
}

impl core::fmt::Debug for DhKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DhKey({})", hex_prefix(&self.public))
    }
}

// ---------------------------------------------------------------- ML-KEM-768

type MlKemDk = ml_kem::DecapsulationKey<MlKem768>;
type MlKemEk = ml_kem::EncapsulationKey<MlKem768>;

/// An ML-KEM-768 key pair, stored as its 64-byte seed (FIPS 203 §7.1).
#[derive(Clone)]
pub struct KemKey {
    seed: [u8; MLKEM_SEED_LEN],
    dk: MlKemDk,
    public: Vec<u8>,
}

impl KemKey {
    pub fn generate() -> Self {
        Self::from_seed(random())
    }

    pub fn from_seed(seed: [u8; MLKEM_SEED_LEN]) -> Self {
        let dk = MlKemDk::from_seed(seed.into());
        let public = dk.encapsulation_key().to_bytes().to_vec();
        Self { seed, dk, public }
    }

    pub fn seed(&self) -> [u8; MLKEM_SEED_LEN] {
        self.seed
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Recovers the 32-byte shared secret from a ciphertext. ML-KEM uses
    /// implicit rejection: a tampered ciphertext gives an unrelated secret,
    /// which then fails authentication further up.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], Error> {
        let ct: &ml_kem::Ciphertext<MlKem768> = ct.try_into().map_err(|_| Error::BadKey("ML-KEM ciphertext length"))?;
        Ok(self.dk.decapsulate(ct).into())
    }
}

impl core::fmt::Debug for KemKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KemKey({})", hex_prefix(&self.public))
    }
}

/// Encapsulates a fresh shared secret to an ML-KEM-768 public key.
/// Returns `(ciphertext, shared_secret)`.
pub fn kem_encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
    let key: &ml_kem::Key<MlKemEk> = public.try_into().map_err(|_| Error::BadKey("ML-KEM public key length"))?;
    let ek = MlKemEk::new(key).map_err(|_| Error::BadKey("ML-KEM public key"))?;
    let m: [u8; 32] = random();
    let (ct, ss) = ek.encapsulate_deterministic(&m.into());
    Ok((ct.to_vec(), ss.into()))
}

// ---------------------------------------------------------------- signatures

type DsaSk = ml_dsa::SigningKey<MlDsa65>;
type DsaVk = ml_dsa::VerifyingKey<MlDsa65>;

/// A hybrid signing key: Ed25519 and ML-DSA-65 (FIPS 204). A hybrid
/// signature is valid only if both halves verify, so it stays unforgeable
/// as long as either scheme holds.
#[derive(Clone)]
pub struct SigningKey {
    ed_seed: [u8; 32],
    dsa_seed: [u8; 32],
    ed: ed25519_dalek::SigningKey,
    dsa: DsaSk,
    public: VerifyingKey,
}

/// The public half of [`SigningKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    pub ed: [u8; ED25519_PK_LEN],
    pub dsa: Vec<u8>,
}

/// An Ed25519 signature and an ML-DSA-65 signature over the same message.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    pub ed: [u8; ED25519_SIG_LEN],
    pub dsa: Vec<u8>,
}

impl SigningKey {
    pub fn generate() -> Self {
        Self::from_seeds(random(), random())
    }

    pub fn from_seeds(ed_seed: [u8; 32], dsa_seed: [u8; 32]) -> Self {
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let dsa = DsaSk::from_seed(&dsa_seed.into());
        let public = VerifyingKey { ed: ed.verifying_key().to_bytes(), dsa: dsa.verifying_key().encode().to_vec() };
        Self { ed_seed, dsa_seed, ed, dsa, public }
    }

    pub fn seeds(&self) -> ([u8; 32], [u8; 32]) {
        (self.ed_seed, self.dsa_seed)
    }

    pub fn public(&self) -> &VerifyingKey {
        &self.public
    }

    /// Signs `msg` under a domain label, so a signature made for one purpose
    /// cannot be replayed as another.
    pub fn sign(&self, domain: &str, msg: &[u8]) -> Signature {
        let m = domain_message(domain, msg);
        let ed = ed25519_dalek::Signer::sign(&self.ed, &m).to_bytes();
        let dsa: ml_dsa::Signature<MlDsa65> = self.dsa.sign(&m);
        Signature { ed, dsa: dsa.encode().to_vec() }
    }
}

impl VerifyingKey {
    pub fn verify(&self, domain: &str, msg: &[u8], sig: &Signature) -> Result<(), Error> {
        let m = domain_message(domain, msg);
        let ed = ed25519_dalek::VerifyingKey::from_bytes(&self.ed).map_err(|_| Error::BadKey("Ed25519 key"))?;
        ed.verify_strict(&m, &ed25519_dalek::Signature::from_bytes(&sig.ed)).map_err(|_| Error::BadSignature)?;

        let vk: &ml_dsa::EncodedVerifyingKey<MlDsa65> =
            self.dsa.as_slice().try_into().map_err(|_| Error::BadKey("ML-DSA key length"))?;
        let vk = DsaVk::decode(vk);
        let enc: &ml_dsa::EncodedSignature<MlDsa65> = sig.dsa.as_slice().try_into().map_err(|_| Error::BadSignature)?;
        let s = ml_dsa::Signature::<MlDsa65>::decode(enc).ok_or(Error::BadSignature)?;
        vk.verify(&m, &s).map_err(|_| Error::BadSignature)
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Signature(ed25519 {}, ml-dsa-65 {})", hex_prefix(&self.ed), hex_prefix(&self.dsa))
    }
}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VerifyingKey(ed25519 {}, ml-dsa-65 {})", hex_prefix(&self.ed), hex_prefix(&self.dsa))
    }
}

fn domain_message(domain: &str, msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + 1 + msg.len());
    m.extend_from_slice(domain.as_bytes());
    m.push(0);
    m.extend_from_slice(msg);
    m
}

pub(crate) fn hex_prefix(b: &[u8]) -> String {
    b.iter().take(6).map(|x| format!("{x:02x}")).collect::<String>() + "…"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_standards() {
        let k = KemKey::generate();
        assert_eq!(k.public().len(), MLKEM_PK_LEN);
        let (ct, ss) = kem_encapsulate(k.public()).unwrap();
        assert_eq!(ct.len(), MLKEM_CT_LEN);
        assert_eq!(k.decapsulate(&ct).unwrap(), ss);

        let s = SigningKey::generate();
        assert_eq!(s.public().dsa.len(), MLDSA_PK_LEN);
        let sig = s.sign("test", b"hello");
        assert_eq!(sig.dsa.len(), MLDSA_SIG_LEN);
    }

    #[test]
    fn kem_seed_round_trip() {
        let a = KemKey::generate();
        let b = KemKey::from_seed(a.seed());
        assert_eq!(a.public(), b.public());
    }

    #[test]
    fn tampered_kem_ciphertext_gives_other_secret() {
        let k = KemKey::generate();
        let (mut ct, ss) = kem_encapsulate(k.public()).unwrap();
        ct[100] ^= 1;
        assert_ne!(k.decapsulate(&ct).unwrap(), ss);
    }

    #[test]
    fn hybrid_signature_needs_both_halves() {
        let s = SigningKey::generate();
        let sig = s.sign("ctx", b"msg");
        s.public().verify("ctx", b"msg", &sig).unwrap();
        assert!(s.public().verify("other", b"msg", &sig).is_err());
        assert!(s.public().verify("ctx", b"msg!", &sig).is_err());

        let mut bad_ed = sig.clone();
        bad_ed.ed[0] ^= 1;
        assert!(s.public().verify("ctx", b"msg", &bad_ed).is_err());

        let mut bad_dsa = sig.clone();
        bad_dsa.dsa[10] ^= 1;
        assert!(s.public().verify("ctx", b"msg", &bad_dsa).is_err());
    }

    #[test]
    fn x25519_rejects_low_order_points() {
        let k = DhKey::generate();
        assert!(k.dh(&[0u8; 32]).is_err());
        let other = DhKey::generate();
        assert_eq!(k.dh(&other.public()).unwrap(), other.dh(&k.public()).unwrap());
    }
}
