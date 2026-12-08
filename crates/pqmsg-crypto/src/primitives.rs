//! Thin wrappers over the RustCrypto crates, so the rest of the crate works
//! with plain byte arrays.
//!
//! pqmsg 0.2 rests on three unrelated kinds of mathematics, so that one
//! breakthrough cannot open a session:
//!
//! * elliptic curves: P-384 (ECDH and ECDSA),
//! * structured lattices: ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204),
//! * error-correcting codes: HQC-256 (FIPS 207, NIST's second KEM).
//!
//! Every key is generated from a seed we draw from the OS, which keeps key
//! storage to a few fixed-size byte strings.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit as _, Payload};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::signature::{Signer as _, Verifier as _};
use ml_dsa::{Keypair as _, MlDsa87};
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem1024};
use p384::elliptic_curve::sec1::ToSec1Point as _;
use sha2::{Digest, Sha256};

use crate::Error;

// ---------------------------------------------------------------- sizes

/// A P-384 public key, SEC1-compressed.
pub const DH_PK_LEN: usize = 49;
/// A P-384 secret scalar.
pub const DH_SK_LEN: usize = 48;
/// A P-384 ECDH output (the x-coordinate).
pub const DH_SS_LEN: usize = 48;
/// An ECDSA P-384 signature, r || s.
pub const ECDSA_SIG_LEN: usize = 96;
/// ML-KEM-1024 encapsulation (public) key.
pub const MLKEM_PK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext.
pub const MLKEM_CT_LEN: usize = 1568;
/// ML-KEM decapsulation keys are stored as their 64-byte seed.
pub const MLKEM_SEED_LEN: usize = 64;
/// HQC-256 encapsulation (public) key.
pub const HQC_PK_LEN: usize = hqc_kem::hqc256::PUBLIC_KEY_SIZE;
/// HQC-256 ciphertext.
pub const HQC_CT_LEN: usize = hqc_kem::hqc256::CIPHERTEXT_SIZE;
/// HQC decapsulation keys are stored as their 32-byte seed.
pub const HQC_SEED_LEN: usize = 32;
/// ML-DSA-87 verifying key.
pub const MLDSA_PK_LEN: usize = 2592;
/// ML-DSA-87 signature.
pub const MLDSA_SIG_LEN: usize = 4627;
pub const AEAD_TAG_LEN: usize = 16;

/// A P-384 public key as it travels.
pub type DhPublic = [u8; DH_PK_LEN];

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

// ---------------------------------------------------------------- P-384 ECDH

/// Draws a valid P-384 scalar: 48 random bytes, redrawn in the (about
/// 2^-190) case that they are zero or not below the group order.
fn random_p384_scalar() -> p384::SecretKey {
    loop {
        if let Ok(k) = p384::SecretKey::from_slice(&random::<DH_SK_LEN>()) {
            return k;
        }
    }
}

/// Parses a peer's P-384 key. Only the compressed SEC1 form (tag 2 or 3) is
/// accepted, so every point has exactly one encoding; the point must be on
/// the curve and not the identity.
fn parse_point(bytes: &DhPublic) -> Result<p384::PublicKey, Error> {
    if !matches!(bytes[0], 0x02 | 0x03) {
        return Err(Error::BadKey("P-384 point must be compressed"));
    }
    p384::PublicKey::from_sec1_bytes(bytes).map_err(|_| Error::BadKey("P-384 point"))
}

fn compressed(pk: &p384::PublicKey) -> DhPublic {
    pk.to_sec1_point(true).as_bytes().try_into().expect("a compressed P-384 point is 49 bytes")
}

/// A P-384 key pair, stored as its 48-byte secret scalar.
#[derive(Clone)]
pub struct DhKey {
    secret: p384::SecretKey,
    public: DhPublic,
}

impl DhKey {
    pub fn generate() -> Self {
        let secret = random_p384_scalar();
        let public = compressed(&secret.public_key());
        Self { secret, public }
    }

    /// Restores a key from its secret scalar.
    pub fn from_secret(bytes: [u8; DH_SK_LEN]) -> Result<Self, Error> {
        let secret = p384::SecretKey::from_slice(&bytes).map_err(|_| Error::BadKey("P-384 secret scalar"))?;
        let public = compressed(&secret.public_key());
        Ok(Self { secret, public })
    }

    pub fn secret_bytes(&self) -> [u8; DH_SK_LEN] {
        self.secret.to_bytes().into()
    }

    pub fn public(&self) -> DhPublic {
        self.public
    }

    /// ECDH. The peer's key must decode to a point on the curve other than
    /// the identity; anything else is refused.
    pub fn dh(&self, their_public: &DhPublic) -> Result<[u8; DH_SS_LEN], Error> {
        let theirs = parse_point(their_public)?;
        let shared = p384::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), theirs.as_affine());
        Ok((*shared.raw_secret_bytes()).into())
    }
}

impl core::fmt::Debug for DhKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DhKey({})", hex_prefix(&self.public))
    }
}

// ---------------------------------------------------------------- ML-KEM-1024

type MlKemDk = ml_kem::DecapsulationKey<MlKem1024>;
type MlKemEk = ml_kem::EncapsulationKey<MlKem1024>;

/// An ML-KEM-1024 key pair, stored as its 64-byte seed (FIPS 203 §7.1).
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
        let ct: &ml_kem::Ciphertext<MlKem1024> =
            ct.try_into().map_err(|_| Error::BadKey("ML-KEM ciphertext length"))?;
        Ok(self.dk.decapsulate(ct).into())
    }
}

impl core::fmt::Debug for KemKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KemKey({})", hex_prefix(&self.public))
    }
}

/// Encapsulates a fresh shared secret to an ML-KEM-1024 public key.
/// Returns `(ciphertext, shared_secret)`.
pub fn kem_encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
    let key: &ml_kem::Key<MlKemEk> = public.try_into().map_err(|_| Error::BadKey("ML-KEM public key length"))?;
    let ek = MlKemEk::new(key).map_err(|_| Error::BadKey("ML-KEM public key"))?;
    let m: [u8; 32] = random();
    let (ct, ss) = ek.encapsulate_deterministic(&m.into());
    Ok((ct.to_vec(), ss.into()))
}

// ---------------------------------------------------------------- HQC-256

type HqcDk = hqc_kem::hqc256::DecapsulationKey;
type HqcEk = hqc_kem::hqc256::EncapsulationKey;
type HqcCt = hqc_kem::hqc256::Ciphertext;

/// An HQC-256 key pair, stored as its 32-byte seed. HQC's security rests on
/// decoding random quasi-cyclic codes, a problem unrelated to lattices and
/// to elliptic curves.
#[derive(Clone)]
pub struct HqcKey {
    seed: [u8; HQC_SEED_LEN],
    dk: HqcDk,
    public: Vec<u8>,
}

impl HqcKey {
    pub fn generate() -> Self {
        Self::from_seed(random())
    }

    pub fn from_seed(seed: [u8; HQC_SEED_LEN]) -> Self {
        let (ek, dk) = hqc_kem::hqc256::generate_key_deterministic(&seed);
        Self { seed, dk, public: ek.as_ref().to_vec() }
    }

    pub fn seed(&self) -> [u8; HQC_SEED_LEN] {
        self.seed
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Recovers the 32-byte shared secret. Like ML-KEM, HQC rejects
    /// implicitly: a tampered ciphertext gives an unrelated secret.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], Error> {
        let ct = HqcCt::try_from(ct).map_err(|_| Error::BadKey("HQC ciphertext length"))?;
        let ss = self.dk.decapsulate(&ct);
        Ok(ss.as_ref().try_into().expect("HQC shared secrets are 32 bytes"))
    }
}

impl core::fmt::Debug for HqcKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HqcKey({})", hex_prefix(&self.public))
    }
}

/// Encapsulates a fresh shared secret to an HQC-256 public key.
/// Returns `(ciphertext, shared_secret)`.
pub fn hqc_encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
    let ek = HqcEk::try_from(public).map_err(|_| Error::BadKey("HQC public key length"))?;
    let m: [u8; 32] = random();
    let salt: [u8; 16] = random();
    let (ct, ss) = ek.encapsulate_deterministic(&m, &salt).map_err(|_| Error::BadKey("HQC message size"))?;
    Ok((ct.as_ref().to_vec(), ss.as_ref().try_into().expect("HQC shared secrets are 32 bytes")))
}

// ---------------------------------------------------------------- signatures

type DsaSk = ml_dsa::SigningKey<MlDsa87>;
type DsaVk = ml_dsa::VerifyingKey<MlDsa87>;

/// A hybrid signing key: ECDSA P-384 and ML-DSA-87 (FIPS 204). A hybrid
/// signature is valid only if both halves verify, so it stays unforgeable
/// as long as either scheme holds.
#[derive(Clone)]
pub struct SigningKey {
    ec_secret: [u8; DH_SK_LEN],
    dsa_seed: [u8; 32],
    ec: p384::ecdsa::SigningKey,
    dsa: DsaSk,
    public: VerifyingKey,
}

/// The public half of [`SigningKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    pub ec: DhPublic,
    pub dsa: Vec<u8>,
}

/// An ECDSA P-384 signature and an ML-DSA-87 signature over the same message.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    pub ec: [u8; ECDSA_SIG_LEN],
    pub dsa: Vec<u8>,
}

impl SigningKey {
    pub fn generate() -> Self {
        let ec = random_p384_scalar().to_bytes().into();
        Self::from_secrets(ec, random()).expect("a fresh scalar is valid")
    }

    pub fn from_secrets(ec_secret: [u8; DH_SK_LEN], dsa_seed: [u8; 32]) -> Result<Self, Error> {
        let ec = p384::ecdsa::SigningKey::from_slice(&ec_secret).map_err(|_| Error::BadKey("P-384 secret scalar"))?;
        let ec_public = p384::PublicKey::from(ec.verifying_key());
        let dsa = DsaSk::from_seed(&dsa_seed.into());
        let public = VerifyingKey { ec: compressed(&ec_public), dsa: dsa.verifying_key().encode().to_vec() };
        Ok(Self { ec_secret, dsa_seed, ec, dsa, public })
    }

    pub fn secrets(&self) -> ([u8; DH_SK_LEN], [u8; 32]) {
        (self.ec_secret, self.dsa_seed)
    }

    pub fn public(&self) -> &VerifyingKey {
        &self.public
    }

    /// Signs `msg` under a domain label, so a signature made for one purpose
    /// cannot be replayed as another. ECDSA is deterministic (RFC 6979).
    pub fn sign(&self, domain: &str, msg: &[u8]) -> Signature {
        let m = domain_message(domain, msg);
        let ec: p384::ecdsa::Signature = self.ec.sign(&m);
        let dsa: ml_dsa::Signature<MlDsa87> = self.dsa.sign(&m);
        Signature { ec: ec.to_bytes().into(), dsa: dsa.encode().to_vec() }
    }
}

impl VerifyingKey {
    pub fn verify(&self, domain: &str, msg: &[u8], sig: &Signature) -> Result<(), Error> {
        let m = domain_message(domain, msg);
        let ec = p384::ecdsa::VerifyingKey::from(parse_point(&self.ec)?);
        let ec_sig = p384::ecdsa::Signature::from_slice(&sig.ec).map_err(|_| Error::BadSignature)?;
        ec.verify(&m, &ec_sig).map_err(|_| Error::BadSignature)?;

        let vk: &ml_dsa::EncodedVerifyingKey<MlDsa87> =
            self.dsa.as_slice().try_into().map_err(|_| Error::BadKey("ML-DSA key length"))?;
        let vk = DsaVk::decode(vk);
        let enc: &ml_dsa::EncodedSignature<MlDsa87> = sig.dsa.as_slice().try_into().map_err(|_| Error::BadSignature)?;
        let s = ml_dsa::Signature::<MlDsa87>::decode(enc).ok_or(Error::BadSignature)?;
        vk.verify(&m, &s).map_err(|_| Error::BadSignature)
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Signature(ecdsa-p384 {}, ml-dsa-87 {})", hex_prefix(&self.ec), hex_prefix(&self.dsa))
    }
}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VerifyingKey(p384 {}, ml-dsa-87 {})", hex_prefix(&self.ec), hex_prefix(&self.dsa))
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

        let h = HqcKey::generate();
        assert_eq!(h.public().len(), HQC_PK_LEN);
        let (ct, ss) = hqc_encapsulate(h.public()).unwrap();
        assert_eq!(ct.len(), HQC_CT_LEN);
        assert_eq!(h.decapsulate(&ct).unwrap(), ss);

        let s = SigningKey::generate();
        assert_eq!(s.public().dsa.len(), MLDSA_PK_LEN);
        let sig = s.sign("test", b"hello");
        assert_eq!(sig.dsa.len(), MLDSA_SIG_LEN);
    }

    #[test]
    fn seeds_round_trip() {
        let a = KemKey::generate();
        assert_eq!(a.public(), KemKey::from_seed(a.seed()).public());
        let h = HqcKey::generate();
        assert_eq!(h.public(), HqcKey::from_seed(h.seed()).public());
        let d = DhKey::generate();
        assert_eq!(d.public(), DhKey::from_secret(d.secret_bytes()).unwrap().public());
        let s = SigningKey::generate();
        let (ec, dsa) = s.secrets();
        assert_eq!(s.public(), SigningKey::from_secrets(ec, dsa).unwrap().public());
    }

    #[test]
    fn tampered_kem_ciphertexts_give_other_secrets() {
        let k = KemKey::generate();
        let (mut ct, ss) = kem_encapsulate(k.public()).unwrap();
        ct[100] ^= 1;
        assert_ne!(k.decapsulate(&ct).unwrap(), ss);

        let h = HqcKey::generate();
        let (mut ct, ss) = hqc_encapsulate(h.public()).unwrap();
        ct[100] ^= 1;
        assert_ne!(h.decapsulate(&ct).unwrap(), ss);
        assert!(h.decapsulate(&ct[1..]).is_err());
    }

    #[test]
    fn hybrid_signature_needs_both_halves() {
        let s = SigningKey::generate();
        let sig = s.sign("ctx", b"msg");
        s.public().verify("ctx", b"msg", &sig).unwrap();
        assert!(s.public().verify("other", b"msg", &sig).is_err());
        assert!(s.public().verify("ctx", b"msg!", &sig).is_err());

        let mut bad_ec = sig.clone();
        bad_ec.ec[5] ^= 1;
        assert!(s.public().verify("ctx", b"msg", &bad_ec).is_err());

        let mut bad_dsa = sig.clone();
        bad_dsa.dsa[10] ^= 1;
        assert!(s.public().verify("ctx", b"msg", &bad_dsa).is_err());
    }

    #[test]
    fn p384_rejects_bad_points_and_agrees() {
        let k = DhKey::generate();
        assert!(k.dh(&[0u8; DH_PK_LEN]).is_err());
        let mut compact = k.public();
        compact[0] = 0x05; // SEC1 "compact" form: same point, other encoding
        assert!(k.dh(&compact).is_err());
        let mut too_big = [0xFF; DH_PK_LEN];
        too_big[0] = 0x02; // x is not a field element
        assert!(k.dh(&too_big).is_err());
        assert!(DhKey::from_secret([0u8; DH_SK_LEN]).is_err());
        let other = DhKey::generate();
        assert_eq!(k.dh(&other.public()).unwrap(), other.dh(&k.public()).unwrap());
    }
}
