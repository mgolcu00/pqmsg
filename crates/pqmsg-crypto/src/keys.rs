//! Identities and prekeys.
//!
//! An identity is a hybrid signing key (Ed25519 + ML-DSA-65) and an X25519
//! key. Prekeys are what a user publishes so that others can start a session
//! while they are offline: a signed X25519 prekey, a signed ML-KEM-768
//! "last resort" prekey, and batches of one-time keys of both kinds.

use std::collections::BTreeMap;

use pqmsg_proto::{Decode, Encode, Reader, UserId, Writer, codec};

use crate::Error;
use crate::primitives::{
    DhKey, KemKey, MLDSA_PK_LEN, MLDSA_SIG_LEN, MLKEM_PK_LEN, Signature, SigningKey, VerifyingKey, sha256,
};

const DOMAIN_SIGNED_PREKEY: &str = "pqmsg/v1/signed-prekey";
const DOMAIN_PQ_PREKEY: &str = "pqmsg/v1/pq-prekey";

// ---------------------------------------------------------------- encodings of primitives

impl Encode for VerifyingKey {
    fn encode(&self, w: &mut Writer) {
        w.fixed(&self.ed).bytes(&self.dsa);
    }
}

impl Decode for VerifyingKey {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self { ed: r.array()?, dsa: r.bytes_exact(MLDSA_PK_LEN)?.to_vec() })
    }
}

impl Encode for Signature {
    fn encode(&self, w: &mut Writer) {
        w.fixed(&self.ed).bytes(&self.dsa);
    }
}

impl Decode for Signature {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self { ed: r.array()?, dsa: r.bytes_exact(MLDSA_SIG_LEN)?.to_vec() })
    }
}

// ---------------------------------------------------------------- identity

/// The public half of an identity. Its hash is the user's id.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    pub sign: VerifyingKey,
    pub dh: [u8; 32],
}

impl PublicIdentity {
    /// The user id: the first 16 bytes of SHA-256 over the encoding.
    pub fn user_id(&self) -> UserId {
        let h = self.fingerprint();
        let mut id = [0u8; 16];
        id.copy_from_slice(&h[..16]);
        UserId(id)
    }

    /// SHA-256 of the encoded identity.
    pub fn fingerprint(&self) -> [u8; 32] {
        sha256(&[b"pqmsg/v1/identity", &self.to_bytes()])
    }
}

impl core::fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicIdentity({})", self.user_id())
    }
}

impl Encode for PublicIdentity {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.sign).fixed(&self.dh);
    }
}

impl Decode for PublicIdentity {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self { sign: r.get()?, dh: r.array()? })
    }
}

/// A user's long-term secret keys.
#[derive(Clone)]
pub struct Identity {
    pub sign: SigningKey,
    pub dh: DhKey,
    public: PublicIdentity,
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_parts(SigningKey::generate(), DhKey::generate())
    }

    fn from_parts(sign: SigningKey, dh: DhKey) -> Self {
        let public = PublicIdentity { sign: sign.public().clone(), dh: dh.public() };
        Self { sign, dh, public }
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn user_id(&self) -> UserId {
        self.public.user_id()
    }
}

impl Encode for Identity {
    fn encode(&self, w: &mut Writer) {
        let (ed, dsa) = self.sign.seeds();
        w.fixed(&ed).fixed(&dsa).fixed(&self.dh.secret_bytes());
    }
}

impl Decode for Identity {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        let sign = SigningKey::from_seeds(r.array()?, r.array()?);
        let dh = DhKey::from_secret(r.array()?);
        Ok(Self::from_parts(sign, dh))
    }
}

// ---------------------------------------------------------------- public prekeys

/// A medium-term X25519 prekey, signed by the identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPrekey {
    pub id: u32,
    pub public: [u8; 32],
    pub sig: Signature,
}

impl SignedPrekey {
    fn signed_bytes(id: u32, public: &[u8; 32]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(id).fixed(public);
        w.into_bytes()
    }

    pub fn verify(&self, identity: &PublicIdentity) -> Result<(), Error> {
        identity.sign.verify(DOMAIN_SIGNED_PREKEY, &Self::signed_bytes(self.id, &self.public), &self.sig)
    }
}

impl Encode for SignedPrekey {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.id).fixed(&self.public).put(&self.sig);
    }
}

impl Decode for SignedPrekey {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self { id: r.u32()?, public: r.array()?, sig: r.get()? })
    }
}

/// A signed ML-KEM-768 prekey. One-time ones are deleted after use; the
/// last-resort one is reused until it is replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPrekey {
    pub id: u32,
    pub last_resort: bool,
    pub public: Vec<u8>,
    pub sig: Signature,
}

impl PqPrekey {
    fn signed_bytes(id: u32, last_resort: bool, public: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(id).bool(last_resort).fixed(public);
        w.into_bytes()
    }

    pub fn verify(&self, identity: &PublicIdentity) -> Result<(), Error> {
        identity.sign.verify(DOMAIN_PQ_PREKEY, &Self::signed_bytes(self.id, self.last_resort, &self.public), &self.sig)
    }
}

impl Encode for PqPrekey {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.id).bool(self.last_resort).bytes(&self.public).put(&self.sig);
    }
}

impl Decode for PqPrekey {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self { id: r.u32()?, last_resort: r.bool()?, public: r.bytes_exact(MLKEM_PK_LEN)?.to_vec(), sig: r.get()? })
    }
}

/// A one-time X25519 prekey. Unsigned, as in X3DH: it only adds forward
/// secrecy, and the signed keys already authenticate the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneTimePrekey {
    pub id: u32,
    pub public: [u8; 32],
}

impl Encode for OneTimePrekey {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.id).fixed(&self.public);
    }
}

impl Decode for OneTimePrekey {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self { id: r.u32()?, public: r.array()? })
    }
}

/// A prekey bundle after its blobs have been parsed and its signatures checked.
#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub identity: PublicIdentity,
    pub signed_prekey: SignedPrekey,
    pub pq_prekey: PqPrekey,
    pub one_time: Option<OneTimePrekey>,
    pub pq_one_time: Option<PqPrekey>,
}

impl VerifiedBundle {
    /// Parses a bundle from the server and checks every signature, and that
    /// the identity matches the user id the server says it belongs to.
    pub fn verify(b: &pqmsg_proto::wire::Bundle) -> Result<Self, Error> {
        let identity = PublicIdentity::from_bytes(&b.identity)?;
        if identity.user_id() != b.user {
            return Err(Error::Protocol("bundle identity does not match user id"));
        }
        let signed_prekey = SignedPrekey::from_bytes(&b.signed_prekey)?;
        signed_prekey.verify(&identity)?;
        let pq_prekey = PqPrekey::from_bytes(&b.pq_prekey)?;
        pq_prekey.verify(&identity)?;
        if !pq_prekey.last_resort {
            return Err(Error::Protocol("pq prekey must be the last-resort key"));
        }
        let one_time = b.one_time.as_deref().map(OneTimePrekey::from_bytes).transpose()?;
        let pq_one_time = b.pq_one_time.as_deref().map(PqPrekey::from_bytes).transpose()?;
        if let Some(k) = &pq_one_time {
            k.verify(&identity)?;
            if k.last_resort {
                return Err(Error::Protocol("one-time pq prekey marked last-resort"));
            }
        }
        Ok(Self { identity, signed_prekey, pq_prekey, one_time, pq_one_time })
    }
}

// ---------------------------------------------------------------- secret prekeys

/// The secret halves of every prekey a client has published.
#[derive(Clone, Default)]
pub struct PrekeySecrets {
    next_id: u32,
    /// Current signed prekey last; older ones are kept for a while so that
    /// sessions started just before a rotation still work.
    signed: Vec<(u32, DhKey)>,
    pq_last_resort: Vec<(u32, KemKey)>,
    one_time: BTreeMap<u32, DhKey>,
    pq_one_time: BTreeMap<u32, KemKey>,
}

/// How many old signed and last-resort keys to keep after a rotation.
const KEEP_OLD: usize = 2;

impl PrekeySecrets {
    fn next_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    /// Makes a new signed X25519 prekey and a new last-resort ML-KEM prekey.
    pub fn rotate(&mut self, identity: &Identity) -> (SignedPrekey, PqPrekey) {
        let id = self.next_id();
        let key = DhKey::generate();
        let public = key.public();
        let sig = identity.sign.sign(DOMAIN_SIGNED_PREKEY, &SignedPrekey::signed_bytes(id, &public));
        self.signed.push((id, key));
        if self.signed.len() > KEEP_OLD + 1 {
            self.signed.remove(0);
        }
        let spk = SignedPrekey { id, public, sig };

        let pq = self.make_pq(identity, true);
        (spk, pq)
    }

    fn make_pq(&mut self, identity: &Identity, last_resort: bool) -> PqPrekey {
        let id = self.next_id();
        let key = KemKey::generate();
        let public = key.public().to_vec();
        let sig = identity.sign.sign(DOMAIN_PQ_PREKEY, &PqPrekey::signed_bytes(id, last_resort, &public));
        if last_resort {
            self.pq_last_resort.push((id, key));
            if self.pq_last_resort.len() > KEEP_OLD + 1 {
                self.pq_last_resort.remove(0);
            }
        } else {
            self.pq_one_time.insert(id, key);
        }
        PqPrekey { id, last_resort, public, sig }
    }

    /// Makes `n` one-time keys of each kind.
    pub fn generate_one_time(&mut self, identity: &Identity, n: usize) -> (Vec<OneTimePrekey>, Vec<PqPrekey>) {
        let mut ot = Vec::with_capacity(n);
        for _ in 0..n {
            let id = self.next_id();
            let key = DhKey::generate();
            ot.push(OneTimePrekey { id, public: key.public() });
            self.one_time.insert(id, key);
        }
        let pq = (0..n).map(|_| self.make_pq(identity, false)).collect();
        (ot, pq)
    }

    pub fn has_signed(&self) -> bool {
        !self.signed.is_empty()
    }

    pub(crate) fn signed(&self, id: u32) -> Option<&DhKey> {
        self.signed.iter().find(|(i, _)| *i == id).map(|(_, k)| k)
    }

    pub(crate) fn pq(&self, id: u32) -> Option<&KemKey> {
        self.pq_one_time.get(&id).or_else(|| self.pq_last_resort.iter().find(|(i, _)| *i == id).map(|(_, k)| k))
    }

    pub(crate) fn one_time(&self, id: u32) -> Option<&DhKey> {
        self.one_time.get(&id)
    }

    /// Deletes one-time keys after a session used them. Last-resort and
    /// signed keys are left alone.
    pub(crate) fn consume(&mut self, one_time: Option<u32>, pq: u32) {
        if let Some(id) = one_time {
            self.one_time.remove(&id);
        }
        self.pq_one_time.remove(&pq);
    }

    pub fn one_time_left(&self) -> (usize, usize) {
        (self.one_time.len(), self.pq_one_time.len())
    }
}

impl Encode for PrekeySecrets {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.next_id)
            .list(&self.signed, |w, (id, k)| {
                w.u32(*id).fixed(&k.secret_bytes());
            })
            .list(&self.pq_last_resort, |w, (id, k)| {
                w.u32(*id).fixed(&k.seed());
            });
        let ot: Vec<_> = self.one_time.iter().collect();
        w.list(&ot, |w, (id, k)| {
            w.u32(**id).fixed(&k.secret_bytes());
        });
        let pq: Vec<_> = self.pq_one_time.iter().collect();
        w.list(&pq, |w, (id, k)| {
            w.u32(**id).fixed(&k.seed());
        });
    }
}

impl Decode for PrekeySecrets {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        const MAX: usize = 100_000;
        let next_id = r.u32()?;
        let signed = r.list(MAX, |r| Ok((r.u32()?, DhKey::from_secret(r.array()?))))?;
        let pq_last_resort = r.list(MAX, |r| Ok((r.u32()?, KemKey::from_seed(r.array()?))))?;
        let one_time = r.list(MAX, |r| Ok((r.u32()?, DhKey::from_secret(r.array()?))))?.into_iter().collect();
        let pq_one_time = r.list(MAX, |r| Ok((r.u32()?, KemKey::from_seed(r.array()?))))?.into_iter().collect();
        Ok(Self { next_id, signed, pq_last_resort, one_time, pq_one_time })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_round_trip_keeps_id() {
        let a = Identity::generate();
        let b = Identity::from_bytes(&a.to_bytes()).unwrap();
        assert_eq!(a.user_id(), b.user_id());
        let p = PublicIdentity::from_bytes(&a.public().to_bytes()).unwrap();
        assert_eq!(&p, a.public());
    }

    #[test]
    fn prekeys_verify_and_survive_encoding() {
        let id = Identity::generate();
        let mut s = PrekeySecrets::default();
        let (spk, pq) = s.rotate(&id);
        let (ot, pqot) = s.generate_one_time(&id, 3);
        spk.verify(id.public()).unwrap();
        pq.verify(id.public()).unwrap();
        for k in &pqot {
            k.verify(id.public()).unwrap();
        }
        assert_eq!(SignedPrekey::from_bytes(&spk.to_bytes()).unwrap(), spk);
        assert_eq!(PqPrekey::from_bytes(&pq.to_bytes()).unwrap(), pq);
        assert_eq!(OneTimePrekey::from_bytes(&ot[0].to_bytes()).unwrap(), ot[0]);

        let other = Identity::generate();
        assert!(spk.verify(other.public()).is_err());

        let s2 = PrekeySecrets::from_bytes(&s.to_bytes()).unwrap();
        assert_eq!(s2.one_time_left(), (3, 3));
        assert_eq!(s2.signed(spk.id).unwrap().public(), spk.public);
    }

    #[test]
    fn flipping_last_resort_breaks_the_signature() {
        let id = Identity::generate();
        let mut s = PrekeySecrets::default();
        let (_, mut pq) = s.rotate(&id);
        pq.last_resort = false;
        assert!(pq.verify(id.public()).is_err());
    }
}
