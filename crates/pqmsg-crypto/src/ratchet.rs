//! A Double Ratchet with an ML-KEM-1024 step in every turn.
//!
//! The classic Double Ratchet (Signal) mixes a fresh Diffie-Hellman
//! agreement into the root key each time the conversation changes
//! direction. Here the agreement is P-384, and each turn also encapsulates a
//! fresh ML-KEM-1024 secret to the peer's current KEM key; the root key
//! takes both:
//!
//! ```text
//! RK', CK = HKDF(salt = RK, ikm = DH(our_new, their_current) || ML-KEM shared secret)
//! ```
//!
//! So healing after a key compromise does not depend on one kind of
//! mathematics: an attacker would need to break both to follow the
//! conversation forward. The HQC secret from PQXDH sits at the root of the
//! chain, so every key derived from it inherits it.
//!
//! Every message carries the sender's current ML-KEM public key (1568 bytes)
//! and, from the second turn on, the ciphertext for this turn (1568 bytes),
//! so any single message can start a new receiving chain.

use std::collections::VecDeque;

use pqmsg_proto::{Decode, Encode, Reader, Writer, codec};

use crate::Error;
use crate::keys::dh_from_secret;
use crate::primitives::{
    DH_SS_LEN, DhKey, DhPublic, KemKey, MLKEM_CT_LEN, MLKEM_PK_LEN, hkdf, hmac_sha256, kem_encapsulate, open, seal,
};

/// Most message keys one chain may skip at a time.
pub const MAX_SKIP: u32 = 1000;
/// Most skipped message keys kept per session.
pub const MAX_STORED_SKIPPED: usize = 2000;

const ROOT_INFO: &[u8] = b"pqmsg/v2/ratchet/root";
const MESSAGE_INFO: &[u8] = b"pqmsg/v2/ratchet/message";

/// The cleartext header of a ratchet message. It is authenticated as
/// associated data, not encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Sender's current P-384 ratchet key.
    pub dh: DhPublic,
    /// Sender's current ML-KEM-1024 public key; the reply encapsulates to it.
    pub kem_pk: Vec<u8>,
    /// ML-KEM ciphertext to the receiver's last KEM key, if this chain has one.
    pub kem_ct: Option<Vec<u8>>,
    /// Length of the sender's previous sending chain.
    pub pn: u32,
    /// Index of this message in its chain.
    pub n: u32,
}

impl Encode for Header {
    fn encode(&self, w: &mut Writer) {
        w.fixed(&self.dh)
            .bytes(&self.kem_pk)
            .opt(self.kem_ct.as_ref(), |w, ct| {
                w.bytes(ct);
            })
            .u32(self.pn)
            .u32(self.n);
    }
}

impl Decode for Header {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self {
            dh: r.array()?,
            kem_pk: r.bytes_exact(MLKEM_PK_LEN)?.to_vec(),
            kem_ct: r.opt(|r| r.bytes_exact(MLKEM_CT_LEN).map(<[u8]>::to_vec))?,
            pn: r.u32()?,
            n: r.u32()?,
        })
    }
}

/// A header and its ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub ciphertext: Vec<u8>,
}

impl Encode for Message {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.header).bytes(&self.ciphertext);
    }
}

impl Decode for Message {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self { header: r.get()?, ciphertext: r.bytes()?.to_vec() })
    }
}

#[derive(Clone)]
struct Skipped {
    dh: DhPublic,
    n: u32,
    mk: [u8; 32],
}

/// The state of one side of a conversation.
#[derive(Clone)]
pub struct Ratchet {
    rk: [u8; 32],
    dhs: DhKey,
    kems: Option<KemKey>,
    dhr: Option<DhPublic>,
    /// The ciphertext for our current sending chain, sent in every header.
    send_ct: Option<Vec<u8>>,
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: VecDeque<Skipped>,
}

fn kdf_rk(rk: &[u8; 32], dh: &[u8; DH_SS_LEN], kem_ss: Option<&[u8; 32]>) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Vec::with_capacity(DH_SS_LEN + 33);
    ikm.extend_from_slice(dh);
    match kem_ss {
        Some(ss) => {
            ikm.push(1);
            ikm.extend_from_slice(ss);
        }
        None => ikm.push(0),
    }
    let out: [u8; 64] = hkdf(rk, &ikm, ROOT_INFO);
    let (a, b) = out.split_at(32);
    (a.try_into().expect("32 bytes"), b.try_into().expect("32 bytes"))
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (hmac_sha256(ck, &[2]), hmac_sha256(ck, &[1]))
}

fn message_keys(mk: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let out: [u8; 44] = hkdf(&[0u8; 32], mk, MESSAGE_INFO);
    (out[..32].try_into().expect("32 bytes"), out[32..].try_into().expect("12 bytes"))
}

fn aad(ad: &[u8], header: &Header) -> Vec<u8> {
    let mut v = ad.to_vec();
    v.extend_from_slice(&header.to_bytes());
    v
}

impl Ratchet {
    /// The initiator's state after PQXDH. `their_spk` is the responder's
    /// signed prekey, which serves as their first ratchet key.
    pub fn initiator(sk: [u8; 32], their_spk: DhPublic) -> Result<Self, Error> {
        let dhs = DhKey::generate();
        let (rk, cks) = kdf_rk(&sk, &dhs.dh(&their_spk)?, None);
        Ok(Self {
            rk,
            dhs,
            kems: Some(KemKey::generate()),
            dhr: Some(their_spk),
            send_ct: None,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: VecDeque::new(),
        })
    }

    /// The responder's state after PQXDH, before the first message is read.
    pub fn responder(sk: [u8; 32], spk: DhKey) -> Self {
        Self {
            rk: sk,
            dhs: spk,
            kems: None,
            dhr: None,
            send_ct: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: VecDeque::new(),
        }
    }

    pub fn can_send(&self) -> bool {
        self.cks.is_some() && self.kems.is_some()
    }

    /// Encrypts one message. `ad` binds the two identities.
    pub fn encrypt(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Message, Error> {
        let (Some(cks), Some(kems)) = (self.cks, self.kems.as_ref()) else {
            return Err(Error::Protocol("cannot send before the first message arrives"));
        };
        let (next, mk) = kdf_ck(&cks);
        let header = Header {
            dh: self.dhs.public(),
            kem_pk: kems.public().to_vec(),
            kem_ct: self.send_ct.clone(),
            pn: self.pn,
            n: self.ns,
        };
        let (key, nonce) = message_keys(&mk);
        let ciphertext = seal(&key, &nonce, &aad(ad, &header), plaintext);
        self.cks = Some(next);
        self.ns = self.ns.checked_add(1).ok_or(Error::Protocol("chain too long"))?;
        Ok(Message { header, ciphertext })
    }

    /// Decrypts one message. The state only changes if decryption succeeds.
    pub fn decrypt(&mut self, ad: &[u8], msg: &Message) -> Result<Vec<u8>, Error> {
        let mut next = self.clone();
        let pt = next.decrypt_inner(ad, msg)?;
        *self = next;
        Ok(pt)
    }

    fn decrypt_inner(&mut self, ad: &[u8], msg: &Message) -> Result<Vec<u8>, Error> {
        let h = &msg.header;
        let aad = aad(ad, h);

        if let Some(i) = self.skipped.iter().position(|s| s.dh == h.dh && s.n == h.n) {
            let s = self.skipped.remove(i).expect("index is valid");
            let (key, nonce) = message_keys(&s.mk);
            return open(&key, &nonce, &aad, &msg.ciphertext);
        }

        if self.dhr != Some(h.dh) {
            self.skip_until(h.pn)?;
            self.turn(h)?;
        } else if h.n < self.nr {
            return Err(Error::Replay);
        }

        self.skip_until(h.n)?;
        let ckr = self.ckr.ok_or(Error::Protocol("no receiving chain"))?;
        let (next, mk) = kdf_ck(&ckr);
        self.ckr = Some(next);
        self.nr += 1;
        let (key, nonce) = message_keys(&mk);
        open(&key, &nonce, &aad, &msg.ciphertext)
    }

    fn skip_until(&mut self, until: u32) -> Result<(), Error> {
        let (Some(mut ck), Some(dh)) = (self.ckr, self.dhr) else {
            return Ok(());
        };
        if until > self.nr.saturating_add(MAX_SKIP) {
            return Err(Error::TooManySkipped);
        }
        while self.nr < until {
            let (next, mk) = kdf_ck(&ck);
            self.skipped.push_back(Skipped { dh, n: self.nr, mk });
            if self.skipped.len() > MAX_STORED_SKIPPED {
                self.skipped.pop_front();
            }
            ck = next;
            self.nr += 1;
        }
        self.ckr = Some(ck);
        Ok(())
    }

    /// The peer changed direction: derive a receiving chain from their new
    /// keys, then a sending chain from fresh keys of ours.
    fn turn(&mut self, h: &Header) -> Result<(), Error> {
        // What the peer encapsulated to our current KEM key, if anything.
        let recv_ss = match (&h.kem_ct, &self.kems) {
            (Some(ct), Some(k)) => Some(k.decapsulate(ct)?),
            (None, _) => None,
            (Some(_), None) => return Err(Error::Protocol("KEM ciphertext without a KEM key")),
        };
        // If we hold a KEM key, the peer has seen it in our messages and must
        // have encapsulated to it. A turn without a ciphertext would quietly
        // drop the post-quantum step, so it is refused.
        if recv_ss.is_none() && self.kems.is_some() {
            return Err(Error::Protocol("missing ML-KEM ciphertext"));
        }

        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(h.dh);
        let (rk, ckr) = kdf_rk(&self.rk, &self.dhs.dh(&h.dh)?, recv_ss.as_ref());
        self.rk = rk;
        self.ckr = Some(ckr);

        self.dhs = DhKey::generate();
        self.kems = Some(KemKey::generate());
        let (ct, send_ss) = kem_encapsulate(&h.kem_pk)?;
        self.send_ct = Some(ct);
        let (rk, cks) = kdf_rk(&self.rk, &self.dhs.dh(&h.dh)?, Some(&send_ss));
        self.rk = rk;
        self.cks = Some(cks);
        Ok(())
    }
}

impl Encode for Ratchet {
    fn encode(&self, w: &mut Writer) {
        w.fixed(&self.rk)
            .fixed(&self.dhs.secret_bytes())
            .opt(self.kems.as_ref(), |w, k| {
                w.fixed(&k.seed());
            })
            .opt(self.dhr.as_ref(), |w, k| {
                w.fixed(k);
            })
            .opt(self.send_ct.as_ref(), |w, ct| {
                w.bytes(ct);
            })
            .opt(self.cks.as_ref(), |w, k| {
                w.fixed(k);
            })
            .opt(self.ckr.as_ref(), |w, k| {
                w.fixed(k);
            })
            .u32(self.ns)
            .u32(self.nr)
            .u32(self.pn);
        let skipped: Vec<_> = self.skipped.iter().collect();
        w.list(&skipped, |w, s| {
            w.fixed(&s.dh).u32(s.n).fixed(&s.mk);
        });
    }
}

impl Decode for Ratchet {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self {
            rk: r.array()?,
            dhs: dh_from_secret(r)?,
            kems: r.opt(|r| r.array().map(KemKey::from_seed))?,
            dhr: r.opt(Reader::array)?,
            send_ct: r.opt(|r| r.bytes_exact(MLKEM_CT_LEN).map(<[u8]>::to_vec))?,
            cks: r.opt(Reader::array)?,
            ckr: r.opt(Reader::array)?,
            ns: r.u32()?,
            nr: r.u32()?,
            pn: r.u32()?,
            skipped: r
                .list(MAX_STORED_SKIPPED, |r| Ok(Skipped { dh: r.array()?, n: r.u32()?, mk: r.array()? }))?
                .into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AD: &[u8] = b"test-ad";

    fn pair() -> (Ratchet, Ratchet) {
        let sk = [7u8; 32];
        let spk = DhKey::generate();
        (Ratchet::initiator(sk, spk.public()).unwrap(), Ratchet::responder(sk, spk))
    }

    fn rt(m: &Message) -> Message {
        Message::from_bytes(&m.to_bytes()).unwrap()
    }

    #[test]
    fn ping_pong() {
        let (mut a, mut b) = pair();
        for round in 0..5 {
            for i in 0..3 {
                let msg = format!("a->b {round} {i}");
                let m = a.encrypt(AD, msg.as_bytes()).unwrap();
                assert_eq!(b.decrypt(AD, &rt(&m)).unwrap(), msg.as_bytes());
            }
            let m = b.encrypt(AD, b"b->a").unwrap();
            assert!(m.header.kem_ct.is_some(), "every reply turn carries an ML-KEM ciphertext");
            assert_eq!(a.decrypt(AD, &rt(&m)).unwrap(), b"b->a");
        }
    }

    #[test]
    fn responder_cannot_send_first() {
        let (_, mut b) = pair();
        assert!(b.encrypt(AD, b"x").is_err());
    }

    #[test]
    fn out_of_order_and_across_turns() {
        let (mut a, mut b) = pair();
        let m1 = a.encrypt(AD, b"1").unwrap();
        let m2 = a.encrypt(AD, b"2").unwrap();
        let m3 = a.encrypt(AD, b"3").unwrap();
        assert_eq!(b.decrypt(AD, &m3).unwrap(), b"3");
        assert_eq!(b.decrypt(AD, &m1).unwrap(), b"1");
        let r = b.encrypt(AD, b"r").unwrap();
        assert_eq!(a.decrypt(AD, &r).unwrap(), b"r");
        let m4 = a.encrypt(AD, b"4").unwrap();
        assert_eq!(b.decrypt(AD, &m4).unwrap(), b"4");
        // m2 is from an older chain and still opens from the skipped keys.
        assert_eq!(b.decrypt(AD, &m2).unwrap(), b"2");
    }

    #[test]
    fn replay_is_rejected_and_state_survives() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(AD, b"once").unwrap();
        b.decrypt(AD, &m).unwrap();
        assert!(b.decrypt(AD, &m).is_err());
        let m2 = a.encrypt(AD, b"twice").unwrap();
        assert_eq!(b.decrypt(AD, &m2).unwrap(), b"twice");
    }

    #[test]
    fn tampering_is_detected_without_breaking_the_session() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(AD, b"hello").unwrap();

        let mut bad = m.clone();
        bad.ciphertext[0] ^= 1;
        assert_eq!(b.decrypt(AD, &bad), Err(Error::Decrypt));

        let mut bad_header = m.clone();
        bad_header.header.n += 1;
        assert!(b.decrypt(AD, &bad_header).is_err());

        assert!(b.decrypt(b"other-ad", &m).is_err());
        assert_eq!(b.decrypt(AD, &m).unwrap(), b"hello");
    }

    #[test]
    fn dropping_the_kem_ciphertext_is_refused() {
        let (mut a, mut b) = pair();
        b.decrypt(AD, &a.encrypt(AD, b"1").unwrap()).unwrap();
        a.decrypt(AD, &b.encrypt(AD, b"2").unwrap()).unwrap();
        let mut m = a.encrypt(AD, b"3").unwrap();
        m.header.kem_ct = None;
        assert!(b.decrypt(AD, &m).is_err());
    }

    #[test]
    fn too_many_skipped() {
        let (mut a, mut b) = pair();
        let mut last = None;
        for _ in 0..=MAX_SKIP + 1 {
            last = Some(a.encrypt(AD, b"x").unwrap());
        }
        assert_eq!(b.decrypt(AD, &last.unwrap()), Err(Error::TooManySkipped));
    }

    #[test]
    fn state_survives_encoding() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(AD, b"1").unwrap();
        b.decrypt(AD, &m).unwrap();
        let mut b = Ratchet::from_bytes(&b.to_bytes()).unwrap();
        let r = b.encrypt(AD, b"2").unwrap();
        let mut a = Ratchet::from_bytes(&a.to_bytes()).unwrap();
        assert_eq!(a.decrypt(AD, &r).unwrap(), b"2");
    }
}
