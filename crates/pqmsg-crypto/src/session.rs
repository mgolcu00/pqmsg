//! An end-to-end session with one peer: PQXDH to start, the ratchet after.

use pqmsg_proto::{Decode, DecodeError, Encode, Reader, Writer, codec};

use crate::Error;
use crate::keys::{Identity, PrekeySecrets, PublicIdentity, VerifiedBundle};
use crate::pqxdh::{self, InitHeader};
use crate::primitives::{DhPublic, sha256};
use crate::ratchet::{Message, Ratchet};

/// Version 2: P-384, ML-KEM-1024 and HQC-256 (pqmsg 0.2).
const ENVELOPE_VERSION: u8 = 2;

/// What travels end to end, inside the server's opaque `body`.
// Envelopes are short-lived (built, encoded, sent), so the size gap between
// the variants does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    /// A ratchet message preceded by the PQXDH header. The initiator sends
    /// this until it hears back, so the session can start from any of them.
    Init {
        header: InitHeader,
        message: Message,
    },
    Message(Message),
}

impl Encode for Envelope {
    fn encode(&self, w: &mut Writer) {
        w.u8(ENVELOPE_VERSION);
        match self {
            Self::Init { header, message } => {
                w.u8(1).put(header).put(message);
            }
            Self::Message(m) => {
                w.u8(2).put(m);
            }
        }
    }
}

impl Decode for Envelope {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        if r.u8()? != ENVELOPE_VERSION {
            return Err(DecodeError::Invalid("envelope version"));
        }
        Ok(match r.u8()? {
            1 => Self::Init { header: r.get()?, message: r.get()? },
            2 => Self::Message(r.get()?),
            t => return Err(DecodeError::UnknownTag(t as u64)),
        })
    }
}

impl Envelope {
    pub fn message(&self) -> &Message {
        match self {
            Self::Init { message, .. } | Self::Message(message) => message,
        }
    }
}

/// One end-to-end session.
#[derive(Clone)]
pub struct Session {
    peer: PublicIdentity,
    ad: Vec<u8>,
    ratchet: Ratchet,
    /// Our PQXDH header, attached to every message until the peer answers.
    pending_init: Option<InitHeader>,
    /// The ephemeral key of the PQXDH run that made this session.
    init_ephemeral: DhPublic,
}

impl Session {
    /// Starts a session with the owner of a verified bundle.
    pub fn initiate(me: &Identity, bundle: &VerifiedBundle) -> Result<Self, Error> {
        let init = pqxdh::initiate(me, bundle)?;
        Ok(Self {
            peer: bundle.identity.clone(),
            ad: init.ad,
            ratchet: Ratchet::initiator(init.sk, init.their_ratchet_key)?,
            init_ephemeral: init.header.ephemeral,
            pending_init: Some(init.header),
        })
    }

    /// Accepts a session from an `Init` envelope and decrypts its message.
    /// One-time prekeys are deleted only if decryption succeeds.
    pub fn respond(
        me: &Identity,
        prekeys: &mut PrekeySecrets,
        header: &InitHeader,
        message: &Message,
    ) -> Result<(Self, Vec<u8>), Error> {
        let r = pqxdh::respond(me, prekeys, header)?;
        let mut session = Self {
            peer: header.identity.clone(),
            ad: r.ad,
            ratchet: Ratchet::responder(r.sk, r.ratchet_key),
            pending_init: None,
            init_ephemeral: header.ephemeral,
        };
        let pt = session.ratchet.decrypt(&session.ad, message)?;
        prekeys.consume(r.consume.0, r.consume.1);
        Ok((session, pt))
    }

    pub fn peer(&self) -> &PublicIdentity {
        &self.peer
    }

    /// True if this envelope belongs to the PQXDH run that made this session.
    pub fn started_by(&self, header: &InitHeader) -> bool {
        self.init_ephemeral == header.ephemeral
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Envelope, Error> {
        let message = self.ratchet.encrypt(&self.ad, plaintext)?;
        Ok(match &self.pending_init {
            Some(header) => Envelope::Init { header: header.clone(), message },
            None => Envelope::Message(message),
        })
    }

    pub fn decrypt(&mut self, message: &Message) -> Result<Vec<u8>, Error> {
        let pt = self.ratchet.decrypt(&self.ad, message)?;
        // The peer has answered, so they have the session.
        self.pending_init = None;
        Ok(pt)
    }
}

impl Encode for Session {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.peer)
            .bytes(&self.ad)
            .put(&self.ratchet)
            .opt(self.pending_init.as_ref(), |w, h| {
                w.put(h);
            })
            .fixed(&self.init_ephemeral);
    }
}

impl Decode for Session {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self {
            peer: r.get()?,
            ad: r.bytes_max(64)?.to_vec(),
            ratchet: r.get()?,
            pending_init: r.opt(Reader::get)?,
            init_ephemeral: r.array()?,
        })
    }
}

/// A number both users can compare out of band to confirm they talk to
/// each other with no one in between: 60 digits in 12 groups.
pub fn safety_number(a: &PublicIdentity, b: &PublicIdentity) -> String {
    let (fa, fb) = (a.fingerprint(), b.fingerprint());
    let (lo, hi) = if fa <= fb { (fa, fb) } else { (fb, fa) };
    let mut h = sha256(&[b"pqmsg/v2/safety-number", &lo, &hi]);
    let mut groups = Vec::with_capacity(12);
    for i in 0..12 {
        if i == 6 {
            h = sha256(&[&h]);
        }
        let j = (i % 6) * 5;
        let v = h[j..j + 5].iter().fold(0u64, |acc, b| (acc << 8) | *b as u64);
        groups.push(format!("{:05}", v % 100_000));
    }
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqmsg_proto::wire::Bundle;

    fn bundle(id: &Identity, keys: &mut PrekeySecrets) -> VerifiedBundle {
        let (spk, pq) = keys.rotate(id);
        let (ot, pqot) = keys.generate_one_time(id, 2);
        VerifiedBundle::verify(&Bundle {
            user: id.user_id(),
            handle: None,
            identity: id.public().to_bytes(),
            signed_prekey: spk.to_bytes(),
            pq_prekey: pq.to_bytes(),
            one_time: Some(ot[0].to_bytes()),
            pq_one_time: Some(pqot[0].to_bytes()),
        })
        .unwrap()
    }

    fn wire(e: &Envelope) -> Envelope {
        Envelope::from_bytes(&e.to_bytes()).unwrap()
    }

    #[test]
    fn conversation() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mut bob_keys = PrekeySecrets::default();
        let b = bundle(&bob, &mut bob_keys);

        let mut a_sess = Session::initiate(&alice, &b).unwrap();
        let e1 = wire(&a_sess.encrypt(b"hi bob").unwrap());
        let e2 = wire(&a_sess.encrypt(b"you there?").unwrap());
        assert!(matches!(e2, Envelope::Init { .. }));

        let Envelope::Init { header, message } = &e1 else { panic!() };
        assert_eq!(bob_keys.one_time_left(), (2, 2));
        let (mut b_sess, pt) = Session::respond(&bob, &mut bob_keys, header, message).unwrap();
        assert_eq!(pt, b"hi bob");
        assert_eq!(bob_keys.one_time_left(), (1, 1), "one-time keys are used up");

        // The second Init envelope belongs to the same session.
        let Envelope::Init { header: h2, message: m2 } = &e2 else { panic!() };
        assert!(b_sess.started_by(h2));
        assert_eq!(b_sess.decrypt(m2).unwrap(), b"you there?");

        let r = wire(&b_sess.encrypt(b"yes").unwrap());
        assert!(matches!(r, Envelope::Message(_)));
        assert_eq!(a_sess.decrypt(r.message()).unwrap(), b"yes");

        let e3 = a_sess.encrypt(b"great").unwrap();
        assert!(matches!(e3, Envelope::Message(_)), "Init header stops once the peer answered");

        let mut b_sess = Session::from_bytes(&b_sess.to_bytes()).unwrap();
        assert_eq!(b_sess.decrypt(e3.message()).unwrap(), b"great");
        assert_eq!(safety_number(alice.public(), bob.public()), safety_number(bob.public(), alice.public()));
    }

    #[test]
    fn failed_first_message_keeps_one_time_keys() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mut bob_keys = PrekeySecrets::default();
        let b = bundle(&bob, &mut bob_keys);
        let mut a_sess = Session::initiate(&alice, &b).unwrap();
        let Envelope::Init { header, mut message } = a_sess.encrypt(b"x").unwrap() else { panic!() };
        message.ciphertext[0] ^= 1;
        assert!(Session::respond(&bob, &mut bob_keys, &header, &message).is_err());
        assert_eq!(bob_keys.one_time_left(), (2, 2));
    }

    #[test]
    fn safety_number_shape() {
        let n = safety_number(Identity::generate().public(), Identity::generate().public());
        assert_eq!(n.split(' ').count(), 12);
        assert!(n.split(' ').all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit())));
    }
}
