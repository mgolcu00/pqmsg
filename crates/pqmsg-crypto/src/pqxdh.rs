//! PQXDH: the post-quantum extended triple Diffie-Hellman handshake.
//!
//! This follows the shape of Signal's PQXDH (revision 3), with a third
//! kind of mathematics added. The initiator combines three or four P-384
//! agreements, one ML-KEM-1024 encapsulation and one HQC-256 encapsulation
//! into a single session key:
//!
//! ```text
//! DH1 = DH(IK_A, SPK_B)      initiator identity  x responder signed prekey
//! DH2 = DH(EK_A, IK_B)       initiator ephemeral x responder identity
//! DH3 = DH(EK_A, SPK_B)      initiator ephemeral x responder signed prekey
//! DH4 = DH(EK_A, OPK_B)      initiator ephemeral x responder one-time prekey (if any)
//! (CT1, SS1) = ML-KEM-1024.Encaps(PQPK_B)   one-time PQ prekey, or the last-resort one
//! (CT2, SS2) = HQC-256.Encaps(HQCPK_B)      the HQC key signed with SPK_B
//! SK = HKDF(0xFF*48 || DH1 || DH2 || DH3 || DH4 || SS1 || SS2)
//! ```
//!
//! SK is secret as long as any one of the three holds: elliptic curves
//! (DH1..DH4), structured lattices (SS1) or quasi-cyclic codes (SS2). An
//! attacker who records the traffic and later breaks two of them, with a
//! quantum computer or with new mathematics, still cannot compute SK.

use pqmsg_proto::{Decode, Encode, Reader, Writer, codec};

use crate::Error;
use crate::keys::{Identity, PrekeySecrets, PublicIdentity, VerifiedBundle};
use crate::primitives::{DH_SS_LEN, DhKey, DhPublic, HQC_CT_LEN, MLKEM_CT_LEN, hkdf, hqc_encapsulate, kem_encapsulate};

const INFO: &[u8] = b"pqmsg/v2/pqxdh P-384 ML-KEM-1024 HQC-256 HKDF-SHA-256";

/// What the initiator sends in front of its first messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitHeader {
    pub identity: PublicIdentity,
    pub ephemeral: DhPublic,
    pub signed_prekey_id: u32,
    pub pq_prekey_id: u32,
    pub one_time_id: Option<u32>,
    pub kem_ct: Vec<u8>,
    pub hqc_ct: Vec<u8>,
}

impl Encode for InitHeader {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.identity)
            .fixed(&self.ephemeral)
            .u32(self.signed_prekey_id)
            .u32(self.pq_prekey_id)
            .opt(self.one_time_id.as_ref(), |w, id| {
                w.u32(*id);
            })
            .bytes(&self.kem_ct)
            .bytes(&self.hqc_ct);
    }
}

impl Decode for InitHeader {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self {
            identity: r.get()?,
            ephemeral: r.array()?,
            signed_prekey_id: r.u32()?,
            pq_prekey_id: r.u32()?,
            one_time_id: r.opt(Reader::u32)?,
            kem_ct: r.bytes_exact(MLKEM_CT_LEN)?.to_vec(),
            hqc_ct: r.bytes_exact(HQC_CT_LEN)?.to_vec(),
        })
    }
}

/// The initiator's result: the header to send, the shared key, the
/// associated data that binds both identities, and the responder's signed
/// prekey (the first ratchet key).
pub struct Initiated {
    pub header: InitHeader,
    pub sk: [u8; 32],
    pub ad: Vec<u8>,
    pub their_ratchet_key: DhPublic,
}

/// The responder's result. The one-time keys named in `consume` should be
/// deleted once the first message decrypts.
pub struct Responded {
    pub sk: [u8; 32],
    pub ad: Vec<u8>,
    pub ratchet_key: DhKey,
    pub consume: (Option<u32>, u32),
}

/// Associated data: both identity fingerprints, initiator first.
fn associated_data(initiator: &PublicIdentity, responder: &PublicIdentity) -> Vec<u8> {
    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(&initiator.fingerprint());
    ad.extend_from_slice(&responder.fingerprint());
    ad
}

fn derive(dhs: &[[u8; DH_SS_LEN]], kem_ss: &[u8; 32], hqc_ss: &[u8; 32]) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(DH_SS_LEN * (dhs.len() + 1) + 64);
    ikm.extend_from_slice(&[0xFF; DH_SS_LEN]);
    for dh in dhs {
        ikm.extend_from_slice(dh);
    }
    ikm.extend_from_slice(kem_ss);
    ikm.extend_from_slice(hqc_ss);
    hkdf(&[0u8; 32], &ikm, INFO)
}

/// Starts a session with the owner of `bundle`. The bundle must already be
/// verified ([`VerifiedBundle::verify`]).
pub fn initiate(me: &Identity, bundle: &VerifiedBundle) -> Result<Initiated, Error> {
    let ek = DhKey::generate();
    let spk = &bundle.signed_prekey.public;

    let mut dhs = vec![me.dh.dh(spk)?, ek.dh(&bundle.identity.dh)?, ek.dh(spk)?];
    if let Some(opk) = &bundle.one_time {
        dhs.push(ek.dh(&opk.public)?);
    }

    let pq = bundle.pq_one_time.as_ref().unwrap_or(&bundle.pq_prekey);
    let (kem_ct, kem_ss) = kem_encapsulate(&pq.public)?;
    let (hqc_ct, hqc_ss) = hqc_encapsulate(&bundle.signed_prekey.hqc)?;

    Ok(Initiated {
        sk: derive(&dhs, &kem_ss, &hqc_ss),
        ad: associated_data(me.public(), &bundle.identity),
        their_ratchet_key: *spk,
        header: InitHeader {
            identity: me.public().clone(),
            ephemeral: ek.public(),
            signed_prekey_id: bundle.signed_prekey.id,
            pq_prekey_id: pq.id,
            one_time_id: bundle.one_time.as_ref().map(|k| k.id),
            kem_ct,
            hqc_ct,
        },
    })
}

/// Computes the responder's side of the handshake. Nothing is deleted here:
/// the caller consumes the one-time keys after the first message decrypts.
pub fn respond(me: &Identity, prekeys: &PrekeySecrets, header: &InitHeader) -> Result<Responded, Error> {
    let (spk, hqc) = prekeys.signed(header.signed_prekey_id).ok_or(Error::UnknownPrekey)?;
    let pq = prekeys.pq(header.pq_prekey_id).ok_or(Error::UnknownPrekey)?;

    let mut dhs = vec![spk.dh(&header.identity.dh)?, me.dh.dh(&header.ephemeral)?, spk.dh(&header.ephemeral)?];
    if let Some(id) = header.one_time_id {
        let opk = prekeys.one_time(id).ok_or(Error::UnknownPrekey)?;
        dhs.push(opk.dh(&header.ephemeral)?);
    }
    let kem_ss = pq.decapsulate(&header.kem_ct)?;
    let hqc_ss = hqc.decapsulate(&header.hqc_ct)?;

    Ok(Responded {
        sk: derive(&dhs, &kem_ss, &hqc_ss),
        ad: associated_data(&header.identity, me.public()),
        ratchet_key: spk.clone(),
        consume: (header.one_time_id, header.pq_prekey_id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqmsg_proto::wire::Bundle;

    pub(crate) fn bundle_for(id: &Identity, prekeys: &mut PrekeySecrets, with_one_time: bool) -> VerifiedBundle {
        let (spk, pq) = prekeys.rotate(id);
        let (ot, pqot) = prekeys.generate_one_time(id, 1);
        let wire = Bundle {
            user: id.user_id(),
            handle: None,
            identity: id.public().to_bytes(),
            signed_prekey: spk.to_bytes(),
            pq_prekey: pq.to_bytes(),
            one_time: with_one_time.then(|| ot[0].to_bytes()),
            pq_one_time: with_one_time.then(|| pqot[0].to_bytes()),
        };
        VerifiedBundle::verify(&wire).unwrap()
    }

    #[test]
    fn both_sides_agree() {
        for with_one_time in [true, false] {
            let alice = Identity::generate();
            let bob = Identity::generate();
            let mut bob_keys = PrekeySecrets::default();
            let bundle = bundle_for(&bob, &mut bob_keys, with_one_time);

            let a = initiate(&alice, &bundle).unwrap();
            let header = InitHeader::from_bytes(&a.header.to_bytes()).unwrap();
            let b = respond(&bob, &bob_keys, &header).unwrap();
            assert_eq!(a.sk, b.sk);
            assert_eq!(a.ad, b.ad);
            assert_eq!(a.their_ratchet_key, b.ratchet_key.public());
        }
    }

    #[test]
    fn tampered_kem_ciphertexts_change_the_key() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mut bob_keys = PrekeySecrets::default();
        let bundle = bundle_for(&bob, &mut bob_keys, true);
        let a = initiate(&alice, &bundle).unwrap();

        let mut h = a.header.clone();
        h.kem_ct[0] ^= 0x80;
        assert_ne!(a.sk, respond(&bob, &bob_keys, &h).unwrap().sk);

        let mut h = a.header.clone();
        h.hqc_ct[0] ^= 0x80;
        assert_ne!(a.sk, respond(&bob, &bob_keys, &h).unwrap().sk);

        assert_eq!(a.sk, respond(&bob, &bob_keys, &a.header).unwrap().sk);
    }

    #[test]
    fn a_swapped_hqc_key_breaks_the_signed_prekey() {
        let bob = Identity::generate();
        let mut keys = PrekeySecrets::default();
        let (mut spk, _) = keys.rotate(&bob);
        spk.verify(bob.public()).unwrap();
        spk.hqc = crate::primitives::HqcKey::generate().public().to_vec();
        assert_eq!(spk.verify(bob.public()), Err(Error::BadSignature));
    }

    #[test]
    fn a_forged_bundle_is_rejected() {
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let mut keys = PrekeySecrets::default();
        let (spk, pq) = keys.rotate(&mallory);
        let wire = Bundle {
            user: bob.user_id(),
            handle: None,
            identity: bob.public().to_bytes(),
            signed_prekey: spk.to_bytes(),
            pq_prekey: pq.to_bytes(),
            one_time: None,
            pq_one_time: None,
        };
        assert_eq!(VerifiedBundle::verify(&wire).unwrap_err(), Error::BadSignature);
    }
}
