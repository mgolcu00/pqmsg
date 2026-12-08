//! The encrypted link between a client and the server.
//!
//! pqmsg does not rely on TLS. Every connection runs its own hybrid
//! handshake, in the style of a Noise pattern with a KEM added at each step:
//!
//! ```text
//! server -> client   ServerHello   S (P-384), S_kem (ML-KEM-1024), S_hqc (HQC-256)   in the clear
//! client -> server   ClientHello   e, e_kem, ct_s = Encaps(S_kem),                   mix DH(e,S), ss_s, ss_h
//!                                  ct_h = Encaps(S_hqc)
//! server -> client   ServerReply   e', ct_e = Encaps(e_kem), confirm tag             mix DH(e',e), ss_e
//! client -> server   ClientAuth    Enc(identity, Sign(transcript hash))
//! ```
//!
//! The session keys depend on secrets from three unrelated kinds of
//! mathematics: two P-384 agreements, two ML-KEM-1024 secrets and one
//! HQC-256 secret. The static ones authenticate the server; the ephemeral
//! ones give forward secrecy. Recording the handshake and later breaking
//! any two of the three families is not enough to read the traffic.
//!
//! The client proves who it is by signing the transcript hash with its
//! hybrid identity key. The identity travels encrypted, so a passive
//! observer does not learn which user is connecting.

use pqmsg_proto::id::base32;
use pqmsg_proto::{Decode, Encode, Reader, Writer, codec};

use crate::Error;
use crate::keys::dh_from_secret;
use crate::keys::{Identity, PublicIdentity};
use crate::primitives::{
    AEAD_TAG_LEN, DhKey, DhPublic, HQC_CT_LEN, HQC_PK_LEN, HqcKey, KemKey, MLKEM_CT_LEN, MLKEM_PK_LEN, Signature, hkdf,
    hqc_encapsulate, kem_encapsulate, open, seal, sha256,
};

const PROTOCOL: &[u8] = b"pqmsg/v2/transport P-384+ML-KEM-1024+HQC-256 ChaCha20-Poly1305 SHA-256";
const CLIENT_AUTH: &str = "pqmsg/v2/transport/client-auth";
/// Version 2: P-384, ML-KEM-1024 and HQC-256 (pqmsg 0.2).
pub const VERSION: u8 = 2;

/// The largest frame either side accepts.
pub const MAX_FRAME: usize = 1 << 20;

// ---------------------------------------------------------------- symmetric state

/// Chaining key and transcript hash, as in the Noise framework.
#[derive(Clone)]
struct Symmetric {
    ck: [u8; 32],
    h: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl Symmetric {
    fn new() -> Self {
        let h = sha256(&[PROTOCOL]);
        Self { ck: h, h, k: None, n: 0 }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = sha256(&[&self.h, data]);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let out: [u8; 64] = hkdf(&self.ck, ikm, b"pqmsg/v2/transport/mix");
        self.ck.copy_from_slice(&out[..32]);
        self.k = Some(out[32..].try_into().expect("32 bytes"));
        self.n = 0;
    }

    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Vec<u8> {
        let k = self.k.expect("a key is mixed in before any encryption");
        let ct = seal(&k, &nonce(self.n), &self.h, pt);
        self.n += 1;
        self.mix_hash(&ct);
        ct
    }

    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Result<Vec<u8>, Error> {
        let k = self.k.ok_or(Error::Protocol("no handshake key yet"))?;
        let pt = open(&k, &nonce(self.n), &self.h, ct)?;
        self.n += 1;
        self.mix_hash(ct);
        Ok(pt)
    }

    /// Two directional keys: client-to-server, then server-to-client.
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let out: [u8; 64] = hkdf(&self.ck, &self.h, b"pqmsg/v2/transport/split");
        (out[..32].try_into().expect("32 bytes"), out[32..].try_into().expect("32 bytes"))
    }
}

fn nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..].copy_from_slice(&n.to_le_bytes());
    out
}

// ---------------------------------------------------------------- server keys

/// The server's long-term transport keys.
#[derive(Clone)]
pub struct ServerKeys {
    dh: DhKey,
    kem: KemKey,
    hqc: HqcKey,
}

impl ServerKeys {
    pub fn generate() -> Self {
        Self { dh: DhKey::generate(), kem: KemKey::generate(), hqc: HqcKey::generate() }
    }

    /// The hello every connection starts with.
    pub fn hello(&self) -> ServerHello {
        ServerHello { dh: self.dh.public(), kem: self.kem.public().to_vec(), hqc: self.hqc.public().to_vec() }
    }

    pub fn fingerprint(&self) -> String {
        self.hello().fingerprint()
    }
}

impl Encode for ServerKeys {
    fn encode(&self, w: &mut Writer) {
        w.u8(VERSION).fixed(&self.dh.secret_bytes()).fixed(&self.kem.seed()).fixed(&self.hqc.seed());
    }
}

impl Decode for ServerKeys {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        if r.u8()? != VERSION {
            return Err(codec::DecodeError::Invalid("server key version"));
        }
        Ok(Self { dh: dh_from_secret(r)?, kem: KemKey::from_seed(r.array()?), hqc: HqcKey::from_seed(r.array()?) })
    }
}

// ---------------------------------------------------------------- handshake messages

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub dh: DhPublic,
    pub kem: Vec<u8>,
    pub hqc: Vec<u8>,
}

impl ServerHello {
    /// 32 base32 characters (160 bits) naming the server's static keys.
    /// Clients pin it on first use, or are given it ahead of time.
    pub fn fingerprint(&self) -> String {
        let h = sha256(&[b"pqmsg/v2/server", &self.dh, &self.kem, &self.hqc]);
        base32(&h[..20])
    }
}

impl Encode for ServerHello {
    fn encode(&self, w: &mut Writer) {
        w.u8(VERSION).u8(1).fixed(&self.dh).bytes(&self.kem).bytes(&self.hqc);
    }
}

impl Decode for ServerHello {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        expect_header(r, 1)?;
        Ok(Self {
            dh: r.array()?,
            kem: r.bytes_exact(MLKEM_PK_LEN)?.to_vec(),
            hqc: r.bytes_exact(HQC_PK_LEN)?.to_vec(),
        })
    }
}

fn expect_header(r: &mut Reader<'_>, kind: u8) -> codec::Result<()> {
    if r.u8()? != VERSION {
        return Err(codec::DecodeError::Invalid("protocol version: client and server run different pqmsg versions"));
    }
    if r.u8()? != kind {
        return Err(codec::DecodeError::Invalid("unexpected handshake message"));
    }
    Ok(())
}

struct ClientHello {
    e: DhPublic,
    e_kem: Vec<u8>,
    ct_s: Vec<u8>,
    ct_h: Vec<u8>,
}

impl Encode for ClientHello {
    fn encode(&self, w: &mut Writer) {
        w.u8(VERSION).u8(2).fixed(&self.e).bytes(&self.e_kem).bytes(&self.ct_s).bytes(&self.ct_h);
    }
}

impl Decode for ClientHello {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        expect_header(r, 2)?;
        Ok(Self {
            e: r.array()?,
            e_kem: r.bytes_exact(MLKEM_PK_LEN)?.to_vec(),
            ct_s: r.bytes_exact(MLKEM_CT_LEN)?.to_vec(),
            ct_h: r.bytes_exact(HQC_CT_LEN)?.to_vec(),
        })
    }
}

struct ServerReply {
    e: DhPublic,
    ct_e: Vec<u8>,
    confirm: Vec<u8>,
}

impl Encode for ServerReply {
    fn encode(&self, w: &mut Writer) {
        w.u8(VERSION).u8(3).fixed(&self.e).bytes(&self.ct_e).bytes(&self.confirm);
    }
}

impl Decode for ServerReply {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        expect_header(r, 3)?;
        Ok(Self {
            e: r.array()?,
            ct_e: r.bytes_exact(MLKEM_CT_LEN)?.to_vec(),
            confirm: r.bytes_exact(AEAD_TAG_LEN)?.to_vec(),
        })
    }
}

struct ClientAuth {
    sealed: Vec<u8>,
}

impl Encode for ClientAuth {
    fn encode(&self, w: &mut Writer) {
        w.u8(VERSION).u8(4).bytes(&self.sealed);
    }
}

impl Decode for ClientAuth {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        expect_header(r, 4)?;
        Ok(Self { sealed: r.bytes_max(32 * 1024)?.to_vec() })
    }
}

fn prologue(hello: &ServerHello) -> Symmetric {
    let mut s = Symmetric::new();
    s.mix_hash(&hello.dh);
    s.mix_hash(&hello.kem);
    s.mix_hash(&hello.hqc);
    s
}

// ---------------------------------------------------------------- client side

/// The client's state between sending its hello and reading the reply.
pub struct ClientHandshake {
    sym: Symmetric,
    e: DhKey,
    e_kem: KemKey,
    fingerprint: String,
}

impl ClientHandshake {
    /// Reads the server's hello and answers it. If `pinned` is given, the
    /// server's fingerprint must match it.
    pub fn start(server_hello: &[u8], pinned: Option<&str>) -> Result<(Self, Vec<u8>), Error> {
        let hello = ServerHello::from_bytes(server_hello)?;
        let fingerprint = hello.fingerprint();
        if let Some(pin) = pinned
            && !pin.eq_ignore_ascii_case(&fingerprint)
        {
            return Err(Error::Protocol("server fingerprint does not match the pinned one"));
        }
        let mut sym = prologue(&hello);
        let e = DhKey::generate();
        let e_kem = KemKey::generate();
        sym.mix_hash(&e.public());
        sym.mix_hash(e_kem.public());
        sym.mix_key(&e.dh(&hello.dh)?);
        let (ct_s, ss_s) = kem_encapsulate(&hello.kem)?;
        sym.mix_hash(&ct_s);
        sym.mix_key(&ss_s);
        let (ct_h, ss_h) = hqc_encapsulate(&hello.hqc)?;
        sym.mix_hash(&ct_h);
        sym.mix_key(&ss_h);

        let msg = ClientHello { e: e.public(), e_kem: e_kem.public().to_vec(), ct_s, ct_h }.to_bytes();
        Ok((Self { sym, e, e_kem, fingerprint }, msg))
    }

    /// The fingerprint of the server this handshake is talking to.
    pub fn server_fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Reads the server's reply, proves the client's identity, and returns
    /// the last handshake message and the transport keys.
    pub fn finish(mut self, reply: &[u8], identity: &Identity) -> Result<(Vec<u8>, Transport), Error> {
        let reply = ServerReply::from_bytes(reply)?;
        self.sym.mix_hash(&reply.e);
        self.sym.mix_key(&self.e.dh(&reply.e)?);
        self.sym.mix_hash(&reply.ct_e);
        self.sym.mix_key(&self.e_kem.decapsulate(&reply.ct_e)?);
        // Key confirmation: only a server holding all three static secrets
        // can produce this tag.
        self.sym.decrypt_and_hash(&reply.confirm)?;

        let sig = identity.sign.sign(CLIENT_AUTH, &self.sym.h);
        let mut w = Writer::new();
        w.put(identity.public()).put(&sig);
        let sealed = self.sym.encrypt_and_hash(w.as_slice());
        let msg = ClientAuth { sealed }.to_bytes();

        let (c2s, s2c) = self.sym.split();
        Ok((msg, Transport::new(c2s, s2c)))
    }
}

// ---------------------------------------------------------------- server side

/// The server's state between its reply and the client's proof.
pub struct ServerHandshake {
    sym: Symmetric,
}

impl ServerHandshake {
    /// Reads a client hello and produces the reply.
    pub fn accept(keys: &ServerKeys, client_hello: &[u8]) -> Result<(Self, Vec<u8>), Error> {
        let hello = ClientHello::from_bytes(client_hello)?;
        let mut sym = prologue(&keys.hello());
        sym.mix_hash(&hello.e);
        sym.mix_hash(&hello.e_kem);
        sym.mix_key(&keys.dh.dh(&hello.e)?);
        sym.mix_hash(&hello.ct_s);
        sym.mix_key(&keys.kem.decapsulate(&hello.ct_s)?);
        sym.mix_hash(&hello.ct_h);
        sym.mix_key(&keys.hqc.decapsulate(&hello.ct_h)?);

        let e = DhKey::generate();
        sym.mix_hash(&e.public());
        sym.mix_key(&e.dh(&hello.e)?);
        let (ct_e, ss_e) = kem_encapsulate(&hello.e_kem)?;
        sym.mix_hash(&ct_e);
        sym.mix_key(&ss_e);
        let confirm = sym.encrypt_and_hash(&[]);

        Ok((Self { sym }, ServerReply { e: e.public(), ct_e, confirm }.to_bytes()))
    }

    /// Checks the client's proof. Returns who the client is and the
    /// transport keys.
    pub fn finish(mut self, client_auth: &[u8]) -> Result<(PublicIdentity, Transport), Error> {
        let auth = ClientAuth::from_bytes(client_auth)?;
        let signed_h = self.sym.h;
        let pt = self.sym.decrypt_and_hash(&auth.sealed)?;
        let mut r = Reader::new(&pt);
        let identity: PublicIdentity = r.get()?;
        let sig: Signature = r.get()?;
        r.finish()?;
        identity.sign.verify(CLIENT_AUTH, &signed_h, &sig)?;

        let (c2s, s2c) = self.sym.split();
        Ok((identity, Transport::new(s2c, c2s)))
    }
}

// ---------------------------------------------------------------- transport

/// Encrypts and decrypts frames after the handshake. Each direction has its
/// own key and a counter nonce; frames must arrive in order, so a replayed,
/// dropped or reordered frame fails to decrypt.
pub struct Transport {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_n: u64,
    recv_n: u64,
}

impl Transport {
    fn new(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        // The client builds (c2s, s2c), the server (s2c, c2s).
        Self { send_key, recv_key, send_n: 0, recv_n: 0 }
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let ct = seal(&self.send_key, &nonce(self.send_n), &[], plaintext);
        self.send_n += 1;
        ct
    }

    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() > MAX_FRAME {
            return Err(Error::Protocol("frame too large"));
        }
        let pt = open(&self.recv_key, &nonce(self.recv_n), &[], ciphertext)?;
        self.recv_n += 1;
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(
        server: &ServerKeys,
        client: &Identity,
        pin: Option<&str>,
    ) -> Result<(Transport, Transport, PublicIdentity), Error> {
        let hello = server.hello().to_bytes();
        let (c, m1) = ClientHandshake::start(&hello, pin)?;
        let (s, m2) = ServerHandshake::accept(server, &m1)?;
        let (m3, ct) = c.finish(&m2, client)?;
        let (who, st) = s.finish(&m3)?;
        Ok((ct, st, who))
    }

    #[test]
    fn handshake_and_frames() {
        let server = ServerKeys::generate();
        let alice = Identity::generate();
        let (mut c, mut s, who) = handshake(&server, &alice, Some(&server.fingerprint())).unwrap();
        assert_eq!(who.user_id(), alice.user_id());
        for i in 0..5u8 {
            let f = c.seal(&[i; 10]);
            assert_eq!(s.open(&f).unwrap(), vec![i; 10]);
            let g = s.seal(b"pong");
            assert_eq!(c.open(&g).unwrap(), b"pong");
        }
    }

    #[test]
    fn wrong_pin_is_refused() {
        let server = ServerKeys::generate();
        let alice = Identity::generate();
        let other = ServerKeys::generate();
        assert!(handshake(&server, &alice, Some(&other.fingerprint())).is_err());
    }

    #[test]
    fn impostor_server_fails_key_confirmation() {
        // A man in the middle that shows the real server's public keys but
        // does not hold the secrets cannot complete the handshake.
        let real = ServerKeys::generate();
        let fake = ServerKeys::generate();
        let alice = Identity::generate();
        let (c, m1) = ClientHandshake::start(&real.hello().to_bytes(), Some(&real.fingerprint())).unwrap();
        assert!(ServerHandshake::accept(&fake, &m1).and_then(|(_, m2)| c.finish(&m2, &alice).map(|_| ())).is_err());
    }

    #[test]
    fn replayed_and_reordered_frames_fail() {
        let server = ServerKeys::generate();
        let alice = Identity::generate();
        let (mut c, mut s, _) = handshake(&server, &alice, None).unwrap();
        let f1 = c.seal(b"one");
        let f2 = c.seal(b"two");
        assert!(s.open(&f2).is_err());
        assert_eq!(s.open(&f1).unwrap(), b"one");
        assert!(s.open(&f1).is_err());
        assert_eq!(s.open(&f2).unwrap(), b"two");
    }

    #[test]
    fn tampered_client_auth_is_rejected() {
        let server = ServerKeys::generate();
        let alice = Identity::generate();
        let (c, m1) = ClientHandshake::start(&server.hello().to_bytes(), None).unwrap();
        let (s, m2) = ServerHandshake::accept(&server, &m1).unwrap();
        let (mut m3, _) = c.finish(&m2, &alice).unwrap();
        let last = m3.len() - 1;
        m3[last] ^= 1;
        assert!(s.finish(&m3).is_err());
    }

    #[test]
    fn server_keys_round_trip() {
        let k = ServerKeys::generate();
        let k2 = ServerKeys::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(k.fingerprint(), k2.fingerprint());
        assert_eq!(k.fingerprint().len(), 32);
    }
}
