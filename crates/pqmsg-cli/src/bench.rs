//! `pqmsg bench`: how long the cryptography takes on this machine.

use std::hint::black_box;
use std::time::{Duration, Instant};

use pqmsg_crypto::keys::{Identity, PrekeySecrets, VerifiedBundle};
use pqmsg_crypto::primitives::{DhKey, HqcKey, KemKey, SigningKey, hqc_encapsulate, kem_encapsulate};
use pqmsg_crypto::session::Session;
use pqmsg_crypto::transport::{ClientHandshake, ServerHandshake, ServerKeys};
use pqmsg_proto::Encode;
use pqmsg_proto::wire::Bundle;

use crate::style::{bold, dim};

fn time(name: &str, what: &str, mut f: impl FnMut()) {
    // Warm up, then run for about half a second.
    for _ in 0..3 {
        f();
    }
    let start = Instant::now();
    let mut n = 0u32;
    while start.elapsed() < Duration::from_millis(500) {
        f();
        n += 1;
    }
    let per = start.elapsed() / n;
    let per_s = 1.0 / per.as_secs_f64();
    println!("  {:<34} {:>10}  {:>10}/s  {}", name, format!("{per:.1?}"), format!("{per_s:.0}"), dim(what));
}

fn bundle(bob: &Identity, keys: &mut PrekeySecrets) -> VerifiedBundle {
    let (spk, pq) = keys.rotate(bob);
    let (ot, pqot) = keys.generate_one_time(bob, 1);
    VerifiedBundle::verify(&Bundle {
        user: bob.user_id(),
        handle: None,
        identity: bob.public().to_bytes(),
        signed_prekey: spk.to_bytes(),
        pq_prekey: pq.to_bytes(),
        one_time: Some(ot[0].to_bytes()),
        pq_one_time: Some(pqot[0].to_bytes()),
    })
    .expect("valid bundle")
}

pub fn run() {
    println!("{}", bold("pqmsg cryptography on this machine (one core)"));
    println!();

    let dh = DhKey::generate();
    let peer = DhKey::generate().public();
    time("P-384 ECDH", "elliptic curve", || {
        black_box(dh.dh(&peer).expect("valid key"));
    });
    let kem = KemKey::generate();
    time("ML-KEM-1024 encapsulate", "lattice, FIPS 203", || {
        black_box(kem_encapsulate(kem.public()).expect("valid key"));
    });
    let (ct, _) = kem_encapsulate(kem.public()).expect("valid key");
    time("ML-KEM-1024 decapsulate", "", || {
        black_box(kem.decapsulate(&ct).expect("valid ct"));
    });
    let hqc = HqcKey::generate();
    time("HQC-256 keygen", "codes, FIPS 207", || {
        black_box(HqcKey::generate());
    });
    time("HQC-256 encapsulate", "", || {
        black_box(hqc_encapsulate(hqc.public()).expect("valid key"));
    });
    let (hct, _) = hqc_encapsulate(hqc.public()).expect("valid key");
    time("HQC-256 decapsulate", "", || {
        black_box(hqc.decapsulate(&hct).expect("valid ct"));
    });
    let sk = SigningKey::generate();
    time("ECDSA P-384 + ML-DSA-87 sign", "hybrid, FIPS 204", || {
        black_box(sk.sign("bench", b"message"));
    });
    let sig = sk.sign("bench", b"message");
    time("ECDSA P-384 + ML-DSA-87 verify", "", || {
        sk.public().verify("bench", b"message", &sig).expect("valid");
    });

    println!();
    let server = ServerKeys::generate();
    let alice = Identity::generate();
    let hello = server.hello().to_bytes();
    time("link handshake", "2x P-384, 2x ML-KEM, HQC; both ends", || {
        let (c, m1) = ClientHandshake::start(&hello, None).expect("hello");
        let (s, m2) = ServerHandshake::accept(&server, &m1).expect("accept");
        let (m3, _) = c.finish(&m2, &alice).expect("finish");
        black_box(s.finish(&m3).expect("auth"));
    });

    let bob = Identity::generate();
    let mut keys = PrekeySecrets::default();
    let b = bundle(&bob, &mut keys);
    time("PQXDH session start", "4x P-384, ML-KEM, HQC; both ends", || {
        let i = pqmsg_crypto::pqxdh::initiate(&alice, &b).expect("init");
        black_box(pqmsg_crypto::pqxdh::respond(&bob, &keys, &i.header).expect("respond"));
    });

    let mut a = Session::initiate(&alice, &b).expect("init");
    let first = a.encrypt(&[b'x'; 200]).expect("encrypt");
    let first_len = first.to_bytes().len();
    let pqmsg_crypto::session::Envelope::Init { header, message } = &first else { unreachable!() };
    let (mut bs, _) = Session::respond(&bob, &mut keys, header, message).expect("respond");
    let text = vec![b'x'; 200];
    time("ratchet message, same direction", "encrypt + decrypt, 200 B", || {
        let e = a.encrypt(&text).expect("encrypt");
        black_box(bs.decrypt(e.message()).expect("decrypt"));
    });
    time("ratchet turn (reply)", "new P-384 + ML-KEM step each way", || {
        let e = bs.encrypt(&text).expect("encrypt");
        a.decrypt(e.message()).expect("decrypt");
        let e = a.encrypt(&text).expect("encrypt");
        black_box(bs.decrypt(e.message()).expect("decrypt"));
    });
    let e = a.encrypt(&text).expect("encrypt");
    println!();
    println!(
        "  {}",
        dim(&format!(
            "a 200-byte message is {} bytes on the wire (ML-KEM key and ciphertext ride in every header);",
            e.to_bytes().len()
        ))
    );
    println!(
        "  {}",
        dim(&format!("the first one, which also starts the session with PQXDH and HQC, is {first_len} bytes"))
    );
}
