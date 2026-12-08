# Security

## Status

pqmsg 0.2 is new and **has not been audited**. It builds on standard
primitives (P-384, ML-KEM-1024, HQC-256, ML-DSA-87, ChaCha20-Poly1305, HKDF)
from the RustCrypto project, and on well-studied designs (Noise-style
handshakes, PQXDH, the Double Ratchet). But how pqmsg puts them together is
its own, and it has not had outside review yet. Use it to learn, to
experiment and to build on. Do not stake lives on it yet.

Two of the building blocks are young: the `hqc-kem` crate is a release
candidate (0.1.0-rc.0) of a standard that is itself still a draft (FIPS 207),
and `ml-dsa` is at 0.1. Both pass their official test vectors.

No one can promise that a scheme will never be broken, by people or by
machines. pqmsg does not try to. It combines three unrelated hard problems
so that a session survives the break of any two of them. That is a bet on
diversity, not a guarantee, and it does nothing for bugs in pqmsg's own code.

## Reporting a problem

Please use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**). You will get an answer within a
week. Please do not open a public issue for a security problem.

## What pqmsg protects

**Message content**, from the network, from the server, and from anyone who
records traffic today and later gets a quantum computer or a mathematical
breakthrough:

* Every session, on the link and end to end, derives its keys from three
  kinds of mathematics: P-384 (elliptic curves), ML-KEM-1024 (structured
  lattices) and HQC-256 (error-correcting codes). An attacker who only
  records traffic has to break all three, or two of them and steal a
  long-term key.
* The server stores and forwards ciphertext. It never holds a key that opens
  a message.
* Message keys are deleted after use (forward secrecy), and every turn of the
  conversation mixes in fresh P-384 and ML-KEM secrets, so a stolen device
  state stops working at the next turn (post-compromise security).

**Identities.** User ids are hashes of public keys. Prekeys and the link
handshake are signed with ECDSA P-384 and ML-DSA-87 together. Two users can
compare safety numbers to rule out a man in the middle.

**Who is connecting**, from a passive network observer: the client's identity
travels inside the encrypted handshake.

## What pqmsg does not protect

* **Metadata, from the server.** The server knows which user sends to which,
  when, and roughly how much (payloads are padded to 64-byte steps). It knows
  each user's IP address. Group membership is hidden from it, since group
  messages are sent pairwise.
* **Availability.** The server can drop, delay or refuse messages. It cannot
  forge or alter them without the clients noticing.
* **The first contact.** The server maps handles to identities. A malicious
  server could answer `@bob` with its own identity the first time you write
  to Bob. Clients remember the mapping and warn if it changes later
  (`ContactChanged`), but the first one is trust on first use. Compare safety
  numbers (`pqmsg verify @bob`) for anything that matters.
* **The server's identity on first use.** Clients pin the server's key
  fingerprint on first connect. Give clients the fingerprint ahead of time
  (`pqmsgd --fingerprint`) if the first connection could be intercepted.
* **Devices.** Client state (identity and sessions) is stored unencrypted:
  CLI profiles are files with mode 600 under `~/.pqmsg`, the browser SDK uses
  `localStorage` by default. Anyone who can read them can read new messages
  until the next turn of each conversation. Use disk encryption, or pass the
  web SDK a `StateStore` that encrypts.
* **Replays of a first message.** As in X3DH and PQXDH, when a user has run
  out of one-time prekeys, a recorded first message could be replayed to make
  them set up the same session again. Clients recognise a repeat of a
  session they still hold; they keep the three most recent sessions per peer.
* **Healing with HQC.** HQC is mixed in where a session starts, not on
  every turn (its keys and ciphertexts are 7 and 14 KB). Every later key
  depends on it, so a passive recording stays sealed; but healing after a
  device compromise relies on the per-turn P-384 and ML-KEM steps alone.
* **Signatures use two families, not three.** There is no code-based
  signature in the standards yet. Forging one needs ECDSA P-384 and
  ML-DSA-87 broken together, and a forgery only matters while it is used;
  it cannot unlock recorded traffic.
* **Side channels.** pqmsg relies on the constant-time implementations in
  the underlying crates. Of those, `hqc-kem` (a release candidate) and
  `ml-dsa` (0.1) are the youngest.

## Hardening already in place

* `#![forbid(unsafe_code)]` in every pqmsg crate.
* No C code in the build: no OpenSSL, no libsodium, no `cc`.
* A strict decoder: lengths are checked before allocation, non-minimal
  varints and trailing bytes are rejected, and tests throw random input at it.
* P-384 points are accepted only in compressed form, on the curve and not
  the identity. ML-KEM and HQC ciphertexts and keys are length-checked; both
  reject implicitly, so a tampered ciphertext becomes an authentication
  failure.
* Decryption never changes ratchet state unless the message authenticates.
* Server limits: 1 MiB frames, 256 KiB messages, 10,000 queued messages per
  user, 100 requests per second per connection, handshake timeout 10 s.
* The server's key file is written with mode 600; the container runs as an
  unprivileged user in an image that holds nothing but the binaries.
