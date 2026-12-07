# Security

## Status

pqmsg 0.1 is new and **has not been audited**. It builds on standard,
reviewed primitives (ML-KEM-768, ML-DSA-65, X25519, Ed25519,
ChaCha20-Poly1305, HKDF) from the RustCrypto and dalek projects, and on
well-studied designs (Noise-style handshakes, PQXDH, the Double Ratchet).
But how pqmsg puts them together is its own, and it has not had outside
review yet. Use it to learn, to experiment and to build on. Do not stake
lives on it yet.

## Reporting a problem

Please use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**). You will get an answer within a
week. Please do not open a public issue for a security problem.

## What pqmsg protects

**Message content**, from the network, from the server, and from anyone who
records traffic today and gets a quantum computer later:

* Every key agreement, on the link and end to end, combines X25519 with
  ML-KEM-768. An attacker has to break both.
* The server stores and forwards ciphertext. It never holds a key that opens
  a message.
* Message keys are deleted after use (forward secrecy), and every turn of the
  conversation mixes in fresh X25519 and ML-KEM secrets, so a stolen device
  state stops working at the next turn (post-compromise security).

**Identities.** User ids are hashes of public keys. Prekeys and the link
handshake are signed with Ed25519 and ML-DSA-65 together. Two users can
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
* **Side channels.** pqmsg relies on the constant-time implementations in
  the underlying crates. Of those, `ml-dsa` (0.1) is the youngest.

## Hardening already in place

* `#![forbid(unsafe_code)]` in every pqmsg crate.
* No C code in the build: no OpenSSL, no libsodium, no `cc`.
* A strict decoder: lengths are checked before allocation, non-minimal
  varints and trailing bytes are rejected, and tests throw random input at it.
* Low-order X25519 points are rejected. ML-KEM ciphertexts and keys are
  length-checked; ML-KEM's implicit rejection turns a tampered ciphertext
  into an authentication failure.
* Decryption never changes ratchet state unless the message authenticates.
* Server limits: 1 MiB frames, 256 KiB messages, 10,000 queued messages per
  user, 100 requests per second per connection, handshake timeout 10 s.
* The server's key file is written with mode 600; the container runs as an
  unprivileged user in an image that holds nothing but the binaries.
