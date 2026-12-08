# Changelog

## 0.2.1

- Fixed: a message could be lost if the program stopped after the client
  had acknowledged it to the server but before the application read it.
  Decrypted messages now stay in the saved state (the inbox) until the
  application has them, and come back after a restart. Delivery to the
  application is at least once; message ids tell duplicates apart.
- The tokio client and the web SDK save the state before they hand events
  to the application.
- The client state format is version 3; 0.2.0 states load as they are.

## 0.2.0

Every session now rests on three unrelated kinds of mathematics, so that one
breakthrough, or two, does not open it.

- Key agreement mixes P-384 (elliptic curves), ML-KEM-1024 (structured
  lattices) and HQC-256 (error-correcting codes, FIPS 207) on the link and
  in PQXDH. The ratchet steps P-384 and ML-KEM-1024 on every reply.
- Signatures are ECDSA P-384 + ML-DSA-87.
- Everything moves to the highest standard security level, as in the NSA's
  CNSA 2.0 suite.
- Peers' P-384 points must be compressed, so every key has one encoding.
- Protocol version 2. It does not interoperate with 0.1: `pqmsgd` moves a 0.1
  data directory's keys and database into `pqmsg-0.1/` and starts fresh, and
  clients say so when they find a 0.1 state.
- Costs, measured: a 200-byte message is 3.4 KB on the wire (was 2.5 KB), the
  first message of a session 20.6 KB, a link handshake 5.7 ms of CPU for
  both ends together (was 0.7 ms).
- The web demo has a dark theme, and the README follows GitHub's theme.
- Fixed a race in the offline delivery test.

## 0.1.0

First release.

- `pqmsgd`: WebSocket server with a hybrid X25519 + ML-KEM-768 link handshake,
  durable store-and-forward queues, prekey bundles, handles, metrics and a
  health check.
- End-to-end encryption: PQXDH and a Double Ratchet with an ML-KEM-768 step on
  every turn; Ed25519 + ML-DSA-65 identity signatures.
- `pqmsg-store`: an embedded storage engine with checksummed records, group
  commit, crash recovery and compaction, with no dependencies.
- Client SDKs: a sans-I/O Rust engine, a tokio client, and a WebAssembly +
  TypeScript SDK for browsers.
- `pqmsg`: a terminal client with chat, safety numbers and a benchmark.
- A live web demo, served by `pqmsgd`, and a 4.5 MB Docker image.
