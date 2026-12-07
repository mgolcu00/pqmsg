# Changelog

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
