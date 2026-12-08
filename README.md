<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.svg">
  <img alt="pqmsg: post-quantum messaging you run yourself" src="docs/media/hero-light.svg" width="880">
</picture>

[![CI](https://github.com/mgolcu00/pqmsg/actions/workflows/ci.yml/badge.svg)](https://github.com/mgolcu00/pqmsg/actions/workflows/ci.yml)
[![License: MIT or Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-3d5fe0)](#license)
![unsafe: forbidden](https://img.shields.io/badge/unsafe-forbidden-3d5fe0)
![C code: none](https://img.shields.io/badge/C%20code-none-3d5fe0)

pqmsg is a messaging server and client SDKs, written entirely in Rust, that
you host yourself. Messages are end-to-end encrypted, and every session,
between client and server as well as between the two people talking, is
built from three unrelated kinds of mathematics: elliptic curves (**P-384**),
lattices (**ML-KEM-1024**) and error-correcting codes (**HQC-256**). Someone
who records the traffic today has to break all three to read it, whether
with a quantum computer or with a new idea.

There is no third party in the loop. No push service, no hosted database, no
phone numbers. The server is a single static binary of about 1.2 MB with its
own storage engine. The Docker image, with the web demo inside, is 5 MB.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/demo-dark.gif">
    <img src="docs/media/demo-light.gif" alt="Alice and Bob chat in the browser while the middle column shows every encrypted frame crossing the wire, labelled ML-KEM and ML-DSA" width="900">
  </picture>
  <br><sub>The live demo: two browsers, one server, and what the wire carries. Full-quality video: <a href="docs/media/demo-dark.mp4">dark</a>, <a href="docs/media/demo-light.mp4">light</a>.</sub>
</p>

## Why

**Harvest now, decrypt later.** Traffic recorded today can be stored until
someone can break the encryption: with a quantum computer, or with new
mathematics. Messages that must stay private for years need post-quantum key
exchange now.

**Don't bet on one kind of math.** In late 2026 AI systems started finding
new attacks. Anthropic published AI-found quantum algorithms for the lattice
problems under ML-KEM and ML-DSA, too slow to matter at real key sizes, but
enough to lower its long-term confidence in them. Anthropic and OpenAI
reported weaknesses, still undisclosed, in some cryptography in use today.
The NSA asked for an immediate move to post-quantum cryptography. No one can
say which assumption falls next, so pqmsg derives every session from three
that have nothing in common. Break one, or two, and the session stays
sealed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/families-dark.svg">
  <img alt="Elliptic curves (P-384), lattices (ML-KEM-1024) and codes (HQC-256) each feed the session key; an attacker has to break all three." src="docs/media/families-light.svg" width="880">
</picture>

**Your server, your data.** Most chat backends you can embed (Sendbird,
Stream, PubNub) run on someone else's servers. Open-source ones mostly need a
database, a cache and a push service before they start. pqmsg is one binary
and one data folder.

**One engine everywhere.** The whole client, handshake and ratchet included,
is one Rust library with no I/O. The CLI runs it on tokio, the browser runs it
as WebAssembly, and any other platform can drive it the same way.

## Quick start

**Docker**, with the live demo:

```sh
docker run -p 7400:7400 -v pqmsg-data:/data ghcr.io/mgolcu00/pqmsg
```

Open <http://localhost:7400> to see Alice and Bob talk. To build the image
yourself: `docker compose up -d`. Upgrading a 0.1 server? See
[Upgrading from 0.1](#upgrading-from-01).

**From source** (Rust 1.88 or newer, nothing else):

```sh
cargo install --git https://github.com/mgolcu00/pqmsg pqmsg-server pqmsg-cli
pqmsgd
```

```text
  pqmsgd 0.2.1  post-quantum messaging server

  listening     ws://0.0.0.0:7400
  fingerprint   bf42q jibq7 sehhw 5ecpk sne6e pimsg h5
  data          ./data
  crypto        P-384 + ML-KEM-1024 + HQC-256 on every session, link and end to end
```

**Talk from the terminal**, in two windows:

```sh
pqmsg --profile alice init ws://127.0.0.1:7400 alice
pqmsg --profile bob   init ws://127.0.0.1:7400 bob

pqmsg --profile alice send @bob "hello from the post-quantum side"
pqmsg --profile bob   chat @alice

pqmsg --profile alice verify @bob    # 60-digit safety number to compare with Bob
```

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/architecture-dark.svg">
  <img alt="Alice and Bob each hold a link to pqmsgd built from three kinds of math; end-to-end encryption runs over both." src="docs/media/architecture-light.svg" width="880">
</picture>

pqmsg encrypts twice.

**The link.** Every connection starts with a four-message handshake in the
style of Noise. It mixes two P-384 agreements, two ML-KEM-1024
encapsulations and one HQC-256 encapsulation into the session keys: the ones
with the server's long-term keys prove the server is the one you pinned, the
ones with throwaway keys give forward secrecy. The client proves who it is
with an ECDSA P-384 + ML-DSA-87 signature over the transcript, sent
encrypted, so a watcher on the network does not even learn which user
connected. No TLS certificates are needed; put a TLS proxy in front only if
browsers load the page over HTTPS.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/transport-dark.svg">
  <img alt="The transport handshake: ServerHello, ClientHello, ServerReply, ClientAuth." src="docs/media/transport-light.svg" width="880">
</picture>

**End to end.** To write to Bob for the first time, Alice fetches his
signed prekeys and runs **PQXDH**: four P-384 agreements, one ML-KEM-1024
encapsulation and one HQC-256 encapsulation feed a single session key.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/pqxdh-dark.svg">
  <img alt="PQXDH: DH1 to DH4, an ML-KEM-1024 secret and an HQC-256 secret go through HKDF to make SK." src="docs/media/pqxdh-light.svg" width="880">
</picture>

From there a **Double Ratchet** takes over, with one change: each time the
conversation changes direction, the reply also carries a fresh ML-KEM-1024
encapsulation, mixed into the root key next to the new P-384 secret. Old
messages stay closed after their keys are deleted, and a stolen device state
goes stale at the next reply, even for an attacker with a quantum computer.
HQC runs once per session, at the start: its keys are 7 KB and its
ciphertexts 14 KB, too heavy for every reply, and the whole chain of keys
grows from that first secret anyway.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/ratchet-dark.svg">
  <img alt="The ratchet: the root key starts from PQXDH, and each reply mixes P-384 and ML-KEM into it." src="docs/media/ratchet-light.svg" width="880">
</picture>

The full specification, byte by byte, is in [docs/PROTOCOL.md](docs/PROTOCOL.md).

### What the server sees

| The server sees | The server never sees |
|---|---|
| user ids (hashes of public keys) and handles | message text, or any key that decrypts it |
| who sends to whom, and when | which messages belong to a group |
| ciphertext sizes, padded to 64 bytes, and IP addresses | |

A watcher on the network sees less still: encrypted frames, and not even which
user a connection belongs to.

## SDKs

**Rust** (`crates/pqmsg-client`):

```rust
use pqmsg_client::{Client, ClientState, Event};

let mut alice = Client::connect("ws://127.0.0.1:7400", ClientState::new(), |state| {
    std::fs::write("alice.state", state).unwrap(); // called whenever the state changes
})
.await?;

alice.set_handle("alice").await?;
alice.send_text("@bob", "hello from the post-quantum side").await?;

while let Some(event) = alice.next_event().await {
    if let Event::Message(m) = event {
        println!("{:?}: {}", m.from_handle, m.text);
    }
}
```

**Web / TypeScript** (`sdk/web`): the same engine as WebAssembly, about 210 KB gzipped.

```ts
import { PqmsgClient } from "pqmsg";

const alice = await PqmsgClient.connect("ws://localhost:7400");
await alice.setHandle("alice");
alice.on("message", (m) => console.log(m.fromHandle, m.text));
await alice.send("@bob", "hello from the post-quantum side");
```

Build it with `scripts/build-web.sh`; see [sdk/web](sdk/web/README.md).

**Messages arrive at least once.** A decrypted message stays in the saved
state until your code has it: until `next_event()` returns it in Rust, or
until a `"message"` listener has run in the browser. If the program stops
in between, the message comes back the next time the client starts from
that state. Use the message `id` to drop the rare duplicate.

**Anything else.** `pqmsg_client::Engine` is the whole client as a state
machine with no I/O: give it the WebSocket frames you receive, send the ones
it hands you, and read its events. The tokio client and the wasm SDK are two
small hosts around it. Swift and Kotlin hosts are next on the roadmap.

## Performance

Measured on a MacBook Pro with an Apple M5 Max (`pqmsg bench`, one core):

| Operation | Time | Per second |
|---|---|---|
| P-384 ECDH | 300 µs | 3,300 |
| ML-KEM-1024 encapsulate | 37 µs | 27,000 |
| ML-KEM-1024 decapsulate | 45 µs | 22,000 |
| HQC-256 encapsulate | 1.2 ms | 810 |
| HQC-256 decapsulate | 1.9 ms | 520 |
| ECDSA P-384 + ML-DSA-87 sign | 0.4 to 0.6 ms | about 2,000 |
| ECDSA P-384 + ML-DSA-87 verify | 450 µs | 2,200 |
| Full link handshake, both ends | 5.7 ms | 175 |
| PQXDH session start, both ends | 6 ms | 170 |
| Ratchet message, encrypt + decrypt | 4.5 µs | 220,000 |
| Ratchet turn with P-384 and ML-KEM, both directions | 1.6 ms | 600 |

ML-DSA signing time varies because the algorithm retries until a candidate
passes its checks.

End to end through the server (`examples/load.rs`): 400 clients on the same
machine, 60,000 messages, each one encrypted, written to disk with `fsync`,
delivered, decrypted, answered with a receipt and acknowledged:
**10,600 messages a second**, latency 21 ms at the median and 58 ms at p99.
The clients are the limit here, not the server: with `--sync never` the
throughput stays the same, because all 400 of them do their cryptography on
the same machine.

The server idles at 3 MB of memory. Each user's keys take about 190 KB,
almost all of it one-time ML-KEM-1024 prekeys and their ML-DSA-87
signatures, and the whole dataset is kept in memory: 400 connected users
used 210 MB.

Three kinds of math have a price. A 200-byte message is 3.4 KB on the wire,
because every ratchet header carries an ML-KEM-1024 public key and
ciphertext. The first message of a session is 20.6 KB, and a link handshake
moves about 35 KB, mostly HQC. Version 0.1, with X25519 and ML-KEM-768 only,
needed 2.5 KB per message and 0.7 ms per handshake.

## Security

pqmsg 0.2 **has not been audited**. It is built from standard primitives and
well-studied designs, but the way it combines them is new, and two of its
building blocks are young (`hqc-kem` is a release candidate, `ml-dsa` is at
0.1). Three kinds of math protect against a breakthrough in one or two of
them; they do nothing for bugs in pqmsg itself. Read
[SECURITY.md](SECURITY.md) for the threat model: what is protected, what is
not (metadata, first contact), and how to report a problem.

## Upgrading from 0.1

0.2 changes every key type, so nothing carries over. When `pqmsgd` 0.2 starts
on a 0.1 data directory, it moves the old `server.key` and `pqmsg.db` into
`pqmsg-0.1/`, untouched, and starts fresh with a new fingerprint. Users
register again: `pqmsg --profile <name> init <server> <handle>` makes a new
profile (the CLI says so when it finds a 0.1 one), and the web demo starts
over by itself.

## Project layout

```text
crates/
  pqmsg-proto    wire format: strict binary codec, frames, WebSocket codec   (no dependencies)
  pqmsg-crypto   P-384, ML-KEM, HQC, ML-DSA; link handshake, PQXDH, the ratchet
  pqmsg-store    storage engine: checksummed log, group commit, compaction   (no dependencies)
  pqmsg-server   pqmsgd
  pqmsg-client   the sans-I/O engine and the tokio client
  pqmsg-cli      pqmsg, the terminal client
  pqmsg-wasm     the engine for JavaScript
sdk/web          TypeScript SDK
web              the live demo that pqmsgd serves
docs             protocol specification and diagrams
```

Every crate has `#![forbid(unsafe_code)]`. The build has no C code: no OpenSSL,
no libsodium, no `cc`. The two foundation crates have no dependencies at all.

## Roadmap

- Swift and Kotlin bindings over the same engine
- Several devices per user
- Attachments
- Smaller post-quantum overhead: a sparser ML-KEM schedule in the ratchet, one
  signature per batch of PQ prekeys, and a shorter handshake for clients that
  already pinned the server's keys
- Encrypted client state at rest
- An external audit

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your
choice. The Anybody typeface in `assets/fonts` and `web` is under the SIL Open
Font License.
