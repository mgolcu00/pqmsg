<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.svg">
  <img alt="pqmsg: post-quantum messaging you run yourself" src="docs/media/hero-light.svg" width="880">
</picture>

[![CI](https://github.com/mgolcu00/pqmsg/actions/workflows/ci.yml/badge.svg)](https://github.com/mgolcu00/pqmsg/actions/workflows/ci.yml)
[![License: MIT or Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-3d5fe0)](#license)
![unsafe: forbidden](https://img.shields.io/badge/unsafe-forbidden-3d5fe0)
![C code: none](https://img.shields.io/badge/C%20code-none-3d5fe0)

pqmsg is a messaging server and client SDKs, written entirely in Rust, that
you host yourself. Messages are end-to-end encrypted, and every key exchange,
between client and server as well as between the two people talking, combines
X25519 with **ML-KEM-768**, the post-quantum standard (FIPS 203). Someone who
records the traffic today and builds a quantum computer later still cannot
read it.

There is no third party in the loop. No push service, no hosted database, no
phone numbers. The server is a single static binary of about 1 MB with its
own storage engine. The Docker image, with the web demo inside, is 4.5 MB.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/demo-dark.gif">
    <img src="docs/media/demo-light.gif" alt="Alice and Bob chat in the browser while the middle column shows every encrypted frame crossing the wire, labelled ML-KEM and ML-DSA" width="900">
  </picture>
  <br><sub>The live demo: two browsers, one server, and what the wire carries. Full-quality video: <a href="docs/media/demo-dark.mp4">dark</a>, <a href="docs/media/demo-light.mp4">light</a>.</sub>
</p>

## Why

**Harvest now, decrypt later.** Traffic recorded today can be stored until a
quantum computer can break X25519 and RSA. Messages that must stay private
for years need post-quantum key exchange now. pqmsg uses it everywhere, and
always next to X25519, so it stays secure if either one holds.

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
yourself: `docker compose up -d`.

**From source** (Rust 1.88 or newer, nothing else):

```sh
cargo install --git https://github.com/mgolcu00/pqmsg pqmsg-server pqmsg-cli
pqmsgd
```

```text
  pqmsgd 0.1.0  post-quantum messaging server

  listening     ws://0.0.0.0:7400
  fingerprint   iz5ej idxmd agret 275tz ss4z2 ednal bo
  data          ./data
  crypto        X25519+ML-KEM-768 transport, PQXDH + ML-KEM ratchet end to end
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
  <img alt="Alice and Bob each hold a post-quantum link to pqmsgd; end-to-end encryption runs over both." src="docs/media/architecture-light.svg" width="880">
</picture>

pqmsg encrypts twice.

**The link.** Every connection starts with a four-message handshake in the
style of Noise. It mixes two X25519 agreements and two ML-KEM-768
encapsulations into the session keys: one pair with the server's long-term
keys, which proves the server is the one you pinned, and one pair with
throwaway keys for forward secrecy. The client proves who it is with an
Ed25519 + ML-DSA-65 signature over the transcript, sent encrypted, so a
watcher on the network does not even learn which user connected. No TLS
certificates are needed; put a TLS proxy in front only if browsers load the
page over HTTPS.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/transport-dark.svg">
  <img alt="The transport handshake: ServerHello, ClientHello, ServerReply, ClientAuth." src="docs/media/transport-light.svg" width="880">
</picture>

**End to end.** To write to Bob for the first time, Alice fetches his
signed prekeys and runs **PQXDH**: four X25519 agreements and one ML-KEM-768
encapsulation feed a single session key.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/pqxdh-dark.svg">
  <img alt="PQXDH: DH1 to DH4 and an ML-KEM shared secret go through HKDF to make SK." src="docs/media/pqxdh-light.svg" width="880">
</picture>

From there a **Double Ratchet** takes over, with one change: each time the
conversation changes direction, the reply also carries a fresh ML-KEM-768
encapsulation, mixed into the root key next to the new X25519 secret. Old
messages stay closed after their keys are deleted, and a stolen device state
goes stale at the next reply, even for an attacker with a quantum computer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/ratchet-dark.svg">
  <img alt="The ML-KEM ratchet: each reply mixes X25519 and ML-KEM into the root key." src="docs/media/ratchet-light.svg" width="880">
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

**Web / TypeScript** (`sdk/web`): the same engine as WebAssembly, about 200 KB gzipped.

```ts
import { PqmsgClient } from "pqmsg";

const alice = await PqmsgClient.connect("ws://localhost:7400");
await alice.setHandle("alice");
alice.on("message", (m) => console.log(m.fromHandle, m.text));
await alice.send("@bob", "hello from the post-quantum side");
```

Build it with `scripts/build-web.sh`; see [sdk/web](sdk/web/README.md).

**Anything else.** `pqmsg_client::Engine` is the whole client as a state
machine with no I/O: give it the WebSocket frames you receive, send the ones
it hands you, and read its events. The tokio client and the wasm SDK are two
small hosts around it. Swift and Kotlin hosts are next on the roadmap.

## Performance

Measured on a MacBook Pro with an Apple M5 Max (`pqmsg bench`, one core):

| Operation | Time | Per second |
|---|---|---|
| ML-KEM-768 encapsulate | 26 µs | 38,000 |
| ML-KEM-768 decapsulate | 32 µs | 31,000 |
| Ed25519 + ML-DSA-65 sign | 105 µs | 9,500 |
| Full link handshake, both ends | 718 µs | 1,390 |
| PQXDH session start | 157 µs | 6,360 |
| Ratchet message, encrypt + decrypt | 3.8 µs | 262,000 |
| Ratchet turn with ML-KEM, both directions | 256 µs | 3,900 |

End to end through the server (`examples/load.rs`): 400 clients on the same
machine, each message encrypted, written to disk, delivered, decrypted,
answered with a receipt and acknowledged:

| Durability | Throughput | Latency p50 / p99 |
|---|---|---|
| `fsync` on every group commit (default) | 12,000 messages/s | 23 ms / 44 ms |
| `--sync never` | 24,900 messages/s | 10 ms / 31 ms |

The server idles at 3 MB of memory. Each user costs about 125 KB, almost all of
it ML-KEM prekeys and their ML-DSA signatures, and the whole dataset is kept in
memory. The post-quantum keys have a price on the wire too: a 200-byte message
is 2.5 KB, because every ratchet header carries an ML-KEM public key and
ciphertext.

## Security

pqmsg 0.1 **has not been audited**. It is built from standard primitives and
well-studied designs, but the way it combines them is new. Read
[SECURITY.md](SECURITY.md) for the threat model: what is protected, what is
not (metadata, first contact), and how to report a problem.

## Project layout

```text
crates/
  pqmsg-proto    wire format: strict binary codec, frames, WebSocket codec   (no dependencies)
  pqmsg-crypto   ML-KEM, ML-DSA, link handshake, PQXDH, ML-KEM Double Ratchet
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
- Smaller post-quantum overhead: a sparser ML-KEM schedule in the ratchet, and
  one signature per batch of PQ prekeys
- Encrypted client state at rest
- An external audit

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your
choice. The Anybody typeface in `assets/fonts` and `web` is under the SIL Open
Font License.
