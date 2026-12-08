# pqmsg for the browser

The pqmsg client, compiled from Rust to WebAssembly, with a small TypeScript
layer for the WebSocket, storage, promises and events. The post-quantum
handshake, PQXDH and the ratchet all run inside the wasm module
(about 210 KB gzipped).

Messages arrive at least once: a message stays in the stored state until a
`"message"` listener has seen it (messages that arrive before you add a
listener wait for one), so it survives a closed tab. Use `m.id` to drop the
rare duplicate.

## Build

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130
../../scripts/build-web.sh
```

This writes `pkg/` (the wasm module and its bindings) and `dist/` (the SDK).

## Use

```ts
import { PqmsgClient, localStorageStore } from "pqmsg";

const client = await PqmsgClient.connect("ws://localhost:7400", {
  store: localStorageStore("pqmsg"), // the default; bring your own StateStore to encrypt it
});

await client.setHandle("alice");

client.on("message", (m) => console.log(`${m.fromHandle}: ${m.text}`));
client.on("delivered", (d) => console.log("delivered", d.messageId));
client.on("contactChanged", (c) => console.warn(`@${c.handle} has a new identity; verify it`));

const id = await client.send("@bob", "hello from the post-quantum side");
await client.sendGroup({ name: "lattice club", members: [bobId, carolId] }, "hi all");

console.log(client.safetyNumber(bobId)); // compare with Bob out of band
```

| Member | What it does |
|---|---|
| `PqmsgClient.connect(url, options)` | loads the wasm, restores or creates an identity, runs the handshake |
| `setHandle(handle)` | claims `@handle` on the server |
| `send(to, text)` | sends to `@handle` or `id:<user id>`; resolves with the message id |
| `sendGroup({ id?, name, members }, text)` | one pairwise-encrypted copy per member |
| `lookup(who)` | finds a user id by handle |
| `safetyNumber(userId)` | the 60-digit number to compare with a contact |
| `on(event, handler)` | `connected`, `disconnected`, `message`, `delivered`, `serverPinned`, `contactChanged`, `undecryptable`, `frame` |
| `close()` | closes the connection and stops reconnecting |

Options: `store` (where state lives), `wasm` (where to load the module
from), `receipts` (send delivery receipts, default on), `reconnect` (default
on) and `onFrame` (see every frame from the first handshake message on, as
the demo does).

The client reconnects by itself, saves its state before it sends anything
that depends on it, and pins the server's key fingerprint on first connect.

## Browsers and TLS

pqmsg encrypts the link itself, so `ws://` is fine on a local network. A page
served over `https://` may only open `wss://` sockets: put a TLS proxy
(Caddy, nginx) in front of `pqmsgd` for that.
