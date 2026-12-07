# The pqmsg protocol, version 1

This document describes what the code in `crates/pqmsg-crypto` and
`crates/pqmsg-proto` does, byte for byte where it matters. If the two
disagree, the code is right and this file has a bug.

pqmsg has two layers of encryption:

1. **The link** between each client and the server: a hybrid X25519 +
   ML-KEM-768 handshake, then ChaCha20-Poly1305 frames. It hides everything,
   including who is connecting, from the network.
2. **End to end** between two clients: PQXDH to start a session, then a
   Double Ratchet that mixes a fresh ML-KEM-768 secret into every turn. The
   server only ever stores and forwards this ciphertext.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/architecture-dark.svg">
  <img alt="Alice and Bob each hold a post-quantum link to pqmsgd; end-to-end encryption runs over both." src="media/architecture-light.svg">
</picture>

## Primitives

| Purpose | Algorithm | Crate |
|---|---|---|
| Key encapsulation | ML-KEM-768 (FIPS 203) | `ml-kem` |
| Key agreement | X25519 (RFC 7748) | `x25519-dalek` |
| Signatures | Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204), both required | `ed25519-dalek`, `ml-dsa` |
| AEAD | ChaCha20-Poly1305 (RFC 8439) | `chacha20poly1305` |
| Hash, KDF, MAC | SHA-256, HKDF-SHA-256, HMAC-SHA-256 | `sha2`, `hkdf`, `hmac` |

Every crate is pure Rust. ML-KEM private keys are kept as their 64-byte seed
(FIPS 203 section 7.1), ML-DSA private keys as their 32-byte seed. X25519
outputs that are all zero (a low-order peer key) are rejected.

**Hybrid signatures.** A signature is an Ed25519 signature and an ML-DSA-65
signature over the same message, `domain || 0x00 || message`, where `domain`
is an ASCII label such as `pqmsg/v1/signed-prekey`. Verification requires
both. Ed25519 uses strict verification.

## Encoding

All structures use one strict binary encoding (`pqmsg_proto::codec`):

* integers are unsigned LEB128 varints, and non-minimal encodings are rejected;
* byte strings and lists are prefixed with their length as a varint;
* fixed-size fields (keys, hashes) are written raw;
* an optional value is a `0` byte, or a `1` byte followed by the value;
* decoding a whole value fails if any byte is left over.

Every length is checked against the remaining input before anything is
allocated.

## Identity

An identity is a hybrid signing key and an X25519 key:

```
PublicIdentity = ed25519_pk[32] || bytes(mldsa65_pk[1952]) || x25519_pk[32]
fingerprint    = SHA-256("pqmsg/v1/identity" || PublicIdentity)
user id        = fingerprint[0..16]
```

A user id is never assigned by the server: it is derived from the keys, so the
server cannot give one user's id to another. Its text form is lowercase
base32 without padding (26 characters).

**Handles** (`@alice`) are a convenience the server keeps: 3 to 32 characters
of `a-z 0-9 _ -`, starting with a letter, first come first served. Clients
remember which identity a handle pointed to and raise a `ContactChanged`
warning if the server later points it elsewhere.

**Safety numbers** let two people confirm that no one sits between them:

```
h  = SHA-256("pqmsg/v1/safety-number" || min(fp_a, fp_b) || max(fp_a, fp_b))
h' = SHA-256(h)
60 digits = for each of 12 groups: 5 bytes of h (groups 1-6) or h' (7-12), as a 40-bit integer mod 100000
```

## Prekeys

To let others start a session while they are offline, a client publishes:

| Key | Signed | Use |
|---|---|---|
| Signed prekey: X25519 | yes, `pqmsg/v1/signed-prekey`, message `varint(id) \|\| pk` | every session |
| Last-resort PQ prekey: ML-KEM-768 | yes, `pqmsg/v1/pq-prekey`, message `varint(id) \|\| 0x01 \|\| pk` | when no one-time PQ prekey is left |
| One-time prekeys: X25519 | no | at most one session each |
| One-time PQ prekeys: ML-KEM-768 | yes, as above with `0x00` | at most one session each |

Clients upload 25 one-time keys of each kind at a time and top up when the
server holds fewer than 8. The server hands out one of each with every
bundle and deletes them. The `last_resort` flag is covered by the signature,
so the server cannot pass a reused key off as a one-time one.

A client checks every signature in a bundle and checks that the identity in it
hashes to the user id it asked for, before it uses anything.

## The link: transport handshake

The link is built like a Noise handshake with a KEM added to each step. Both
sides keep a chaining key `ck` and a transcript hash `h`:

```
name = "pqmsg/v1/transport X25519+ML-KEM-768 ChaCha20-Poly1305 SHA-256"
h = SHA-256(name); ck = h
MixHash(x):        h = SHA-256(h || x)
MixKey(ikm):       ck || k = HKDF(salt = ck, ikm, info = "pqmsg/v1/transport/mix", 64 bytes); n = 0
EncryptAndHash(p): c = ChaCha20-Poly1305(k, nonce(n), aad = h, p); n += 1; MixHash(c)
nonce(n)           = 0x00000000 || n as u64 little-endian
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/transport-dark.svg">
  <img alt="Four handshake messages; ClientHello and ServerReply each mix an X25519 and an ML-KEM secret." src="media/transport-light.svg">
</picture>

The server's static keys are an X25519 key `S` and an ML-KEM-768 key `S_kem`.
Their fingerprint, `base32(SHA-256("pqmsg/v1/server" || S || S_kem)[0..20])`,
is what clients pin (32 characters, shown in groups of five).

| # | Direction | Contents | Processing |
|---|---|---|---|
| 1 | server to client | `ServerHello { S, S_kem }` | client checks the pin, or pins it on first use; both: `MixHash(S)`, `MixHash(S_kem)` |
| 2 | client to server | `ClientHello { e, e_kem, ct_s }` | `MixHash(e)`, `MixHash(e_kem)`, `MixKey(DH(e, S))`, `MixHash(ct_s)`, `MixKey(ss_s)` where `ct_s, ss_s = Encaps(S_kem)` |
| 3 | server to client | `ServerReply { e', ct_e, confirm }` | `MixHash(e')`, `MixKey(DH(e', e))`, `MixHash(ct_e)`, `MixKey(ss_e)` where `ct_e, ss_e = Encaps(e_kem)`; `confirm = EncryptAndHash("")` |
| 4 | client to server | `ClientAuth { sealed }` | `sealed = EncryptAndHash(PublicIdentity \|\| Sign("pqmsg/v1/transport/client-auth", h))` |

Then both split: `c2s || s2c = HKDF(salt = ck, ikm = h, info = "pqmsg/v1/transport/split", 64)`.

Why it holds up:

* The session keys depend on `DH(e, S)`, `ss_s`, `DH(e', e)` and `ss_e`. A
  recording of the handshake stays sealed unless both X25519 and ML-KEM-768
  are broken.
* `confirm` can only be made by someone holding both `S` and `S_kem`'s
  private keys, so the client knows it reached the pinned server before it
  sends anything about itself.
* The client signs the transcript hash, which covers every key of this run,
  so the proof cannot be replayed into another connection. It is sent
  encrypted: a passive observer does not learn who connected.
* `e` and `e_kem` are thrown away after the handshake (forward secrecy).

**Frames.** After the handshake every WebSocket binary message is one frame:
`ChaCha20-Poly1305(key, nonce(counter), aad = "", plaintext)`, with a
separate key and counter per direction. A dropped, replayed or reordered
frame fails to decrypt and ends the connection. Frames are at most 1 MiB.

## End to end: PQXDH

PQXDH follows Signal's PQXDH (revision 3) with this crate's encodings and
hybrid signatures.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/pqxdh-dark.svg">
  <img alt="Four X25519 results and one ML-KEM-768 shared secret go into HKDF to make the session key SK." src="media/pqxdh-light.svg">
</picture>

Alice fetches Bob's bundle and verifies it. With a fresh ephemeral key `EK_A`:

```
DH1 = X25519(IK_A, SPK_B)
DH2 = X25519(EK_A, IK_B)
DH3 = X25519(EK_A, SPK_B)
DH4 = X25519(EK_A, OPK_B)             only if Bob had a one-time prekey left
CT, SS = ML-KEM-768.Encaps(PQPK_B)    the one-time PQ prekey, or the last-resort one
SK = HKDF(salt = 0^32, ikm = 0xFF^32 || DH1 || DH2 || DH3 [|| DH4] || SS,
          info = "pqmsg/v1/pqxdh X25519 ML-KEM-768 HKDF-SHA-256", 32 bytes)
AD = fingerprint(IK_A) || fingerprint(IK_B)
```

Her first message carries `InitHeader { PublicIdentity_A, EK_A, spk_id, pq_id, opk_id?, CT }`.
She attaches it to every message until Bob answers, so that any of them can
start the session on his side. Bob looks up the prekeys by id, computes the
same `SK`, and deletes the one-time keys only after the first message
decrypts. He also checks that `PublicIdentity_A` hashes to the sender id the
server reported.

## End to end: the ML-KEM Double Ratchet

The ratchet is the Double Ratchet (Signal) with one change: every turn also
runs an ML-KEM-768 encapsulation, and the root key takes both secrets.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/ratchet-dark.svg">
  <img alt="The root key advances each turn; replies mix X25519 and ML-KEM secrets; each chain yields one-use message keys." src="media/ratchet-light.svg">
</picture>

```
KDF_RK(rk, dh, ss?): rk' || ck = HKDF(salt = rk, ikm = dh || 0x00            (no KEM secret)
                                                 or dh || 0x01 || ss, info = "pqmsg/v1/ratchet/root", 64)
KDF_CK(ck):          ck' = HMAC(ck, 0x02); mk = HMAC(ck, 0x01)
message keys:        key || nonce = HKDF(salt = 0^32, ikm = mk, info = "pqmsg/v1/ratchet/message", 44)
encryption:          ChaCha20-Poly1305(key, nonce, aad = AD || Header, plaintext)
```

A header is `Header { dh[32], bytes(kem_pk[1184]), kem_ct?[1088], pn, n }`:
the sender's ratchet keys, the KEM ciphertext for this chain if there is
one, the length of the previous chain and the message number.

**Turning.** When a message arrives with a new `dh`, the receiver:

1. stores the keys it skipped in the old chain (at most 1000 per chain, 2000 in all);
2. `ss_recv = Decaps(own kem key, kem_ct)`;
3. `rk, ckr = KDF_RK(rk, DH(own dh, their dh), ss_recv)`;
4. makes a new X25519 key and a new ML-KEM key;
5. `kem_ct, ss_send = Encaps(their kem_pk)`;
6. `rk, cks = KDF_RK(rk, DH(new dh, their dh), ss_send)`.

The `kem_ct` from step 5 goes into every header of the new chain. The first
chain of a session (Alice's, keyed from PQXDH) has no `kem_ct`: SK already
contains an ML-KEM secret. After that a turn without `kem_ct` is refused
whenever the receiver holds a KEM key, so an attacker cannot strip the
post-quantum step.

**Properties.** Message keys are used once and deleted (forward secrecy).
Each turn mixes new X25519 and ML-KEM secrets into the root key, so after a
compromise of a device's state, the conversation heals at the next turn
against an attacker who cannot break both (post-compromise security).
Decryption is all-or-nothing: if a message fails to authenticate, the state is
left exactly as it was.

**Cost.** Every message carries the sender's ML-KEM public key and the
chain's ciphertext, so that any single message can start a chain. A
200-byte text is 2,531 bytes on the wire. A sparser schedule is on the roadmap.

## Envelopes and payloads

The server's opaque `body` is an envelope:

```
Envelope = 0x01 (version) || 0x01 || InitHeader || RatchetMessage      first messages
         | 0x01 (version) || 0x02 || RatchetMessage                    after that
RatchetMessage = Header || bytes(ciphertext)
```

The ratchet plaintext is a payload, padded so that its length is a multiple
of 64 bytes:

```
Payload = kind (1 = text, 2 = delivery receipt) || id[16] || varint(sent_at_ms)
          || bytes(body) || optional(Group) || pad_len || 0x00 * pad_len
Group   = id[16] || bytes(name) || list(user id)
```

Groups are a client-side idea: the sender encrypts the payload separately
for each member over their pairwise sessions. The server sees separate
messages and cannot tell that they belong together.

## Frames inside the link

Clients send `ClientFrame { varint(request id), Request }`; the server answers
each with `Response { id, Ok(Reply) | Err(code, message) }`, and pushes
`Welcome` once and `Deliver` for each queued message.

| Request | Effect |
|---|---|
| `SetHandle { handle }` | claim a handle |
| `PublishKeys { signed?, pq?, one_time[], pq_one_time[] }` | upload prekeys (at most 200 per kind per upload, 500 stored) |
| `FetchBundle { handle or id }` | get a bundle; takes one one-time key of each kind |
| `Lookup { handle or id }` | id and identity, consuming nothing |
| `Send { to, body }`, `SendMany { [(to, body)] }` | queue ciphertext (at most 256 KiB each, 256 recipients) |
| `Ack { seq }` | delete everything queued up to `seq` |
| `KeyCount`, `Ping` | housekeeping |

A message is written to disk before the sender gets `Queued`, and deleted
only after the recipient acknowledges it. Clients save their ratchet state
before they send the acknowledgement.

## Storage

The server keeps everything in an ordered key-value store
(`crates/pqmsg-store`): an in-memory map made durable by an append-only log
of checksummed batches. Concurrent writes are grouped and flushed with one
`fsync` (group commit). On start the log is replayed up to the last intact
record. When the log grows to four times the live data, it is rewritten.

```
u/<id>          user: identity, handle, created_at
h/<handle>      id
k/<id>/s        signed prekey           k/<id>/p   last-resort PQ prekey
o/<id>/<n>      one-time prekeys        q/<id>/<n> one-time PQ prekeys
c/<id>          counters
m/<id>/<seq>    queued ciphertext
```

Limits: 10,000 queued messages per user, 100 requests per second per
connection (bursts to 300).
