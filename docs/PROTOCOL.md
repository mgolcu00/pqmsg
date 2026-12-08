# The pqmsg protocol, version 2

This document describes what the code in `crates/pqmsg-crypto` and
`crates/pqmsg-proto` does, byte for byte where it matters. If the two
disagree, the code is right and this file has a bug.

pqmsg has two layers of encryption:

1. **The link** between each client and the server: a handshake that mixes
   P-384, ML-KEM-1024 and HQC-256 secrets, then ChaCha20-Poly1305 frames. It
   hides everything, including who is connecting, from the network.
2. **End to end** between two clients: PQXDH with all three to start a
   session, then a Double Ratchet that mixes fresh P-384 and ML-KEM-1024
   secrets into every turn. The server only ever stores and forwards this
   ciphertext.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/architecture-dark.svg">
  <img alt="Alice and Bob each hold a link to pqmsgd built from three kinds of math; end-to-end encryption runs over both." src="media/architecture-light.svg">
</picture>

## Three kinds of mathematics

Version 1 combined X25519 with ML-KEM-768: one elliptic curve and one
structured lattice. In late 2026 both families were questioned at once.
Anthropic published AI-found quantum algorithms for the module-lattice
problems under ML-KEM and ML-DSA (impractical at real sizes, but they
"lower our long-term confidence in structured lattices"); Anthropic and
OpenAI reported undisclosed weaknesses in some deployed cryptography; and the
NSA asked for an immediate transition to post-quantum cryptography.
None of this breaks pqmsg 0.1, but it shows how a two-legged design can end
up with both legs under review.

Version 2 therefore derives every session from three unrelated hardness
assumptions, so that one breakthrough, or two, is not enough:

| Family | Algorithm | Hard problem |
|---|---|---|
| Elliptic curves | P-384 ECDH | discrete logarithms on a 384-bit curve |
| Structured lattices | ML-KEM-1024 | Module-LWE |
| Error-correcting codes | HQC-256 | decoding random quasi-cyclic codes |

All three sit at the highest standard security levels (P-384 and NIST
category 5), the levels the NSA's CNSA 2.0 suite asks for. HQC is NIST's
second, independent KEM standard (FIPS 207), chosen as a backup to ML-KEM
for exactly this case.

Where each family is used:

| | P-384 | ML-KEM-1024 | HQC-256 |
|---|---|---|---|
| Link handshake | 2 agreements | 2 encapsulations | 1 encapsulation |
| PQXDH (session start) | 3 or 4 agreements | 1 encapsulation | 1 encapsulation |
| Every ratchet turn | 1 agreement | 1 encapsulation | inherited from the root |
| Signatures | ECDSA | ML-DSA-87 | (none) |

HQC is used where a session begins, not on every turn: its keys and
ciphertexts are 7 and 14 KB. The ratchet's root key is a chain that starts
from the PQXDH secret, so every later key depends on the HQC secret too. An
attacker who only records traffic needs that secret to follow the chain.
Healing after a device compromise relies on the per-turn P-384 and
ML-KEM-1024 steps.

## Primitives

| Purpose | Algorithm | Crate |
|---|---|---|
| Key agreement | P-384 ECDH (SEC 1, NIST SP 800-186) | `p384` |
| Key encapsulation | ML-KEM-1024 (FIPS 203) | `ml-kem` |
| Key encapsulation | HQC-256 (FIPS 207 draft, HQC 5.0) | `hqc-kem` |
| Signatures | ECDSA P-384 with SHA-384 (RFC 6979) and ML-DSA-87 (FIPS 204), both required | `p384`, `ml-dsa` |
| AEAD | ChaCha20-Poly1305 (RFC 8439) | `chacha20poly1305` |
| Hash, KDF, MAC | SHA-256, HKDF-SHA-256, HMAC-SHA-256 | `sha2`, `hkdf`, `hmac` |

Every crate is pure Rust, and all come from the RustCrypto project.
Private keys are kept small: ML-KEM keys as their 64-byte seed (FIPS 203
section 7.1), HQC keys as their 32-byte seed, ML-DSA keys as their 32-byte
seed, P-384 keys as their 48-byte scalar.

**P-384 points** travel SEC1-compressed (49 bytes). A peer's point is
accepted only in compressed form (tag `0x02` or `0x03`), so every key has one
encoding, and only if it lies on the curve and is not the identity. ECDH
outputs the 48-byte x-coordinate.

**Hybrid signatures.** A signature is an ECDSA P-384 signature (96 bytes,
`r || s`) and an ML-DSA-87 signature over the same message,
`domain || 0x00 || message`, where `domain` is an ASCII label such as
`pqmsg/v2/signed-prekey`. Verification requires both. ECDSA signatures are
not unique (`s` and `n - s` both verify); pqmsg never uses a signature as an
identifier.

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

An identity is a hybrid signing key and a P-384 key:

```
PublicIdentity = ecdsa_pk[49] || bytes(mldsa87_pk[2592]) || p384_pk[49]
fingerprint    = SHA-256("pqmsg/v2/identity" || PublicIdentity)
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
h  = SHA-256("pqmsg/v2/safety-number" || min(fp_a, fp_b) || max(fp_a, fp_b))
h' = SHA-256(h)
60 digits = for each of 12 groups: 5 bytes of h (groups 1-6) or h' (7-12), as a 40-bit integer mod 100000
```

## Prekeys

To let others start a session while they are offline, a client publishes:

| Key | Signed | Use |
|---|---|---|
| Signed prekey: P-384 and HQC-256 | yes, `pqmsg/v2/signed-prekey`, message `varint(id) \|\| p384_pk[49] \|\| hqc_pk[7237]` | every session |
| Last-resort PQ prekey: ML-KEM-1024 | yes, `pqmsg/v2/pq-prekey`, message `varint(id) \|\| 0x01 \|\| pk[1568]` | when no one-time PQ prekey is left |
| One-time prekeys: P-384 | no | at most one session each |
| One-time PQ prekeys: ML-KEM-1024 | yes, as above with `0x00` | at most one session each |

The HQC key rides inside the signed prekey and is signed with it, so the
server cannot swap it. Clients keep the two previous signed prekeys after a
rotation, so sessions started just before it still work.

Clients upload 25 one-time keys of each kind at a time and top up when the
server holds fewer than 8. The server hands out one of each with every
bundle and deletes them. The `last_resort` flag is covered by the signature,
so the server cannot pass a reused key off as a one-time one.

A client checks every signature in a bundle and checks that the identity in it
hashes to the user id it asked for, before it uses anything.

## The link: transport handshake

The link is built like a Noise handshake with KEMs added. Both sides keep a
chaining key `ck` and a transcript hash `h`:

```
name = "pqmsg/v2/transport P-384+ML-KEM-1024+HQC-256 ChaCha20-Poly1305 SHA-256"
h = SHA-256(name); ck = h
MixHash(x):        h = SHA-256(h || x)
MixKey(ikm):       ck || k = HKDF(salt = ck, ikm, info = "pqmsg/v2/transport/mix", 64 bytes); n = 0
EncryptAndHash(p): c = ChaCha20-Poly1305(k, nonce(n), aad = h, p); n += 1; MixHash(c)
nonce(n)           = 0x00000000 || n as u64 little-endian
```

Every handshake message starts with the protocol version (`0x02`) and its
number. A version 1 peer is refused with a clear error.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/transport-dark.svg">
  <img alt="Four handshake messages; ClientHello mixes P-384, ML-KEM and HQC secrets, ServerReply mixes P-384 and ML-KEM." src="media/transport-light.svg">
</picture>

The server's static keys are a P-384 key `S`, an ML-KEM-1024 key `S_kem` and
an HQC-256 key `S_hqc`. Their fingerprint,
`base32(SHA-256("pqmsg/v2/server" || S || S_kem || S_hqc)[0..20])`, is what
clients pin (32 characters, shown in groups of five).

| # | Direction | Contents | Processing |
|---|---|---|---|
| 1 | server to client | `ServerHello { S, S_kem, S_hqc }` | client checks the pin, or pins it on first use; both: `MixHash(S)`, `MixHash(S_kem)`, `MixHash(S_hqc)` |
| 2 | client to server | `ClientHello { e, e_kem, ct_s, ct_h }` | `MixHash(e)`, `MixHash(e_kem)`, `MixKey(DH(e, S))`, `MixHash(ct_s)`, `MixKey(ss_s)`, `MixHash(ct_h)`, `MixKey(ss_h)` where `ct_s, ss_s = ML-KEM.Encaps(S_kem)` and `ct_h, ss_h = HQC.Encaps(S_hqc)` |
| 3 | server to client | `ServerReply { e', ct_e, confirm }` | `MixHash(e')`, `MixKey(DH(e', e))`, `MixHash(ct_e)`, `MixKey(ss_e)` where `ct_e, ss_e = ML-KEM.Encaps(e_kem)`; `confirm = EncryptAndHash("")` |
| 4 | client to server | `ClientAuth { sealed }` | `sealed = EncryptAndHash(PublicIdentity \|\| Sign("pqmsg/v2/transport/client-auth", h))` |

Then both split: `c2s || s2c = HKDF(salt = ck, ikm = h, info = "pqmsg/v2/transport/split", 64)`.

Why it holds up:

* The session keys depend on `DH(e, S)`, `ss_s`, `ss_h`, `DH(e', e)` and
  `ss_e`. A recording of the handshake stays sealed unless P-384, ML-KEM and
  HQC are all broken (or the server's static keys are stolen and P-384 and
  ML-KEM are broken).
* `confirm` can only be made by someone holding the private halves of `S`,
  `S_kem` and `S_hqc`, so the client knows it reached the pinned server before
  it sends anything about itself.
* The client signs the transcript hash, which covers every key of this run,
  so the proof cannot be replayed into another connection. It is sent
  encrypted: a passive observer does not learn who connected.
* `e` and `e_kem` are thrown away after the handshake (forward secrecy).

The handshake moves about 35 KB: the server's hello is 8.9 KB (mostly its
HQC key), the client's hello 17.6 KB (mostly the HQC ciphertext), the reply
1.6 KB and the client's signed proof 7.4 KB.

**Frames.** After the handshake every WebSocket binary message is one frame:
`ChaCha20-Poly1305(key, nonce(counter), aad = "", plaintext)`, with a
separate key and counter per direction. A dropped, replayed or reordered
frame fails to decrypt and ends the connection. Frames are at most 1 MiB.

## End to end: PQXDH

PQXDH follows Signal's PQXDH (revision 3) with this crate's encodings and
hybrid signatures, and adds an HQC encapsulation.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/pqxdh-dark.svg">
  <img alt="Four P-384 results, an ML-KEM-1024 secret and an HQC-256 secret go into HKDF to make the session key SK." src="media/pqxdh-light.svg">
</picture>

Alice fetches Bob's bundle and verifies it. With a fresh ephemeral key `EK_A`:

```
DH1 = P-384(IK_A, SPK_B)
DH2 = P-384(EK_A, IK_B)
DH3 = P-384(EK_A, SPK_B)
DH4 = P-384(EK_A, OPK_B)               only if Bob had a one-time prekey left
CT1, SS1 = ML-KEM-1024.Encaps(PQPK_B)  the one-time PQ prekey, or the last-resort one
CT2, SS2 = HQC-256.Encaps(HQCPK_B)     the HQC key in Bob's signed prekey
SK = HKDF(salt = 0^32, ikm = 0xFF^48 || DH1 || DH2 || DH3 [|| DH4] || SS1 || SS2,
          info = "pqmsg/v2/pqxdh P-384 ML-KEM-1024 HQC-256 HKDF-SHA-256", 32 bytes)
AD = fingerprint(IK_A) || fingerprint(IK_B)
```

Her first message carries
`InitHeader { PublicIdentity_A, EK_A, spk_id, pq_id, opk_id?, CT1, CT2 }`.
She attaches it to every message until Bob answers, so that any of them can
start the session on his side. Bob looks up the prekeys by id, computes the
same `SK`, and deletes the one-time keys only after the first message
decrypts. He also checks that `PublicIdentity_A` hashes to the sender id the
server reported.

## End to end: the ML-KEM Double Ratchet

The ratchet is the Double Ratchet (Signal), on P-384, with one change: every
turn also runs an ML-KEM-1024 encapsulation, and the root key takes both
secrets.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/ratchet-dark.svg">
  <img alt="The root key starts from PQXDH (with HQC) and advances each turn; replies mix P-384 and ML-KEM secrets; each chain yields one-use message keys." src="media/ratchet-light.svg">
</picture>

```
KDF_RK(rk, dh, ss?): rk' || ck = HKDF(salt = rk, ikm = dh || 0x00            (no KEM secret)
                                                 or dh || 0x01 || ss, info = "pqmsg/v2/ratchet/root", 64)
KDF_CK(ck):          ck' = HMAC(ck, 0x02); mk = HMAC(ck, 0x01)
message keys:        key || nonce = HKDF(salt = 0^32, ikm = mk, info = "pqmsg/v2/ratchet/message", 44)
encryption:          ChaCha20-Poly1305(key, nonce, aad = AD || Header, plaintext)
```

A header is `Header { dh[49], bytes(kem_pk[1568]), optional(bytes(kem_ct[1568])), pn, n }`:
the sender's ratchet keys, the KEM ciphertext for this chain if there is
one, the length of the previous chain and the message number.

**Turning.** When a message arrives with a new `dh`, the receiver:

1. stores the keys it skipped in the old chain (at most 1000 per chain, 2000 in all);
2. `ss_recv = Decaps(own kem key, kem_ct)`;
3. `rk, ckr = KDF_RK(rk, DH(own dh, their dh), ss_recv)`;
4. makes a new P-384 key and a new ML-KEM key;
5. `kem_ct, ss_send = Encaps(their kem_pk)`;
6. `rk, cks = KDF_RK(rk, DH(new dh, their dh), ss_send)`.

The `kem_ct` from step 5 goes into every header of the new chain. The first
chain of a session (Alice's, keyed from PQXDH) has no `kem_ct`: SK already
contains ML-KEM and HQC secrets. After that a turn without `kem_ct` is
refused whenever the receiver holds a KEM key, so an attacker cannot strip
the post-quantum step.

**Properties.** Message keys are used once and deleted (forward secrecy).
Each turn mixes new P-384 and ML-KEM secrets into the root key, so after a
compromise of a device's state, the conversation heals at the next turn
against an attacker who cannot break both (post-compromise security).
Decryption is all-or-nothing: if a message fails to authenticate, the state is
left exactly as it was.

**Cost.** Every message carries the sender's ML-KEM public key and the
chain's ciphertext, so that any single message can start a chain. A
200-byte text is 3,412 bytes on the wire; the first message of a session,
which also carries the PQXDH header with its HQC ciphertext, is 20,580
bytes. A sparser schedule is on the roadmap.

## Envelopes and payloads

The server's opaque `body` is an envelope:

```
Envelope = 0x02 (version) || 0x01 || InitHeader || RatchetMessage      first messages
         | 0x02 (version) || 0x02 || RatchetMessage                    after that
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
only after the recipient acknowledges it. Clients save their ratchet state,
and the decrypted message in an inbox inside that state, before they send
the acknowledgement. A message leaves the inbox once the application has
it, so delivery to the application is at least once.

## Storage

The server keeps everything in an ordered key-value store
(`crates/pqmsg-store`): an in-memory map made durable by an append-only log
of checksummed batches. Concurrent writes are grouped and flushed with one
`fsync` (group commit). On start the log is replayed up to the last intact
record. When the log grows to four times the live data, it is rewritten.

```
u/<id>          user: identity, handle, created_at
h/<handle>      id
k/<id>/s        signed prekey (P-384 + HQC)   k/<id>/p   last-resort PQ prekey
o/<id>/<n>      one-time prekeys              q/<id>/<n> one-time PQ prekeys
c/<id>          counters
m/<id>/<seq>    queued ciphertext
```

Limits: 10,000 queued messages per user, 100 requests per second per
connection (bursts to 300).

## Upgrading from version 1

Version 2 changes every key type, so nothing carries over. When `pqmsgd` 0.2
finds a 0.1 data directory, it moves `server.key` and `pqmsg.db` into
`pqmsg-0.1/` inside it, untouched, and starts with new keys; users register
again. Clients refuse a 0.1 state with a message that says so, and a 0.1
client and a 0.2 server refuse each other at the first handshake message.
