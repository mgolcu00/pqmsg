//! Everything the server keeps, on top of the embedded store.
//!
//! Key layout (all ids are 16 raw bytes, numbers are big-endian u64 so
//! that keys sort in numeric order):
//!
//! ```text
//! u/<id>            user record: identity, handle, created_at
//! h/<handle>        id
//! k/<id>/s          signed P-384 + HQC-256 prekey
//! k/<id>/p          signed ML-KEM-1024 last-resort prekey
//! o/<id>/<n>        one-time P-384 prekeys
//! q/<id>/<n>        one-time ML-KEM-1024 prekeys
//! c/<id>            counters: next prekey number, next message sequence
//! m/<id>/<seq>      queued end-to-end ciphertext for <id>
//! ```

use std::io;

use pqmsg_crypto::keys::PublicIdentity;
use pqmsg_proto::wire::{Bundle, Delivery, ErrorCode, KeyUpload, MAX_PREKEYS, UserRef, valid_handle};
use pqmsg_proto::{Decode, Encode, Reader, UserId, Writer, codec};
use pqmsg_store::{Store, Tx};
use tokio::sync::oneshot;

/// Most one-time prekeys of each kind kept per user.
pub const MAX_STORED_PREKEYS: usize = 500;
/// Most queued messages per recipient.
pub const MAX_QUEUED: usize = 10_000;

pub type Fail = (ErrorCode, String);

fn fail(code: ErrorCode, msg: impl Into<String>) -> Fail {
    (code, msg.into())
}

/// Resolves once a write is on disk.
pub struct Durable(oneshot::Receiver<io::Result<()>>);

impl Durable {
    pub async fn wait(self) -> io::Result<()> {
        self.0.await.unwrap_or_else(|_| Err(io::Error::other("store writer stopped")))
    }
}

fn durable() -> (Option<pqmsg_store::Done>, Durable) {
    let (tx, rx) = oneshot::channel();
    (
        Some(Box::new(move |r| {
            let _ = tx.send(r);
        })),
        Durable(rx),
    )
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: UserId,
    pub identity: Vec<u8>,
    pub handle: Option<String>,
    pub created_at: u64,
}

impl Encode for User {
    fn encode(&self, w: &mut Writer) {
        w.bytes(&self.identity)
            .opt(self.handle.as_deref(), |w, h| {
                w.str(h);
            })
            .u64(self.created_at);
    }
}

impl User {
    fn decode(id: UserId, bytes: &[u8]) -> codec::Result<Self> {
        let mut r = Reader::new(bytes);
        let u = Self {
            id,
            identity: r.bytes()?.to_vec(),
            handle: r.opt(|r| r.str_max(64).map(str::to_owned))?,
            created_at: r.u64()?,
        };
        r.finish()?;
        Ok(u)
    }
}

#[derive(Default, Clone, Copy)]
struct Counters {
    prekey: u64,
    seq: u64,
}

fn key(prefix: &[u8], id: &UserId, suffix: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + 16 + suffix.len());
    k.extend_from_slice(prefix);
    k.extend_from_slice(&id.0);
    k.extend_from_slice(suffix);
    k
}

fn num_key(prefix: &[u8], id: &UserId, n: u64) -> Vec<u8> {
    let mut k = key(prefix, id, b"/");
    k.extend_from_slice(&n.to_be_bytes());
    k
}

fn handle_key(h: &str) -> Vec<u8> {
    [b"h/".as_slice(), h.as_bytes()].concat()
}

fn get_counters(tx: &Tx<'_>, id: &UserId) -> Counters {
    tx.get(&key(b"c/", id, b""))
        .and_then(|v| {
            let mut r = Reader::new(&v);
            Some(Counters { prekey: r.u64().ok()?, seq: r.u64().ok()? })
        })
        .unwrap_or_default()
}

fn put_counters(tx: &mut Tx<'_>, id: &UserId, c: Counters) {
    let mut w = Writer::new();
    w.u64(c.prekey).u64(c.seq);
    tx.put(key(b"c/", id, b""), w.into_bytes());
}

fn encode_delivery(d: &Delivery) -> Vec<u8> {
    d.to_bytes()
}

#[derive(Clone)]
pub struct Db {
    store: Store,
}

impl Db {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn user(&self, id: &UserId) -> Option<User> {
        self.store.get(&key(b"u/", id, b"")).and_then(|v| User::decode(*id, &v).ok())
    }

    pub fn user_count(&self) -> usize {
        self.store.count(b"u/")
    }

    /// Records a user the first time they connect. The id is derived from
    /// the identity, so a user record can never be taken over.
    pub fn ensure_user(&self, identity: &PublicIdentity, now: u64) -> (User, Option<Durable>) {
        let id = identity.user_id();
        if let Some(u) = self.user(&id) {
            return (u, None);
        }
        let user = User { id, identity: identity.to_bytes(), handle: None, created_at: now };
        let (done, wait) = durable();
        let user = self.store.transact(
            |tx| match tx.get(&key(b"u/", &id, b"")) {
                Some(v) => User::decode(id, &v).unwrap_or(user),
                None => {
                    tx.put(key(b"u/", &id, b""), user.to_bytes());
                    user
                }
            },
            done,
        );
        (user, Some(wait))
    }

    fn resolve(&self, tx: &Tx<'_>, who: &UserRef) -> Result<User, Fail> {
        let id = match who {
            UserRef::Id(id) => *id,
            UserRef::Handle(h) => {
                let v = tx.get(&handle_key(h)).ok_or_else(|| fail(ErrorCode::NotFound, format!("no user @{h}")))?;
                UserId::from_bytes(&v).map_err(|_| fail(ErrorCode::Internal, "bad handle record"))?
            }
        };
        let v = tx.get(&key(b"u/", &id, b"")).ok_or_else(|| fail(ErrorCode::NotFound, "no such user"))?;
        User::decode(id, &v).map_err(|_| fail(ErrorCode::Internal, "bad user record"))
    }

    pub fn set_handle(&self, id: &UserId, handle: &str) -> Result<Durable, Fail> {
        if !valid_handle(handle) {
            return Err(fail(
                ErrorCode::BadRequest,
                "handles are 3-32 characters: a-z, 0-9, '_' and '-', starting with a letter",
            ));
        }
        let (done, wait) = durable();
        self.store.transact(
            |tx| {
                if let Some(owner) = tx.get(&handle_key(handle)) {
                    if owner != id.0 {
                        return Err(fail(ErrorCode::HandleTaken, format!("@{handle} is taken")));
                    }
                    return Ok(());
                }
                let mut user = self.resolve(tx, &UserRef::Id(*id))?;
                if let Some(old) = user.handle.take() {
                    tx.delete(handle_key(&old));
                }
                user.handle = Some(handle.to_owned());
                tx.put(handle_key(handle), id.0.to_vec());
                tx.put(key(b"u/", id, b""), user.to_bytes());
                Ok(())
            },
            done,
        )?;
        Ok(wait)
    }

    pub fn publish(&self, id: &UserId, up: KeyUpload) -> Result<Durable, Fail> {
        if up.one_time.len() > MAX_PREKEYS || up.pq_one_time.len() > MAX_PREKEYS {
            return Err(fail(ErrorCode::TooLarge, "too many prekeys in one upload"));
        }
        let (done, wait) = durable();
        self.store.transact(
            |tx| {
                let have = (tx.count(&key(b"o/", id, b"/")), tx.count(&key(b"q/", id, b"/")));
                if have.0 + up.one_time.len() > MAX_STORED_PREKEYS || have.1 + up.pq_one_time.len() > MAX_STORED_PREKEYS
                {
                    return Err(fail(ErrorCode::TooLarge, format!("at most {MAX_STORED_PREKEYS} one-time keys")));
                }
                let mut c = get_counters(tx, id);
                if let Some(k) = up.signed_prekey {
                    tx.put(key(b"k/", id, b"/s"), k);
                }
                if let Some(k) = up.pq_prekey {
                    tx.put(key(b"k/", id, b"/p"), k);
                }
                for k in up.one_time {
                    c.prekey += 1;
                    tx.put(num_key(b"o/", id, c.prekey), k);
                }
                for k in up.pq_one_time {
                    c.prekey += 1;
                    tx.put(num_key(b"q/", id, c.prekey), k);
                }
                put_counters(tx, id, c);
                Ok(())
            },
            done,
        )?;
        Ok(wait)
    }

    /// A prekey bundle; takes one one-time key of each kind if there are any.
    pub fn fetch_bundle(&self, who: &UserRef) -> Result<(Bundle, Durable), Fail> {
        let (done, wait) = durable();
        let b = self.store.transact(
            |tx| {
                let user = self.resolve(tx, who)?;
                let id = user.id;
                let spk = tx.get(&key(b"k/", &id, b"/s"));
                let pq = tx.get(&key(b"k/", &id, b"/p"));
                let (Some(signed_prekey), Some(pq_prekey)) = (spk, pq) else {
                    return Err(fail(ErrorCode::NoKeys, "this user has not published keys yet"));
                };
                let mut take = |prefix: &[u8]| {
                    let first = tx.scan(&key(prefix, &id, b"/"), 1).pop()?;
                    tx.delete(first.0);
                    Some(first.1)
                };
                let one_time = take(b"o/");
                let pq_one_time = take(b"q/");
                Ok(Bundle {
                    user: id,
                    handle: user.handle,
                    identity: user.identity,
                    signed_prekey,
                    pq_prekey,
                    one_time,
                    pq_one_time,
                })
            },
            done,
        )?;
        Ok((b, wait))
    }

    pub fn lookup(&self, who: &UserRef) -> Result<User, Fail> {
        self.store.transact(|tx| self.resolve(tx, who), None)
    }

    pub fn key_count(&self, id: &UserId) -> (u32, u32) {
        (self.store.count(&key(b"o/", id, b"/")) as u32, self.store.count(&key(b"q/", id, b"/")) as u32)
    }

    /// Queues one payload per recipient. All recipients must exist.
    pub fn enqueue(
        &self,
        from: &UserId,
        from_handle: Option<String>,
        items: Vec<(UserId, Vec<u8>)>,
        now: u64,
    ) -> Result<(Vec<(UserId, Delivery)>, Durable), Fail> {
        let (done, wait) = durable();
        let out = self.store.transact(
            |tx| {
                let mut out = Vec::with_capacity(items.len());
                for (to, body) in items {
                    if tx.get(&key(b"u/", &to, b"")).is_none() {
                        return Err(fail(ErrorCode::NotFound, format!("no user {to}")));
                    }
                    if tx.count(&key(b"m/", &to, b"/")) >= MAX_QUEUED {
                        return Err(fail(ErrorCode::TooLarge, format!("{to}'s queue is full")));
                    }
                    let mut c = get_counters(tx, &to);
                    c.seq += 1;
                    put_counters(tx, &to, c);
                    let d = Delivery { seq: c.seq, from: *from, from_handle: from_handle.clone(), at: now, body };
                    tx.put(num_key(b"m/", &to, c.seq), encode_delivery(&d));
                    out.push((to, d));
                }
                Ok(out)
            },
            done,
        )?;
        Ok((out, wait))
    }

    /// Everything queued for `id`, oldest first.
    pub fn queued(&self, id: &UserId) -> Vec<Delivery> {
        self.store.scan(&key(b"m/", id, b"/")).into_iter().filter_map(|(_, v)| Delivery::from_bytes(&v).ok()).collect()
    }

    pub fn queued_count(&self, id: &UserId) -> usize {
        self.store.count(&key(b"m/", id, b"/"))
    }

    /// Deletes queued messages up to and including `seq`.
    pub fn ack(&self, id: &UserId, seq: u64) -> (usize, Durable) {
        let (done, wait) = durable();
        let n = self.store.transact(
            |tx| {
                let prefix = key(b"m/", id, b"/");
                let keys: Vec<_> = tx
                    .scan(&prefix, usize::MAX)
                    .into_iter()
                    .map(|(k, _)| k)
                    .take_while(|k| k.len() == prefix.len() + 8 && k[prefix.len()..] <= seq.to_be_bytes()[..])
                    .collect();
                let n = keys.len();
                for k in keys {
                    tx.delete(k);
                }
                n
            },
            done,
        );
        (n, wait)
    }
}
