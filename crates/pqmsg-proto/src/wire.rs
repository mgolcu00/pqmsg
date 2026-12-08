//! Messages that travel between a client and the server once the encrypted
//! transport is up. Everything the server cannot read (prekeys, end-to-end
//! ciphertext) is carried as opaque bytes.

use crate::codec::{Decode, DecodeError, Encode, Reader, Result, Writer};
use crate::id::UserId;

/// Largest end-to-end payload the server accepts, in bytes.
pub const MAX_BODY: usize = 256 * 1024;
/// Largest number of recipients in one `SendMany`.
pub const MAX_FANOUT: usize = 256;
/// Largest number of one-time prekeys in one upload.
pub const MAX_PREKEYS: usize = 200;
/// Largest encoded prekey or identity blob.
pub const MAX_KEY_BLOB: usize = 16 * 1024;
/// Handles are 3 to 32 characters of a-z, 0-9, '_' and '-'.
pub const MAX_HANDLE: usize = 32;

/// Checks a handle: 3 to 32 characters, lowercase letters, digits, `_` and `-`,
/// starting with a letter.
pub fn valid_handle(h: &str) -> bool {
    let b = h.as_bytes();
    (3..=MAX_HANDLE).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// Who a request is about: a handle or a user id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserRef {
    Handle(String),
    Id(UserId),
}

impl Encode for UserRef {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::Handle(h) => w.u8(0).str(h),
            Self::Id(id) => w.u8(1).put(id),
        };
    }
}

impl Decode for UserRef {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        match r.u8()? {
            0 => Ok(Self::Handle(r.str_max(MAX_HANDLE)?.to_owned())),
            1 => Ok(Self::Id(r.get()?)),
            t => Err(DecodeError::UnknownTag(t as u64)),
        }
    }
}

/// The public keys a user uploads so others can start a session with them.
/// The server stores these blobs as they are; clients verify the signatures.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyUpload {
    /// Signed P-384 + HQC-256 prekey (replaces the old one when present).
    pub signed_prekey: Option<Vec<u8>>,
    /// Signed ML-KEM-1024 last-resort prekey (replaces the old one when present).
    pub pq_prekey: Option<Vec<u8>>,
    /// One-time P-384 prekeys, appended.
    pub one_time: Vec<Vec<u8>>,
    /// One-time signed ML-KEM-1024 prekeys, appended.
    pub pq_one_time: Vec<Vec<u8>>,
}

#[allow(clippy::ptr_arg)] // used as a callback over `&Vec<u8>` items
fn put_blob(w: &mut Writer, b: &Vec<u8>) {
    w.bytes(b);
}

fn get_blob(r: &mut Reader<'_>) -> Result<Vec<u8>> {
    Ok(r.bytes_max(MAX_KEY_BLOB)?.to_vec())
}

impl Encode for KeyUpload {
    fn encode(&self, w: &mut Writer) {
        w.opt(self.signed_prekey.as_ref(), put_blob)
            .opt(self.pq_prekey.as_ref(), put_blob)
            .list(&self.one_time, put_blob)
            .list(&self.pq_one_time, put_blob);
    }
}

impl Decode for KeyUpload {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            signed_prekey: r.opt(get_blob)?,
            pq_prekey: r.opt(get_blob)?,
            one_time: r.list(MAX_PREKEYS, get_blob)?,
            pq_one_time: r.list(MAX_PREKEYS, get_blob)?,
        })
    }
}

/// Everything needed to start a session with a user. One-time keys are
/// handed out once and then deleted on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub user: UserId,
    pub handle: Option<String>,
    pub identity: Vec<u8>,
    pub signed_prekey: Vec<u8>,
    pub pq_prekey: Vec<u8>,
    pub one_time: Option<Vec<u8>>,
    pub pq_one_time: Option<Vec<u8>>,
}

impl Encode for Bundle {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.user)
            .opt(self.handle.as_deref(), |w, h| {
                w.str(h);
            })
            .bytes(&self.identity)
            .bytes(&self.signed_prekey)
            .bytes(&self.pq_prekey)
            .opt(self.one_time.as_ref(), put_blob)
            .opt(self.pq_one_time.as_ref(), put_blob);
    }
}

impl Decode for Bundle {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            user: r.get()?,
            handle: r.opt(|r| r.str_max(MAX_HANDLE).map(str::to_owned))?,
            identity: get_blob(r)?,
            signed_prekey: get_blob(r)?,
            pq_prekey: get_blob(r)?,
            one_time: r.opt(get_blob)?,
            pq_one_time: r.opt(get_blob)?,
        })
    }
}

/// A request from a client. Each carries an id that the response echoes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Claim a handle. Fails if someone else has it.
    SetHandle {
        handle: String,
    },
    /// Upload or top up prekeys.
    PublishKeys(KeyUpload),
    /// Get a user's prekey bundle (consumes one-time keys).
    FetchBundle {
        user: UserRef,
    },
    /// Look up a user's id and identity without consuming keys.
    Lookup {
        user: UserRef,
    },
    /// Queue an end-to-end encrypted payload for one user.
    Send {
        to: UserId,
        body: Vec<u8>,
    },
    /// Queue payloads for several users at once (group fan-out).
    SendMany {
        items: Vec<(UserId, Vec<u8>)>,
    },
    /// Delete every queued message up to and including `seq`.
    Ack {
        seq: u64,
    },
    /// How many one-time prekeys are left on the server.
    KeyCount,
    Ping,
}

impl Encode for Request {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::SetHandle { handle } => {
                w.u8(1).str(handle);
            }
            Self::PublishKeys(k) => {
                w.u8(2).put(k);
            }
            Self::FetchBundle { user } => {
                w.u8(3).put(user);
            }
            Self::Lookup { user } => {
                w.u8(4).put(user);
            }
            Self::Send { to, body } => {
                w.u8(5).put(to).bytes(body);
            }
            Self::SendMany { items } => {
                w.u8(6).list(items, |w, (to, body)| {
                    w.put(to).bytes(body);
                });
            }
            Self::Ack { seq } => {
                w.u8(7).u64(*seq);
            }
            Self::KeyCount => {
                w.u8(8);
            }
            Self::Ping => {
                w.u8(9);
            }
        }
    }
}

impl Decode for Request {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u8()? {
            1 => Self::SetHandle { handle: r.str_max(MAX_HANDLE)?.to_owned() },
            2 => Self::PublishKeys(r.get()?),
            3 => Self::FetchBundle { user: r.get()? },
            4 => Self::Lookup { user: r.get()? },
            5 => Self::Send { to: r.get()?, body: r.bytes_max(MAX_BODY)?.to_vec() },
            6 => Self::SendMany { items: r.list(MAX_FANOUT, |r| Ok((r.get()?, r.bytes_max(MAX_BODY)?.to_vec())))? },
            7 => Self::Ack { seq: r.u64()? },
            8 => Self::KeyCount,
            9 => Self::Ping,
            t => return Err(DecodeError::UnknownTag(t as u64)),
        })
    }
}

/// Error codes a request can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    BadRequest = 1,
    HandleTaken = 2,
    NotFound = 3,
    NoKeys = 4,
    TooLarge = 5,
    RateLimited = 6,
    Internal = 7,
}

impl ErrorCode {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::BadRequest,
            2 => Self::HandleTaken,
            3 => Self::NotFound,
            4 => Self::NoKeys,
            5 => Self::TooLarge,
            6 => Self::RateLimited,
            7 => Self::Internal,
            t => return Err(DecodeError::UnknownTag(t as u64)),
        })
    }
}

/// A successful answer to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Ok,
    Bundle(Bundle),
    User {
        user: UserId,
        handle: Option<String>,
        identity: Vec<u8>,
    },
    /// Sequence numbers assigned to queued messages, one per recipient.
    Queued {
        seqs: Vec<u64>,
    },
    KeyCount {
        one_time: u32,
        pq_one_time: u32,
    },
    Pong,
}

/// A frame from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    /// Sent once after the handshake.
    Welcome { user: UserId, handle: Option<String>, queued: u64, server_time: u64 },
    /// The answer to request `id`.
    Response { id: u32, result: core::result::Result<Reply, (ErrorCode, String)> },
    /// A queued message for this user.
    Deliver(Delivery),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub seq: u64,
    pub from: UserId,
    pub from_handle: Option<String>,
    /// Milliseconds since the Unix epoch, when the server queued it.
    pub at: u64,
    pub body: Vec<u8>,
}

/// A frame from a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFrame {
    pub id: u32,
    pub request: Request,
}

impl Encode for ClientFrame {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.id).put(&self.request);
    }
}

impl Decode for ClientFrame {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { id: r.u32()?, request: r.get()? })
    }
}

fn put_opt_handle(w: &mut Writer, h: &Option<String>) {
    w.opt(h.as_deref(), |w, h| {
        w.str(h);
    });
}

fn get_opt_handle(r: &mut Reader<'_>) -> Result<Option<String>> {
    r.opt(|r| r.str_max(MAX_HANDLE).map(str::to_owned))
}

impl Encode for Reply {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::Ok => {
                w.u8(1);
            }
            Self::Bundle(b) => {
                w.u8(2).put(b);
            }
            Self::User { user, handle, identity } => {
                w.u8(3).put(user);
                put_opt_handle(w, handle);
                w.bytes(identity);
            }
            Self::Queued { seqs } => {
                w.u8(4).list(seqs, |w, s| {
                    w.u64(*s);
                });
            }
            Self::KeyCount { one_time, pq_one_time } => {
                w.u8(5).u32(*one_time).u32(*pq_one_time);
            }
            Self::Pong => {
                w.u8(6);
            }
        }
    }
}

impl Decode for Reply {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u8()? {
            1 => Self::Ok,
            2 => Self::Bundle(r.get()?),
            3 => Self::User { user: r.get()?, handle: get_opt_handle(r)?, identity: get_blob(r)? },
            4 => Self::Queued { seqs: r.list(MAX_FANOUT, Reader::u64)? },
            5 => Self::KeyCount { one_time: r.u32()?, pq_one_time: r.u32()? },
            6 => Self::Pong,
            t => return Err(DecodeError::UnknownTag(t as u64)),
        })
    }
}

impl Encode for Delivery {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.seq).put(&self.from);
        put_opt_handle(w, &self.from_handle);
        w.u64(self.at).bytes(&self.body);
    }
}

impl Decode for Delivery {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            seq: r.u64()?,
            from: r.get()?,
            from_handle: get_opt_handle(r)?,
            at: r.u64()?,
            body: r.bytes_max(MAX_BODY)?.to_vec(),
        })
    }
}

impl Encode for ServerFrame {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::Welcome { user, handle, queued, server_time } => {
                w.u8(1).put(user);
                put_opt_handle(w, handle);
                w.u64(*queued).u64(*server_time);
            }
            Self::Response { id, result } => {
                w.u8(2).u32(*id);
                match result {
                    Ok(reply) => {
                        w.u8(0).put(reply);
                    }
                    Err((code, msg)) => {
                        w.u8(1).u8(*code as u8).str(msg);
                    }
                }
            }
            Self::Deliver(d) => {
                w.u8(3).put(d);
            }
        }
    }
}

impl Decode for ServerFrame {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u8()? {
            1 => Self::Welcome { user: r.get()?, handle: get_opt_handle(r)?, queued: r.u64()?, server_time: r.u64()? },
            2 => {
                let id = r.u32()?;
                let result = match r.u8()? {
                    0 => Ok(r.get()?),
                    1 => Err((ErrorCode::from_u8(r.u8()?)?, r.str_max(512)?.to_owned())),
                    t => return Err(DecodeError::UnknownTag(t as u64)),
                };
                Self::Response { id, result }
            }
            3 => Self::Deliver(r.get()?),
            t => return Err(DecodeError::UnknownTag(t as u64)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<T: Encode + Decode + PartialEq + core::fmt::Debug>(v: T) {
        let bytes = v.to_bytes();
        assert_eq!(T::from_bytes(&bytes).unwrap(), v);
    }

    #[test]
    fn frames_round_trip() {
        let id = UserId([7; 16]);
        round_trip(ClientFrame { id: 3, request: Request::Send { to: id, body: vec![1, 2, 3] } });
        round_trip(ClientFrame {
            id: 4,
            request: Request::SendMany { items: vec![(id, vec![9]), (UserId([1; 16]), vec![])] },
        });
        round_trip(ClientFrame {
            id: 5,
            request: Request::PublishKeys(KeyUpload {
                signed_prekey: Some(vec![1; 40]),
                pq_prekey: None,
                one_time: vec![vec![2; 36], vec![3; 36]],
                pq_one_time: vec![],
            }),
        });
        round_trip(ServerFrame::Welcome { user: id, handle: Some("alice".into()), queued: 2, server_time: 9 });
        round_trip(ServerFrame::Response { id: 1, result: Err((ErrorCode::HandleTaken, "taken".into())) });
        round_trip(ServerFrame::Response { id: 2, result: Ok(Reply::Queued { seqs: vec![1, 2, 3] }) });
        round_trip(ServerFrame::Deliver(Delivery {
            seq: 10,
            from: id,
            from_handle: None,
            at: 1_700_000_000_000,
            body: vec![0xab; 64],
        }));
    }

    #[test]
    fn handles() {
        assert!(valid_handle("alice"));
        assert!(valid_handle("bob_2-x"));
        assert!(!valid_handle("al"));
        assert!(!valid_handle("Alice"));
        assert!(!valid_handle("1abc"));
        assert!(!valid_handle("a b c"));
    }
}
