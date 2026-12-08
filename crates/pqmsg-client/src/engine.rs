//! The client as a sans-IO state machine.
//!
//! The engine never touches a socket. The host feeds it the binary
//! WebSocket messages it receives, sends whatever [`Engine::poll_transmit`]
//! returns, and reads [`Engine::poll_event`]. The same engine runs in the
//! native Rust client (over tokio) and in the browser (over wasm).
//!
//! Persist [`Engine::state`] whenever [`Engine::take_dirty`] says so, and do
//! it before sending the frames that follow: acknowledgements tell the
//! server it may delete messages, so the ratchet state that read them must
//! already be saved.
//!
//! Incoming messages are delivered at least once. A decrypted message is
//! kept in the saved state (the inbox) until the host calls
//! [`Engine::confirm`], which it does once the application has the message.
//! If the process stops in between, a new engine built from the saved state
//! emits the message again. Use [`IncomingMessage::id`] to drop duplicates.

use std::collections::{HashMap, HashSet, VecDeque};

use pqmsg_crypto::keys::VerifiedBundle;
use pqmsg_crypto::session::{Envelope, Session, safety_number};
use pqmsg_crypto::transport::{ClientHandshake, Transport};
use pqmsg_proto::wire::{ClientFrame, Delivery, KeyUpload, Reply, Request, ServerFrame, UserRef, valid_handle};
use pqmsg_proto::{Decode, DecodeError, Encode, Reader, UserId, Writer, codec};

use crate::state::{ClientState, Contact, MAX_SESSIONS_PER_PEER};

/// Identifies an operation started by the host.
pub type OpId = u64;

/// One-time prekeys uploaded at a time, and the level that triggers a top-up.
const PREKEY_BATCH: usize = 25;
const PREKEY_LOW: u32 = 8;
/// Largest message text, in bytes.
pub const MAX_TEXT: usize = 64 * 1024;
/// Most decrypted messages held for the application. When the inbox is
/// full, new deliveries stay on the server until the host confirms some.
pub const MAX_INBOX: usize = 10_000;

/// A 16-byte random message id, the same on both ends.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId(pub [u8; 16]);

impl core::fmt::Debug for MessageId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MessageId({self})")
    }
}

impl core::fmt::Display for MessageId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&pqmsg_proto::id::base32(&self.0))
    }
}

/// Who to send to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    Handle(String),
    Id(UserId),
}

impl Target {
    /// `bob` or `@bob` is a handle, `id:<base32>` is a user id.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if let Some(id) = s.strip_prefix("id:") {
            return id.parse().map(Self::Id).map_err(|e| format!("bad user id: {e}"));
        }
        let h = s.strip_prefix('@').unwrap_or(s).to_ascii_lowercase();
        if valid_handle(&h) { Ok(Self::Handle(h)) } else { Err(format!("not a handle: {s}")) }
    }

    fn user_ref(&self) -> UserRef {
        match self {
            Self::Handle(h) => UserRef::Handle(h.clone()),
            Self::Id(id) => UserRef::Id(*id),
        }
    }
}

impl core::fmt::Display for Target {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Handle(h) => write!(f, "@{h}"),
            Self::Id(id) => write!(f, "id:{id}"),
        }
    }
}

/// A group conversation. Groups are client-side: every member gets their
/// own pairwise-encrypted copy, so the server does not even learn that a
/// message belongs to a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: [u8; 16],
    pub name: String,
    pub members: Vec<UserId>,
}

/// A decrypted incoming message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingMessage {
    pub id: MessageId,
    pub from: UserId,
    pub from_handle: Option<String>,
    pub text: String,
    /// The sender's clock, ms since the epoch.
    pub sent_at: u64,
    /// When the server queued it, ms since the epoch.
    pub queued_at: u64,
    pub group: Option<Group>,
}

/// What an operation achieved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    HandleSet(String),
    Sent { message_id: MessageId, recipients: usize },
    Found { user: UserId, handle: Option<String> },
}

/// Something the host should know about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake is done and the server welcomed us.
    Connected {
        user: UserId,
        handle: Option<String>,
        server_fingerprint: String,
        queued: u64,
    },
    /// First connection to this server: its fingerprint is now pinned.
    ServerPinned {
        fingerprint: String,
    },
    Message(IncomingMessage),
    /// The peer's client received and decrypted a message we sent.
    Delivered {
        peer: UserId,
        message_id: MessageId,
    },
    Done {
        op: OpId,
        outcome: Outcome,
    },
    Failed {
        op: OpId,
        error: String,
    },
    /// A message arrived that could not be decrypted.
    Undecryptable {
        from: UserId,
        reason: String,
    },
    /// The server now maps a known handle to a different identity. This is
    /// what an impostor (or a re-registered account) looks like; compare
    /// safety numbers before trusting it.
    ContactChanged {
        handle: String,
        old: UserId,
        new: UserId,
    },
    /// The connection must be closed (the host decides when to reconnect).
    Fatal(String),
}

fn put_group(w: &mut Writer, g: &Group) {
    w.fixed(&g.id).str(&g.name).list(&g.members, |w, m| {
        w.put(m);
    });
}

fn get_group(r: &mut Reader<'_>) -> codec::Result<Group> {
    Ok(Group { id: r.array()?, name: r.str_max(128)?.to_owned(), members: r.list(256, Reader::get)? })
}

impl Encode for IncomingMessage {
    fn encode(&self, w: &mut Writer) {
        w.fixed(&self.id.0)
            .put(&self.from)
            .opt(self.from_handle.as_deref(), |w, h| {
                w.str(h);
            })
            .str(&self.text)
            .u64(self.sent_at)
            .u64(self.queued_at)
            .opt(self.group.as_ref(), put_group);
    }
}

impl Decode for IncomingMessage {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self {
            id: MessageId(r.array()?),
            from: r.get()?,
            from_handle: r.opt(|r| r.str_max(64).map(str::to_owned))?,
            text: r.str_max(MAX_TEXT)?.to_owned(),
            sent_at: r.u64()?,
            queued_at: r.u64()?,
            group: r.opt(get_group)?,
        })
    }
}

// ---------------------------------------------------------------- payload

const KIND_TEXT: u8 = 1;
const KIND_RECEIPT: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Payload {
    kind: u8,
    id: [u8; 16],
    sent_at: u64,
    body: Vec<u8>,
    group: Option<Group>,
}

impl Encode for Payload {
    fn encode(&self, w: &mut Writer) {
        w.u8(self.kind).fixed(&self.id).u64(self.sent_at).bytes(&self.body).opt(self.group.as_ref(), put_group);
        // Pad to a multiple of 64 bytes so lengths leak less about content.
        let pad = (64 - (w.as_slice().len() + 1) % 64) % 64;
        w.u8(pad as u8).fixed(&[0u8; 64][..pad]);
    }
}

impl Decode for Payload {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        let p = Self {
            kind: r.u8()?,
            id: r.array()?,
            sent_at: r.u64()?,
            body: r.bytes_max(MAX_TEXT)?.to_vec(),
            group: r.opt(get_group)?,
        };
        let pad = r.u8()? as usize;
        if r.fixed(pad)?.iter().any(|b| *b != 0) {
            return Err(DecodeError::Invalid("padding"));
        }
        Ok(p)
    }
}

// ---------------------------------------------------------------- engine

enum Link {
    Offline,
    AwaitHello,
    AwaitReply(Box<ClientHandshake>),
    Ready { transport: Transport, welcomed: bool },
}

#[derive(Clone)]
struct Job {
    op: Option<OpId>,
    payload: Payload,
}

enum Pending {
    SetHandle { op: Option<OpId>, handle: String },
    Lookup { op: OpId },
    Fetch { key: Target },
    Send { op: Option<OpId>, message_id: MessageId },
    KeyCount,
    Quiet,
}

/// The client state machine. See the module docs.
pub struct Engine {
    state: ClientState,
    link: Link,
    fingerprint: Option<String>,
    next_req: u32,
    next_op: OpId,
    pending: HashMap<u32, Pending>,
    /// Requests made before the link was ready.
    deferred: Vec<(u32, Request)>,
    /// Messages waiting for a prekey bundle, by target.
    waiting: HashMap<Target, Vec<Job>>,
    /// Group operations: recipients left, recipients in all, message id.
    fanout: HashMap<OpId, (usize, usize, MessageId)>,
    /// Group operations that already failed, to ignore late answers.
    failed_ops: HashSet<OpId>,
    out: VecDeque<(Vec<u8>, &'static str)>,
    /// What the last received frame was, for inspectors.
    last_received: &'static str,
    events: VecDeque<Event>,
    dirty: bool,
    /// Send a delivery receipt for every text message.
    pub receipts: bool,
    clock: fn() -> u64,
}

impl Engine {
    pub fn new(state: ClientState) -> Self {
        // Messages the application never confirmed come out again first.
        let events = state.inbox.iter().cloned().map(Event::Message).collect();
        Self {
            state,
            link: Link::Offline,
            fingerprint: None,
            next_req: 0,
            next_op: 0,
            pending: HashMap::new(),
            deferred: Vec::new(),
            waiting: HashMap::new(),
            fanout: HashMap::new(),
            failed_ops: HashSet::new(),
            out: VecDeque::new(),
            last_received: "",
            events,
            dirty: false,
            receipts: true,
            clock: || 0,
        }
    }

    /// Supplies wall-clock time (ms since the epoch) for message timestamps.
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn state(&self) -> &ClientState {
        &self.state
    }

    /// The state as bytes, for saving.
    pub fn save(&self) -> Vec<u8> {
        self.state.to_bytes()
    }

    /// True once since the last call if the state changed.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    pub fn is_ready(&self) -> bool {
        matches!(self.link, Link::Ready { welcomed: true, .. })
    }

    pub fn server_fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front().map(|(f, _)| f)
    }

    /// Like [`Engine::poll_transmit`], with a short description of what the
    /// encrypted frame carries (for inspectors and demos; never sent).
    pub fn poll_transmit_labeled(&mut self) -> Option<(Vec<u8>, &'static str)> {
        self.out.pop_front()
    }

    /// A short description of the frame passed to the last [`Engine::receive`].
    pub fn last_received_label(&self) -> &'static str {
        self.last_received
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Tells the engine the application has message `id`, so it can leave
    /// the inbox. Until then it is kept in the saved state and emitted again
    /// by the next engine built from it. Returns false for an unknown id.
    pub fn confirm(&mut self, id: &MessageId) -> bool {
        let Some(i) = self.state.inbox.iter().position(|m| m.id == *id) else { return false };
        self.state.inbox.remove(i);
        self.dirty = true;
        true
    }

    /// Safety number with a peer we have a session or contact with.
    pub fn safety_number(&self, peer: &UserId) -> Option<String> {
        let c = self.state.contacts.get(peer)?;
        Some(safety_number(self.state.identity.public(), &c.identity))
    }

    // ------------------------------------------------------------ connection

    /// A new connection is open; wait for the server's hello.
    pub fn connected(&mut self) {
        self.reset("reconnecting");
        self.link = Link::AwaitHello;
    }

    /// The connection is gone. Pending operations fail.
    pub fn disconnected(&mut self) {
        self.reset("disconnected");
        self.link = Link::Offline;
    }

    fn reset(&mut self, why: &str) {
        self.out.clear();
        for (_, p) in self.pending.drain() {
            match p {
                Pending::SetHandle { op: Some(op), .. }
                | Pending::Lookup { op }
                | Pending::Send { op: Some(op), .. } => self.events.push_back(Event::Failed { op, error: why.into() }),
                _ => {}
            }
        }
        for (_, jobs) in self.waiting.drain() {
            for j in jobs.into_iter().filter_map(|j| j.op) {
                self.events.push_back(Event::Failed { op: j, error: why.into() });
            }
        }
        self.fanout.clear();
    }

    /// Feeds one binary WebSocket message from the server.
    pub fn receive(&mut self, frame: &[u8]) {
        if let Err(e) = self.receive_inner(frame) {
            self.events.push_back(Event::Fatal(e));
            self.disconnected();
        }
    }

    fn receive_inner(&mut self, frame: &[u8]) -> Result<(), String> {
        match std::mem::replace(&mut self.link, Link::Offline) {
            Link::Offline => Err("not connected".into()),
            Link::AwaitHello => {
                let (hs, msg) =
                    ClientHandshake::start(frame, self.state.server_pin.as_deref()).map_err(|e| e.to_string())?;
                self.fingerprint = Some(hs.server_fingerprint().to_owned());
                self.last_received = "ServerHello: server P-384, ML-KEM-1024 and HQC-256 keys";
                self.out.push_back((
                    msg,
                    "ClientHello: ephemeral P-384 + ML-KEM-1024, ML-KEM and HQC encapsulations to the server",
                ));
                self.link = Link::AwaitReply(Box::new(hs));
                Ok(())
            }
            Link::AwaitReply(hs) => {
                let (msg, transport) = hs.finish(frame, &self.state.identity).map_err(|e| e.to_string())?;
                self.last_received = "ServerReply: ephemeral P-384, ML-KEM ciphertext, key confirmation";
                self.out.push_back((msg, "ClientAuth: identity signed with ECDSA P-384 + ML-DSA-87"));
                self.link = Link::Ready { transport, welcomed: false };
                Ok(())
            }
            Link::Ready { mut transport, welcomed } => {
                let pt = transport.open(frame).map_err(|e| e.to_string());
                self.link = Link::Ready { transport, welcomed };
                let frame = ServerFrame::from_bytes(&pt?).map_err(|e| e.to_string())?;
                self.last_received = match &frame {
                    ServerFrame::Welcome { .. } => "Welcome",
                    ServerFrame::Deliver(d) if d.body.get(1) == Some(&1) => {
                        "Deliver: PQXDH start (P-384, ML-KEM, HQC) + ratchet message"
                    }
                    ServerFrame::Deliver(_) => "Deliver: ratchet message",
                    ServerFrame::Response { result: Ok(Reply::Bundle(_)), .. } => "Response: signed prekey bundle",
                    ServerFrame::Response { result: Err(_), .. } => "Response: error",
                    ServerFrame::Response { .. } => "Response",
                };
                self.on_frame(frame);
                Ok(())
            }
        }
    }

    fn on_frame(&mut self, frame: ServerFrame) {
        match frame {
            ServerFrame::Welcome { user, handle, queued, .. } => self.on_welcome(user, handle, queued),
            ServerFrame::Response { id, result } => {
                if let Some(p) = self.pending.remove(&id) {
                    self.on_response(p, result);
                }
            }
            ServerFrame::Deliver(d) => self.on_delivery(d),
        }
    }

    fn on_welcome(&mut self, user: UserId, handle: Option<String>, queued: u64) {
        if let Link::Ready { welcomed, .. } = &mut self.link {
            *welcomed = true;
        }
        let fingerprint = self.fingerprint.clone().unwrap_or_default();
        if self.state.server_pin.is_none() {
            self.state.server_pin = Some(fingerprint.clone());
            self.dirty = true;
            self.events.push_back(Event::ServerPinned { fingerprint: fingerprint.clone() });
        }
        self.events.push_back(Event::Connected {
            user,
            handle: handle.clone(),
            server_fingerprint: fingerprint,
            queued,
        });

        if let Some(want) = self.state.handle.clone()
            && handle.as_deref() != Some(want.as_str())
        {
            self.request(Request::SetHandle { handle: want.clone() }, Pending::SetHandle { op: None, handle: want });
        }
        if self.state.prekeys.has_signed() {
            self.request(Request::KeyCount, Pending::KeyCount);
        } else {
            self.publish_keys(true);
        }
        for (id, req) in std::mem::take(&mut self.deferred) {
            self.send_request(id, &req);
        }
    }

    fn publish_keys(&mut self, rotate: bool) {
        let id = self.state.identity.clone();
        let mut up = KeyUpload::default();
        if rotate {
            let (spk, pq) = self.state.prekeys.rotate(&id);
            up.signed_prekey = Some(spk.to_bytes());
            up.pq_prekey = Some(pq.to_bytes());
        }
        let (ot, pq) = self.state.prekeys.generate_one_time(&id, PREKEY_BATCH);
        up.one_time = ot.iter().map(Encode::to_bytes).collect();
        up.pq_one_time = pq.iter().map(Encode::to_bytes).collect();
        self.dirty = true;
        self.request(Request::PublishKeys(up), Pending::Quiet);
    }

    fn on_response(&mut self, p: Pending, result: Result<Reply, (pqmsg_proto::wire::ErrorCode, String)>) {
        match (p, result) {
            (Pending::SetHandle { op, handle }, Ok(_)) => {
                self.state.handle = Some(handle.clone());
                self.dirty = true;
                if let Some(op) = op {
                    self.events.push_back(Event::Done { op, outcome: Outcome::HandleSet(handle) });
                }
            }
            (Pending::Lookup { op }, Ok(Reply::User { user, handle, .. })) => {
                self.events.push_back(Event::Done { op, outcome: Outcome::Found { user, handle } });
            }
            (Pending::Fetch { key }, Ok(Reply::Bundle(b))) => self.on_bundle(key, b),
            (Pending::Fetch { key }, Err((_, e))) => {
                for op in self.waiting.remove(&key).unwrap_or_default().into_iter().filter_map(|j| j.op) {
                    self.fail_op(op, format!("{key}: {e}"));
                }
            }
            (Pending::Send { op: Some(op), message_id }, Ok(_)) => self.op_part_done(op, message_id),
            (Pending::Send { op: Some(op), .. }, Err((_, e))) => self.fail_op(op, e),
            (Pending::KeyCount, Ok(Reply::KeyCount { one_time, pq_one_time })) => {
                if one_time.min(pq_one_time) < PREKEY_LOW {
                    self.publish_keys(false);
                }
            }
            (Pending::SetHandle { op: Some(op), .. } | Pending::Lookup { op }, Err((_, e))) => {
                self.events.push_back(Event::Failed { op, error: e });
            }
            (_, Err((code, e))) => {
                self.events.push_back(Event::Fatal(format!("server refused a request ({code:?}): {e}")))
            }
            _ => {}
        }
    }

    fn op_part_done(&mut self, op: OpId, message_id: MessageId) {
        if self.failed_ops.contains(&op) {
            return;
        }
        if let Some(f) = self.fanout.get_mut(&op) {
            f.0 -= 1;
            if f.0 == 0 {
                let (_, total, id) = self.fanout.remove(&op).expect("present");
                self.events.push_back(Event::Done { op, outcome: Outcome::Sent { message_id: id, recipients: total } });
            }
            return;
        }
        self.events.push_back(Event::Done { op, outcome: Outcome::Sent { message_id, recipients: 1 } });
    }

    fn fail_op(&mut self, op: OpId, error: String) {
        if self.failed_ops.contains(&op) {
            return;
        }
        if self.fanout.remove(&op).is_some() {
            self.failed_ops.insert(op);
        }
        self.events.push_back(Event::Failed { op, error });
    }

    fn on_bundle(&mut self, key: Target, b: pqmsg_proto::wire::Bundle) {
        let jobs = self.waiting.remove(&key).unwrap_or_default();
        let bundle = match VerifiedBundle::verify(&b) {
            Ok(v) => v,
            Err(e) => {
                for op in jobs.into_iter().filter_map(|j| j.op) {
                    self.fail_op(op, format!("{key}: bad prekey bundle: {e}"));
                }
                return;
            }
        };
        let peer = b.user;
        self.remember(peer, b.handle.clone(), bundle.identity.clone());
        if !self.state.has_session(&peer) {
            match Session::initiate(&self.state.identity, &bundle) {
                Ok(s) => self.add_session(peer, s),
                Err(e) => {
                    for op in jobs.into_iter().filter_map(|j| j.op) {
                        self.fail_op(op, format!("{key}: {e}"));
                    }
                    return;
                }
            }
        }
        for job in jobs {
            self.encrypt_and_send(peer, job);
        }
    }

    /// Records who a user id is. Warns if a known handle moved to a new id.
    fn remember(&mut self, id: UserId, handle: Option<String>, identity: pqmsg_crypto::keys::PublicIdentity) {
        if let Some(h) = &handle
            && let Some((old, _)) = self.state.contact_by_handle(h)
            && old != id
        {
            self.events.push_back(Event::ContactChanged { handle: h.clone(), old, new: id });
            if let Some(c) = self.state.contacts.get_mut(&old) {
                c.handle = None;
            }
        }
        let entry = self.state.contacts.entry(id).or_insert(Contact { handle: None, identity });
        if handle.is_some() && entry.handle != handle {
            entry.handle = handle;
        }
        self.dirty = true;
    }

    fn add_session(&mut self, peer: UserId, s: Session) {
        let list = self.state.sessions.entry(peer).or_default();
        list.insert(0, s);
        list.truncate(MAX_SESSIONS_PER_PEER);
        self.dirty = true;
    }

    fn encrypt_and_send(&mut self, peer: UserId, job: Job) {
        let Some(session) = self.state.sessions.get_mut(&peer).and_then(|l| l.first_mut()) else {
            if let Some(op) = job.op {
                self.fail_op(op, "no session".into());
            }
            return;
        };
        let message_id = MessageId(job.payload.id);
        match session.encrypt(&job.payload.to_bytes()) {
            Ok(env) => {
                self.dirty = true;
                self.request(
                    Request::Send { to: peer, body: env.to_bytes() },
                    Pending::Send { op: job.op, message_id },
                );
            }
            Err(e) => {
                if let Some(op) = job.op {
                    self.fail_op(op, e.to_string());
                }
            }
        }
    }

    fn on_delivery(&mut self, d: Delivery) {
        if self.state.inbox.len() >= MAX_INBOX {
            // Leave it on the server, unread and unacknowledged: it comes
            // back on the next connection.
            return;
        }
        match self.decrypt(&d) {
            Ok(Some(p)) => self.on_payload(&d, p),
            Ok(None) => {}
            Err(reason) => self.events.push_back(Event::Undecryptable { from: d.from, reason }),
        }
        self.request(Request::Ack { seq: d.seq }, Pending::Quiet);
    }

    /// Returns `None` for a duplicate that was already read.
    fn decrypt(&mut self, d: &Delivery) -> Result<Option<Payload>, String> {
        let env = Envelope::from_bytes(&d.body).map_err(|e| e.to_string())?;
        let pt = match &env {
            Envelope::Init { header, message } => {
                if header.identity.user_id() != d.from {
                    return Err("sender identity does not match the sender id".into());
                }
                let existing =
                    self.state.sessions.get_mut(&d.from).and_then(|l| l.iter_mut().position(|s| s.started_by(header)));
                match existing {
                    Some(i) => self.decrypt_with(d.from, i, message)?,
                    None => {
                        let (s, pt) = Session::respond(&self.state.identity, &mut self.state.prekeys, header, message)
                            .map_err(|e| e.to_string())?;
                        self.remember(d.from, d.from_handle.clone(), header.identity.clone());
                        self.add_session(d.from, s);
                        Some(pt)
                    }
                }
            }
            Envelope::Message(m) => {
                let n = self.state.sessions.get(&d.from).map_or(0, Vec::len);
                let mut last = "no session with this sender".to_string();
                let mut found = None;
                for i in 0..n {
                    match self.decrypt_with(d.from, i, m) {
                        Ok(pt) => {
                            found = Some(pt);
                            break;
                        }
                        Err(e) => last = e,
                    }
                }
                match found {
                    Some(pt) => pt,
                    None => return Err(last),
                }
            }
        };
        self.dirty = true;
        let Some(pt) = pt else { return Ok(None) };
        Payload::from_bytes(&pt).map(Some).map_err(|e| e.to_string())
    }

    /// Decrypts with session `i` of `peer` and moves it to the front.
    fn decrypt_with(
        &mut self,
        peer: UserId,
        i: usize,
        m: &pqmsg_crypto::ratchet::Message,
    ) -> Result<Option<Vec<u8>>, String> {
        let list = self.state.sessions.get_mut(&peer).ok_or("no session")?;
        match list[i].decrypt(m) {
            Ok(pt) => {
                let s = list.remove(i);
                list.insert(0, s);
                Ok(Some(pt))
            }
            Err(pqmsg_crypto::Error::Replay) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn on_payload(&mut self, d: &Delivery, p: Payload) {
        if let Some(h) = &d.from_handle
            && let Some(c) = self.state.contacts.get_mut(&d.from)
            && c.handle.as_ref() != Some(h)
        {
            c.handle = Some(h.clone());
        }
        match p.kind {
            KIND_TEXT => {
                let Ok(text) = String::from_utf8(p.body) else {
                    self.events.push_back(Event::Undecryptable { from: d.from, reason: "text is not UTF-8".into() });
                    return;
                };
                let m = IncomingMessage {
                    id: MessageId(p.id),
                    from: d.from,
                    from_handle: d.from_handle.clone(),
                    text,
                    sent_at: p.sent_at,
                    queued_at: d.at,
                    group: p.group,
                };
                // Saved before the acknowledgement goes out (see the module docs).
                self.state.inbox.push(m.clone());
                self.dirty = true;
                self.events.push_back(Event::Message(m));
                if self.receipts {
                    let receipt = Payload {
                        kind: KIND_RECEIPT,
                        id: pqmsg_crypto::primitives::random(),
                        sent_at: (self.clock)(),
                        body: p.id.to_vec(),
                        group: None,
                    };
                    self.encrypt_and_send(d.from, Job { op: None, payload: receipt });
                }
            }
            KIND_RECEIPT => {
                if let Ok(id) = <[u8; 16]>::try_from(p.body.as_slice()) {
                    self.events.push_back(Event::Delivered { peer: d.from, message_id: MessageId(id) });
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------ requests

    fn request(&mut self, req: Request, pending: Pending) {
        self.next_req = self.next_req.wrapping_add(1);
        let id = self.next_req;
        self.pending.insert(id, pending);
        if self.is_ready() {
            self.send_request(id, &req);
        } else {
            self.deferred.push((id, req));
        }
    }

    fn send_request(&mut self, id: u32, req: &Request) {
        if let Link::Ready { transport, .. } = &mut self.link {
            let label = match req {
                Request::SetHandle { .. } => "SetHandle",
                Request::PublishKeys(_) => "PublishKeys: signed P-384, HQC-256 and ML-KEM-1024 prekeys",
                Request::FetchBundle { .. } => "FetchBundle",
                Request::Lookup { .. } => "Lookup",
                Request::Send { body, .. } if body.get(1) == Some(&1) => {
                    "Send: PQXDH start (P-384, ML-KEM, HQC) + ratchet message"
                }
                Request::Send { .. } => "Send: ratchet message",
                Request::SendMany { .. } => "SendMany",
                Request::Ack { .. } => "Ack",
                Request::KeyCount => "KeyCount",
                Request::Ping => "Ping",
            };
            let frame = ClientFrame { id, request: req.clone() };
            self.out.push_back((transport.seal(&frame.to_bytes()), label));
        }
    }

    fn new_op(&mut self) -> OpId {
        self.next_op += 1;
        self.next_op
    }

    // ------------------------------------------------------------ public operations

    /// Claims a handle on the server.
    pub fn set_handle(&mut self, handle: &str) -> OpId {
        let op = self.new_op();
        let handle = handle.trim_start_matches('@').to_ascii_lowercase();
        self.request(Request::SetHandle { handle: handle.clone() }, Pending::SetHandle { op: Some(op), handle });
        op
    }

    /// Looks up a user without starting a session.
    pub fn lookup(&mut self, target: &Target) -> OpId {
        let op = self.new_op();
        self.request(Request::Lookup { user: target.user_ref() }, Pending::Lookup { op });
        op
    }

    /// Sends a text message, starting a session first if needed.
    pub fn send_text(&mut self, to: &Target, text: &str) -> OpId {
        let op = self.new_op();
        if text.len() > MAX_TEXT {
            self.events.push_back(Event::Failed { op, error: format!("text is over {MAX_TEXT} bytes") });
            return op;
        }
        let payload = self.text_payload(text, None);
        self.send_payload(to.clone(), Job { op: Some(op), payload });
        op
    }

    /// Sends a text to every member of a group (except ourselves).
    pub fn send_group(&mut self, group: &Group, text: &str) -> OpId {
        let op = self.new_op();
        let me = self.state.user_id();
        let members: Vec<_> = group.members.iter().filter(|m| **m != me).copied().collect();
        if members.is_empty() || text.len() > MAX_TEXT {
            self.events.push_back(Event::Failed { op, error: "nothing to send".into() });
            return op;
        }
        let payload = self.text_payload(text, Some(group.clone()));
        self.fanout.insert(op, (members.len(), members.len(), MessageId(payload.id)));
        for m in members {
            self.send_payload(Target::Id(m), Job { op: Some(op), payload: payload.clone() });
        }
        op
    }

    fn text_payload(&self, text: &str, group: Option<Group>) -> Payload {
        Payload {
            kind: KIND_TEXT,
            id: pqmsg_crypto::primitives::random(),
            sent_at: (self.clock)(),
            body: text.as_bytes().to_vec(),
            group,
        }
    }

    fn send_payload(&mut self, to: Target, job: Job) {
        let known = match &to {
            Target::Id(id) => Some(*id),
            Target::Handle(h) => self.state.contact_by_handle(h).map(|(id, _)| id),
        };
        if let Some(id) = known
            && self.state.has_session(&id)
        {
            self.encrypt_and_send(id, job);
            return;
        }
        let first = !self.waiting.contains_key(&to);
        self.waiting.entry(to.clone()).or_default().push(job);
        if first {
            self.request(Request::FetchBundle { user: to.user_ref() }, Pending::Fetch { key: to });
        }
    }
}

/// Makes a random 16-byte group id.
pub fn new_group_id() -> [u8; 16] {
    pqmsg_crypto::primitives::random()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_padded_and_round_trips() {
        for n in [0usize, 1, 50, 63, 64, 200] {
            let p = Payload { kind: KIND_TEXT, id: [1; 16], sent_at: 5, body: vec![b'x'; n], group: None };
            let bytes = p.to_bytes();
            assert_eq!(bytes.len() % 64, 0, "len {}", bytes.len());
            assert_eq!(Payload::from_bytes(&bytes).unwrap(), p);
        }
    }

    #[test]
    fn incoming_message_round_trips() {
        let m = IncomingMessage {
            id: MessageId([7; 16]),
            from: UserId([1; 16]),
            from_handle: Some("bob".into()),
            text: "hi".into(),
            sent_at: 5,
            queued_at: 6,
            group: Some(Group { id: [2; 16], name: "g".into(), members: vec![UserId([1; 16]), UserId([3; 16])] }),
        };
        assert_eq!(IncomingMessage::from_bytes(&m.to_bytes()).unwrap(), m);
    }

    #[test]
    fn unconfirmed_messages_come_back_and_confirmed_ones_do_not() {
        let mut state = ClientState::new();
        let m = |b| IncomingMessage {
            id: MessageId([b; 16]),
            from: UserId([1; 16]),
            from_handle: None,
            text: format!("m{b}"),
            sent_at: 0,
            queued_at: 0,
            group: None,
        };
        state.inbox = vec![m(1), m(2)];
        let state = ClientState::from_bytes(&state.to_bytes()).unwrap();

        let mut e = Engine::new(state);
        assert_eq!(e.poll_event(), Some(Event::Message(m(1))));
        assert_eq!(e.poll_event(), Some(Event::Message(m(2))));
        assert!(e.confirm(&MessageId([1; 16])));
        assert!(!e.confirm(&MessageId([9; 16])));
        assert!(e.take_dirty());

        let mut e = Engine::new(ClientState::from_bytes(&e.save()).unwrap());
        assert_eq!(e.poll_event(), Some(Event::Message(m(2))));
        assert_eq!(e.poll_event(), None);
    }

    #[test]
    fn targets() {
        assert_eq!(Target::parse("@Bob").unwrap(), Target::Handle("bob".into()));
        let id = UserId([3; 16]);
        assert_eq!(Target::parse(&format!("id:{id}")).unwrap(), Target::Id(id));
        assert!(Target::parse("no way").is_err());
    }
}
