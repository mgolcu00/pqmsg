//! The native client: the engine driven over a WebSocket with tokio, with
//! automatic reconnects.

use std::collections::HashMap;
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqmsg_crypto::primitives::random;
use pqmsg_crypto::transport::MAX_FRAME;
use pqmsg_proto::UserId;
use pqmsg_proto::ws::{self, Decoder, Message, Opcode, Role};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{interval, sleep, timeout};

use crate::engine::{Engine, Event, Group, MessageId, OpId, Outcome, Target};
use crate::state::ClientState;

/// Errors from the native client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// Could not reach the server or the handshake failed.
    Connect(String),
    /// The server or the peer refused the operation.
    Failed(String),
    /// The client task has stopped.
    Closed,
}

impl core::fmt::Display for ClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "cannot connect: {e}"),
            Self::Failed(e) => f.write_str(e),
            Self::Closed => f.write_str("client stopped"),
        }
    }
}

impl std::error::Error for ClientError {}

type Reply = oneshot::Sender<Result<Outcome, ClientError>>;
type SaveFn = Box<dyn FnMut(&[u8]) + Send>;

enum Cmd {
    SetHandle(String, Reply),
    Send(Target, String, Reply),
    SendGroup(Group, String, Reply),
    Lookup(Target, Reply),
    SafetyNumber(UserId, oneshot::Sender<Option<String>>),
    Confirm(MessageId),
    UserId(oneshot::Sender<UserId>),
}

/// A connected client. Dropping it closes the connection.
pub struct Client {
    cmd: mpsc::UnboundedSender<Cmd>,
    events: mpsc::UnboundedReceiver<Event>,
    user: UserId,
    fingerprint: String,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Client {
    /// Connects to `url` (`ws://host:port/`) and finishes the handshake.
    /// `save` is called with the encoded state every time it changes, and
    /// always before frames that depend on it are sent.
    pub async fn connect(
        url: &str,
        state: ClientState,
        save: impl FnMut(&[u8]) + Send + 'static,
    ) -> Result<Self, ClientError> {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let user = state.user_id();
        let driver = Driver {
            url: url.to_owned(),
            engine: Engine::new(state).with_clock(now_ms),
            save: Box::new(save),
            ops: HashMap::new(),
            events: ev_tx,
            ready: Some(ready_tx),
        };
        tokio::spawn(driver.run(cmd_rx));
        let fingerprint = ready_rx.await.map_err(|_| ClientError::Closed)??;
        Ok(Self { cmd: cmd_tx, events: ev_rx, user, fingerprint })
    }

    pub fn user_id(&self) -> UserId {
        self.user
    }

    /// The fingerprint of the server we are connected to.
    pub fn server_fingerprint(&self) -> &str {
        &self.fingerprint
    }

    async fn op(&self, make: impl FnOnce(Reply) -> Cmd) -> Result<Outcome, ClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(make(tx)).map_err(|_| ClientError::Closed)?;
        rx.await.map_err(|_| ClientError::Closed)?
    }

    /// Claims `@handle` on the server.
    pub async fn set_handle(&self, handle: &str) -> Result<String, ClientError> {
        match self.op(|r| Cmd::SetHandle(handle.to_owned(), r)).await? {
            Outcome::HandleSet(h) => Ok(h),
            o => Err(ClientError::Failed(format!("unexpected outcome {o:?}"))),
        }
    }

    /// Sends a text to `@handle` or `id:<user id>`.
    pub async fn send_text(&self, to: &str, text: &str) -> Result<MessageId, ClientError> {
        let target = Target::parse(to).map_err(ClientError::Failed)?;
        match self.op(|r| Cmd::Send(target, text.to_owned(), r)).await? {
            Outcome::Sent { message_id, .. } => Ok(message_id),
            o => Err(ClientError::Failed(format!("unexpected outcome {o:?}"))),
        }
    }

    pub async fn send_group(&self, group: &Group, text: &str) -> Result<MessageId, ClientError> {
        match self.op(|r| Cmd::SendGroup(group.clone(), text.to_owned(), r)).await? {
            Outcome::Sent { message_id, .. } => Ok(message_id),
            o => Err(ClientError::Failed(format!("unexpected outcome {o:?}"))),
        }
    }

    /// Finds a user's id by handle.
    pub async fn lookup(&self, who: &str) -> Result<(UserId, Option<String>), ClientError> {
        let target = Target::parse(who).map_err(ClientError::Failed)?;
        match self.op(|r| Cmd::Lookup(target, r)).await? {
            Outcome::Found { user, handle } => Ok((user, handle)),
            o => Err(ClientError::Failed(format!("unexpected outcome {o:?}"))),
        }
    }

    /// The safety number with a peer, once we have talked to them.
    pub async fn safety_number(&self, peer: UserId) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::SafetyNumber(peer, tx)).ok()?;
        rx.await.ok().flatten()
    }

    /// Our own user id.
    pub async fn me(&self) -> Result<UserId, ClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::UserId(tx)).map_err(|_| ClientError::Closed)?;
        rx.await.map_err(|_| ClientError::Closed)
    }

    /// The next event: incoming messages, receipts, reconnects, warnings.
    ///
    /// A message counts as delivered once this returns it: until then it is
    /// kept in the saved state, and if the program stops first, it comes
    /// back the next time the client starts from that state. Delivery is
    /// at least once; [`IncomingMessage::id`](crate::IncomingMessage) tells
    /// duplicates apart.
    pub async fn next_event(&mut self) -> Option<Event> {
        let ev = self.events.recv().await?;
        if let Event::Message(m) = &ev {
            let _ = self.cmd.send(Cmd::Confirm(m.id));
        }
        Some(ev)
    }
}

struct Driver {
    url: String,
    engine: Engine,
    save: SaveFn,
    ops: HashMap<OpId, Reply>,
    events: mpsc::UnboundedSender<Event>,
    ready: Option<oneshot::Sender<Result<String, ClientError>>>,
}

struct Socket {
    stream: TcpStream,
    decoder: Decoder,
    buf: Vec<u8>,
}

impl Socket {
    async fn open(url: &str) -> io::Result<Self> {
        let rest = url.strip_prefix("ws://").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the native client speaks ws:// (pqmsg encrypts the link itself)",
            )
        })?;
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(hostport))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        stream.set_nodelay(true)?;
        let key = ws::base64(&random::<16>());
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let end = loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "server closed during upgrade"));
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            if buf.len() > 16 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "upgrade response too long"));
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
        let expected = ws::accept_key(&key).to_ascii_lowercase();
        if !head.starts_with("http/1.1 101") || !head.contains(&expected) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "server refused the WebSocket upgrade"));
        }
        let mut decoder = Decoder::new(Role::Client, MAX_FRAME);
        decoder.push(&buf[end + 4..]);
        Ok(Self { stream, decoder, buf: Vec::with_capacity(8192) })
    }

    async fn send(&mut self, op: Opcode, payload: &[u8]) -> io::Result<()> {
        self.stream.write_all(&ws::encode(op, payload, Some(random()))).await
    }

    /// Cancel-safe: partial reads stay in the buffer.
    async fn recv(&mut self) -> io::Result<Option<Message>> {
        loop {
            match self.decoder.next() {
                Ok(Some(m)) => return Ok(Some(m)),
                Ok(None) => {
                    if self.stream.read_buf(&mut self.buf).await? == 0 {
                        return Ok(None);
                    }
                    self.decoder.push(&self.buf);
                    self.buf.clear();
                }
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        }
    }
}

impl Driver {
    async fn run(mut self, mut cmds: mpsc::UnboundedReceiver<Cmd>) {
        let mut backoff = Duration::from_millis(500);
        loop {
            match self.session(&mut cmds).await {
                Ok(true) => return,
                Ok(false) => backoff = Duration::from_millis(500),
                Err(e) => {
                    if let Some(r) = self.ready.take() {
                        let _ = r.send(Err(ClientError::Connect(e)));
                        return;
                    }
                }
            }
            self.engine.disconnected();
            self.pump_events();
            if self.events.is_closed() {
                return;
            }
            sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    /// One connection. `Ok(true)` means the user dropped the client.
    async fn session(&mut self, cmds: &mut mpsc::UnboundedReceiver<Cmd>) -> Result<bool, String> {
        let mut sock = Socket::open(&self.url).await.map_err(|e| e.to_string())?;
        self.engine.connected();
        let mut ping = interval(Duration::from_secs(25));
        ping.tick().await;
        loop {
            tokio::select! {
                m = sock.recv() => match m.map_err(|e| e.to_string())? {
                    Some(Message::Binary(b)) => self.engine.receive(&b),
                    Some(Message::Ping(p)) => sock.send(Opcode::Pong, &p).await.map_err(|e| e.to_string())?,
                    Some(Message::Pong(_)) => {}
                    Some(Message::Close) | None => return Err("server closed the connection".into()),
                },
                c = cmds.recv() => match c {
                    Some(c) => self.command(c),
                    None => {
                        let _ = sock.send(Opcode::Close, &[]).await;
                        return Ok(true);
                    }
                },
                _ = ping.tick() => sock.send(Opcode::Ping, &[]).await.map_err(|e| e.to_string())?,
            }
            // Save first: the application only sees messages that are
            // already stored, and the server only hears an acknowledgement
            // for state that is already stored.
            if self.engine.take_dirty() {
                (self.save)(&self.engine.save());
            }
            if let Some(fatal) = self.pump_events() {
                return Err(fatal);
            }
            while let Some(frame) = self.engine.poll_transmit() {
                sock.send(Opcode::Binary, &frame).await.map_err(|e| e.to_string())?;
            }
        }
    }

    fn command(&mut self, c: Cmd) {
        let (op, reply) = match c {
            Cmd::SetHandle(h, r) => (self.engine.set_handle(&h), r),
            Cmd::Send(t, text, r) => (self.engine.send_text(&t, &text), r),
            Cmd::SendGroup(g, text, r) => (self.engine.send_group(&g, &text), r),
            Cmd::Lookup(t, r) => (self.engine.lookup(&t), r),
            Cmd::SafetyNumber(peer, r) => {
                let _ = r.send(self.engine.safety_number(&peer));
                return;
            }
            Cmd::UserId(r) => {
                let _ = r.send(self.engine.state().user_id());
                return;
            }
            Cmd::Confirm(id) => {
                self.engine.confirm(&id);
                return;
            }
        };
        self.ops.insert(op, reply);
    }

    /// Routes engine events. Returns a fatal error, if any.
    fn pump_events(&mut self) -> Option<String> {
        let mut fatal = None;
        while let Some(ev) = self.engine.poll_event() {
            match ev {
                Event::Done { op, outcome } => {
                    if let Some(r) = self.ops.remove(&op) {
                        let _ = r.send(Ok(outcome));
                    }
                }
                Event::Failed { op, error } => {
                    if let Some(r) = self.ops.remove(&op) {
                        let _ = r.send(Err(ClientError::Failed(error)));
                    }
                }
                Event::Connected { ref server_fingerprint, .. } => {
                    if let Some(r) = self.ready.take() {
                        let _ = r.send(Ok(server_fingerprint.clone()));
                    }
                    let _ = self.events.send(ev);
                }
                Event::Fatal(ref e) => {
                    fatal = Some(e.clone());
                    let _ = self.events.send(ev);
                }
                other => {
                    let _ = self.events.send(other);
                }
            }
        }
        fatal
    }
}
