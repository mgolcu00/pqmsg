//! One client connection: the PQ handshake, then encrypted requests,
//! responses and pushed deliveries over a WebSocket.

use std::sync::Arc;
use std::time::{Duration, Instant};

use pqmsg_crypto::transport::{MAX_FRAME, ServerHandshake, Transport};
use pqmsg_proto::wire::{ClientFrame, Delivery, ErrorCode, Reply, Request, ServerFrame};
use pqmsg_proto::ws::{self, Decoder, Message, Opcode, Role};
use pqmsg_proto::{Decode, Encode, UserId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout};

use crate::Server;
use crate::db::{Durable, Fail};
use crate::log::{log, now_ms};
use crate::metrics::{add, dec, inc};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(25);
const IDLE_LIMIT: Duration = Duration::from_secs(75);
/// Token bucket: sustained requests per second, and burst size.
const RATE: f64 = 100.0;
const BURST: f64 = 300.0;

/// What other tasks push to a connection.
pub enum Push {
    Deliver(Delivery),
    /// The same user connected again somewhere else.
    Replaced,
}

struct Ws {
    stream: TcpStream,
    decoder: Decoder,
    buf: Vec<u8>,
}

impl Ws {
    async fn send(&mut self, op: Opcode, payload: &[u8]) -> std::io::Result<()> {
        self.stream.write_all(&ws::encode(op, payload, None)).await
    }

    /// The next frame. Cancel-safe: bytes already read stay buffered.
    async fn recv(&mut self) -> std::io::Result<Incoming> {
        loop {
            match self.decoder.next() {
                Ok(Some(Message::Binary(b))) => return Ok(Incoming::Data(b)),
                Ok(Some(Message::Ping(p))) => return Ok(Incoming::Ping(p)),
                Ok(Some(Message::Pong(_))) => return Ok(Incoming::Pong),
                Ok(Some(Message::Close)) => return Ok(Incoming::Closed),
                Ok(None) => {
                    let n = self.stream.read_buf(&mut self.buf).await?;
                    if n == 0 {
                        return Ok(Incoming::Closed);
                    }
                    self.decoder.push(&self.buf);
                    self.buf.clear();
                }
                Err(e) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            }
        }
    }

    /// The next binary message, answering pings on the way (handshake only).
    async fn recv_data(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            match self.recv().await? {
                Incoming::Data(b) => return Ok(Some(b)),
                Incoming::Ping(p) => self.send(Opcode::Pong, &p).await?,
                Incoming::Pong => {}
                Incoming::Closed => return Ok(None),
            }
        }
    }
}

enum Incoming {
    Data(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Closed,
}

/// Finishes the WebSocket upgrade and runs the connection to the end.
pub async fn run(server: Arc<Server>, mut stream: TcpStream, key: String, leftover: Vec<u8>, peer: String) {
    let accept = ws::accept_key(&key);
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.set_nodelay(true);
    let mut decoder = Decoder::new(Role::Server, MAX_FRAME);
    decoder.push(&leftover);
    let mut ws = Ws { stream, decoder, buf: Vec::with_capacity(8192) };

    let (user, transport) = match timeout(HANDSHAKE_TIMEOUT, handshake(&server, &mut ws)).await {
        Ok(Ok(v)) => v,
        Ok(Err(why)) => {
            inc(&server.metrics.handshakes_failed);
            log!("handshake failed from {peer}: {why}");
            let _ = ws.send(Opcode::Close, &[]).await;
            return;
        }
        Err(_) => {
            inc(&server.metrics.handshakes_failed);
            return;
        }
    };

    inc(&server.metrics.connections_total);
    inc(&server.metrics.connections_open);
    let (tx, rx) = mpsc::unbounded_channel();
    let conn_id = server.hub.register(user, tx);
    let mut session =
        Session { server: server.clone(), ws, transport, user, last_sent: 0, tokens: BURST, refill: Instant::now() };
    if let Err(why) = session.serve(rx).await {
        // A client hanging up is routine; only log the unusual.
        let routine = ["Broken pipe", "Connection reset", "early eof", "idle"].iter().any(|r| why.contains(r));
        if !routine {
            log!("connection {user} closed: {why}");
        }
    }
    server.hub.unregister(&user, conn_id);
    dec(&server.metrics.connections_open);
}

async fn handshake(server: &Server, ws: &mut Ws) -> Result<(UserId, Transport), String> {
    ws.send(Opcode::Binary, &server.keys.hello().to_bytes()).await.map_err(|e| e.to_string())?;
    let hello = ws.recv_data().await.map_err(|e| e.to_string())?.ok_or("closed before hello")?;
    let (hs, reply) = ServerHandshake::accept(&server.keys, &hello).map_err(|e| e.to_string())?;
    ws.send(Opcode::Binary, &reply).await.map_err(|e| e.to_string())?;
    let auth = ws.recv_data().await.map_err(|e| e.to_string())?.ok_or("closed before auth")?;
    let (identity, transport) = hs.finish(&auth).map_err(|e| e.to_string())?;
    let (user, wait) = server.db.ensure_user(&identity, now_ms());
    if let Some(w) = wait {
        w.wait().await.map_err(|e| e.to_string())?;
        log!("new user {}", user.id);
    }
    Ok((user.id, transport))
}

struct Session {
    server: Arc<Server>,
    ws: Ws,
    transport: Transport,
    user: UserId,
    /// Highest sequence number pushed on this connection, to skip
    /// duplicates between the backlog and live pushes.
    last_sent: u64,
    tokens: f64,
    refill: Instant,
}

impl Session {
    async fn send_frame(&mut self, frame: &ServerFrame) -> std::io::Result<()> {
        let ct = self.transport.seal(&frame.to_bytes());
        add(&self.server.metrics.bytes_out, ct.len() as u64);
        self.ws.send(Opcode::Binary, &ct).await
    }

    async fn deliver(&mut self, d: Delivery) -> std::io::Result<()> {
        if d.seq <= self.last_sent {
            return Ok(());
        }
        self.last_sent = d.seq;
        inc(&self.server.metrics.messages_delivered);
        self.send_frame(&ServerFrame::Deliver(d)).await
    }

    async fn serve(&mut self, mut rx: mpsc::UnboundedReceiver<Push>) -> Result<(), String> {
        let db = self.server.db.clone();
        let me = db.user(&self.user).ok_or("user vanished")?;
        let backlog = db.queued(&self.user);
        self.send_frame(&ServerFrame::Welcome {
            user: self.user,
            handle: me.handle,
            queued: backlog.len() as u64,
            server_time: now_ms(),
        })
        .await
        .map_err(|e| e.to_string())?;
        for d in backlog {
            self.deliver(d).await.map_err(|e| e.to_string())?;
        }

        let mut ping = interval(PING_EVERY);
        ping.tick().await;
        let mut last_seen = Instant::now();
        loop {
            tokio::select! {
                frame = self.ws.recv() => {
                    let ct = match frame.map_err(|e| e.to_string())? {
                        Incoming::Data(ct) => ct,
                        Incoming::Ping(p) => {
                            last_seen = Instant::now();
                            self.ws.send(Opcode::Pong, &p).await.map_err(|e| e.to_string())?;
                            continue;
                        }
                        Incoming::Pong => {
                            last_seen = Instant::now();
                            continue;
                        }
                        Incoming::Closed => return Ok(()),
                    };
                    last_seen = Instant::now();
                    add(&self.server.metrics.bytes_in, ct.len() as u64);
                    let pt = self.transport.open(&ct).map_err(|e| e.to_string())?;
                    let frame = ClientFrame::from_bytes(&pt).map_err(|e| format!("bad frame: {e}"))?;
                    let result = if self.take_token() {
                        self.handle(frame.request).await
                    } else {
                        inc(&self.server.metrics.requests_rejected);
                        Err((ErrorCode::RateLimited, "slow down".into()))
                    };
                    self.send_frame(&ServerFrame::Response { id: frame.id, result }).await.map_err(|e| e.to_string())?;
                }
                push = rx.recv() => match push {
                    Some(Push::Deliver(d)) => self.deliver(d).await.map_err(|e| e.to_string())?,
                    Some(Push::Replaced) | None => {
                        let _ = self.ws.send(Opcode::Close, &[]).await;
                        return Ok(());
                    }
                },
                _ = ping.tick() => {
                    if last_seen.elapsed() > IDLE_LIMIT {
                        return Err("idle".into());
                    }
                    self.ws.send(Opcode::Ping, &[]).await.map_err(|e| e.to_string())?;
                }
            }
        }
    }

    fn take_token(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.refill).as_secs_f64() * RATE).min(BURST);
        self.refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    async fn handle(&mut self, req: Request) -> Result<Reply, Fail> {
        let db = &self.server.db;
        let io = |e: std::io::Error| (ErrorCode::Internal, format!("storage: {e}"));
        async fn wait(d: Durable) -> Result<(), Fail> {
            d.wait().await.map_err(|e| (ErrorCode::Internal, format!("storage: {e}")))
        }
        match req {
            Request::Ping => Ok(Reply::Pong),
            Request::SetHandle { handle } => {
                wait(db.set_handle(&self.user, &handle)?).await?;
                Ok(Reply::Ok)
            }
            Request::PublishKeys(up) => {
                wait(db.publish(&self.user, up)?).await?;
                Ok(Reply::Ok)
            }
            Request::FetchBundle { user } => {
                let (bundle, d) = db.fetch_bundle(&user)?;
                d.wait().await.map_err(io)?;
                inc(&self.server.metrics.bundles_served);
                Ok(Reply::Bundle(bundle))
            }
            Request::Lookup { user } => {
                let u = db.lookup(&user)?;
                Ok(Reply::User { user: u.id, handle: u.handle, identity: u.identity })
            }
            Request::KeyCount => {
                let (one_time, pq_one_time) = db.key_count(&self.user);
                Ok(Reply::KeyCount { one_time, pq_one_time })
            }
            Request::Ack { seq } => {
                let (n, d) = db.ack(&self.user, seq);
                d.wait().await.map_err(io)?;
                add(&self.server.metrics.messages_acked, n as u64);
                Ok(Reply::Ok)
            }
            Request::Send { to, body } => self.queue(vec![(to, body)]).await,
            Request::SendMany { items } => self.queue(items).await,
        }
    }

    async fn queue(&mut self, items: Vec<(UserId, Vec<u8>)>) -> Result<Reply, Fail> {
        let me = self.server.db.user(&self.user).and_then(|u| u.handle);
        let (out, d) = self.server.db.enqueue(&self.user, me, items, now_ms())?;
        d.wait().await.map_err(|e| (ErrorCode::Internal, format!("storage: {e}")))?;
        add(&self.server.metrics.messages_queued, out.len() as u64);
        let seqs = out.iter().map(|(_, d)| d.seq).collect();
        for (to, d) in out {
            self.server.hub.push(&to, Push::Deliver(d));
        }
        Ok(Reply::Queued { seqs })
    }
}
