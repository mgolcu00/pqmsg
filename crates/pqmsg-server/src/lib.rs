//! pqmsgd, the pqmsg server, as a library: tests and embedders can run it
//! in-process.
//!
//! The server never sees plaintext. It authenticates clients with a hybrid
//! post-quantum handshake, stores and forwards end-to-end ciphertext, and
//! hands out prekey bundles.

#![forbid(unsafe_code)]

pub mod conn;
pub mod db;
pub mod http;
pub mod log;
pub mod metrics;

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use pqmsg_crypto::transport::{ServerKeys, VERSION as PROTOCOL};
use pqmsg_proto::{Decode, Encode, UserId};
use pqmsg_store::{Options, Store, Sync};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedSender;

use crate::conn::Push;
use crate::db::Db;
use crate::log::log;
use crate::metrics::Metrics;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How to run the server.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub data_dir: PathBuf,
    pub web_root: Option<PathBuf>,
    pub sync: Sync,
}

impl Default for Config {
    fn default() -> Self {
        Self { listen: "0.0.0.0:7400".into(), data_dir: "data".into(), web_root: None, sync: Sync::Always }
    }
}

/// Live connections, by user.
#[derive(Default)]
pub struct Hub {
    conns: Mutex<HashMap<UserId, (u64, UnboundedSender<Push>)>>,
    next: AtomicU64,
}

impl Hub {
    /// Registers a connection. An older connection of the same user is told
    /// to close.
    pub fn register(&self, user: UserId, tx: UnboundedSender<Push>) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let old = self.conns.lock().unwrap_or_else(|e| e.into_inner()).insert(user, (id, tx));
        if let Some((_, old)) = old {
            let _ = old.send(Push::Replaced);
        }
        id
    }

    pub fn unregister(&self, user: &UserId, id: u64) {
        let mut c = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if c.get(user).is_some_and(|(i, _)| *i == id) {
            c.remove(user);
        }
    }

    pub fn push(&self, user: &UserId, p: Push) {
        if let Some((_, tx)) = self.conns.lock().unwrap_or_else(|e| e.into_inner()).get(user) {
            let _ = tx.send(p);
        }
    }

    pub fn online(&self) -> usize {
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Shared server state.
pub struct Server {
    pub keys: ServerKeys,
    pub db: Db,
    pub hub: Hub,
    pub metrics: Metrics,
    pub config: Config,
    started: Instant,
}

impl Server {
    /// Opens the data directory, creating the server keys on first run.
    pub fn open(config: Config) -> io::Result<Arc<Self>> {
        std::fs::create_dir_all(&config.data_dir)?;
        move_aside_v1_data(&config.data_dir)?;
        let keys = load_or_create_keys(&config.data_dir.join("server.key"))?;
        let store = Store::open(config.data_dir.join("pqmsg.db"), Options { sync: config.sync, ..Options::default() })?;
        Ok(Arc::new(Self {
            keys,
            db: Db::new(store),
            hub: Hub::default(),
            metrics: Metrics::default(),
            config,
            started: Instant::now(),
        }))
    }

    pub fn fingerprint(&self) -> String {
        self.keys.fingerprint()
    }

    fn info_json(&self) -> String {
        format!(
            "{{\"name\":\"pqmsg\",\"version\":\"{VERSION}\",\"fingerprint\":\"{}\",\
             \"protocol\":{PROTOCOL},\
             \"transport\":\"P-384+ML-KEM-1024+HQC-256, ChaCha20-Poly1305\",\
             \"e2e\":\"PQXDH (P-384+ML-KEM-1024+HQC-256), Double Ratchet with P-384 and ML-KEM-1024 steps\",\
             \"signatures\":\"ECDSA P-384+ML-DSA-87\"}}",
            self.fingerprint()
        )
    }
}

/// pqmsg 0.2 changed every key type, so the keys and accounts of a 0.1
/// server cannot be used. Its files are moved into `pqmsg-0.1/` inside the
/// data directory, untouched, and the server starts fresh.
fn move_aside_v1_data(dir: &Path) -> io::Result<()> {
    let key = dir.join("server.key");
    let Ok(bytes) = std::fs::read(&key) else { return Ok(()) };
    if bytes.first() != Some(&1) {
        return Ok(());
    }
    let old = dir.join("pqmsg-0.1");
    std::fs::create_dir_all(&old)?;
    for name in ["server.key", "pqmsg.db"] {
        let from = dir.join(name);
        if from.exists() {
            std::fs::rename(&from, old.join(name))?;
        }
    }
    log!("moved the pqmsg 0.1 keys and database to {}: 0.2 uses new keys, so users sign up again", old.display());
    Ok(())
}

fn load_or_create_keys(path: &Path) -> io::Result<ServerKeys> {
    match std::fs::read(path) {
        Ok(b) => ServerKeys::from_bytes(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let keys = ServerKeys::generate();
            let tmp = path.with_extension("tmp");
            write_private(&tmp, &keys.to_bytes())?;
            std::fs::rename(&tmp, path)?;
            Ok(keys)
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    std::fs::write(path, data)
}

/// Accepts connections until the listener fails.
pub async fn serve(server: Arc<Server>, listener: TcpListener) -> io::Result<()> {
    loop {
        let (stream, addr) = listener.accept().await?;
        let server = server.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(server, stream, addr.to_string()).await {
                log!("{addr}: {e}");
            }
        });
    }
}

async fn handle(server: Arc<Server>, mut stream: TcpStream, peer: String) -> io::Result<()> {
    let Some((req, rest)) = http::read_request(&mut stream).await? else { return Ok(()) };
    if req.is_websocket() {
        let Some(key) = req.header("sec-websocket-key").map(str::to_owned) else {
            return http::respond(&mut stream, "400 Bad Request", "text/plain", &[], b"missing websocket key").await;
        };
        conn::run(server, stream, key, rest, peer).await;
        return Ok(());
    }
    if req.method != "GET" && req.method != "HEAD" {
        return http::respond(&mut stream, "405 Method Not Allowed", "text/plain", &[], b"").await;
    }
    let cors = [("Access-Control-Allow-Origin", "*")];
    match req.path.split('?').next().unwrap_or("/") {
        "/healthz" => http::respond(&mut stream, "200 OK", "text/plain", &[], b"ok\n").await,
        "/metrics" => {
            let body = server.metrics.render(
                server.db.user_count(),
                server.db.store().stats(),
                server.started.elapsed().as_secs(),
            );
            http::respond(&mut stream, "200 OK", "text/plain; version=0.0.4", &[], body.as_bytes()).await
        }
        "/.well-known/pqmsg" => {
            http::respond(&mut stream, "200 OK", "application/json", &cors, server.info_json().as_bytes()).await
        }
        path => {
            let file = server.config.web_root.as_deref().and_then(|root| http::static_path(root, path));
            match file {
                Some(f) => match tokio::fs::read(&f).await {
                    Ok(body) => {
                        let ct = http::content_type(&f);
                        http::respond(&mut stream, "200 OK", ct, &[("Cache-Control", "no-cache")], &body).await
                    }
                    Err(_) => http::respond(&mut stream, "404 Not Found", "text/plain", &[], b"not found\n").await,
                },
                None if path == "/" => {
                    let body = format!(
                        "pqmsgd {VERSION}\nfingerprint {}\nconnect over WebSocket on this address\n",
                        server.fingerprint()
                    );
                    http::respond(&mut stream, "200 OK", "text/plain; charset=utf-8", &[], body.as_bytes()).await
                }
                None => http::respond(&mut stream, "404 Not Found", "text/plain", &[], b"not found\n").await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_from_pqmsg_0_1_is_moved_aside() {
        let dir = std::env::temp_dir().join(format!("pqmsg-v1-move-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("server.key"), [1u8, 9, 9, 9]).unwrap();
        std::fs::write(dir.join("pqmsg.db"), b"PQMSGDB1").unwrap();

        let config = Config { listen: "127.0.0.1:0".into(), data_dir: dir.clone(), web_root: None, sync: Sync::Never };
        let server = Server::open(config).unwrap();
        assert_eq!(server.fingerprint().len(), 32);
        assert_eq!(std::fs::read(dir.join("pqmsg-0.1/server.key")).unwrap(), [1u8, 9, 9, 9]);
        assert_eq!(std::fs::read(dir.join("pqmsg-0.1/pqmsg.db")).unwrap(), b"PQMSGDB1");
        assert_eq!(std::fs::read(dir.join("server.key")).unwrap()[0], pqmsg_crypto::transport::VERSION);
        drop(server);

        // A 0.2 key is left where it is.
        let fp = {
            let config = Config { listen: "x".into(), data_dir: dir.clone(), web_root: None, sync: Sync::Never };
            Server::open(config).unwrap().fingerprint()
        };
        let config = Config { listen: "x".into(), data_dir: dir.clone(), web_root: None, sync: Sync::Never };
        assert_eq!(Server::open(config).unwrap().fingerprint(), fp);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
