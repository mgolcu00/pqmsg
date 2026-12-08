//! Profiles: one identity and one server per file under ~/.pqmsg.

use std::path::PathBuf;

use pqmsg_client::ClientState;
use pqmsg_proto::{Decode, Encode, Reader, Writer};

pub struct Profile {
    pub name: String,
    pub server: String,
    pub state: ClientState,
}

fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("PQMSG_HOME") {
        return h.into();
    }
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| ".".into()).join(".pqmsg")
}

fn encode(server: &str, state: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed(b"PQMSGP1").str(server).bytes(state);
    w.into_bytes()
}

impl Profile {
    pub fn path(name: &str) -> PathBuf {
        home().join(format!("{name}.profile"))
    }

    pub fn exists(name: &str) -> bool {
        Self::path(name).exists()
    }

    pub fn create(name: &str, server: &str, state: ClientState) -> Result<Self, String> {
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || name.is_empty() {
            return Err("profile names use letters, digits, '-' and '_'".into());
        }
        if !server.starts_with("ws://") {
            return Err("the server url looks like ws://host:7400".into());
        }
        let p = Self { name: name.into(), server: server.trim_end_matches('/').into(), state };
        write_private(&Self::path(name), &encode(&p.server, &p.state.to_bytes()))?;
        Ok(p)
    }

    pub fn load(name: &str) -> Result<Self, String> {
        let path = Self::path(name);
        let bytes = std::fs::read(&path).map_err(|_| {
            format!(
                "no profile '{name}' yet; create one with: pqmsg --profile {name} init ws://127.0.0.1:7400 <handle>"
            )
        })?;
        let mut r = Reader::new(&bytes);
        let bad = |e: pqmsg_proto::DecodeError| format!("{} is damaged: {e}", path.display());
        if r.fixed(7).map_err(bad)? != b"PQMSGP1" {
            return Err(format!("{} is not a pqmsg profile", path.display()));
        }
        let server = r.str_max(1024).map_err(bad)?.to_owned();
        let state = r.bytes().map_err(bad)?;
        if state.first() == Some(&1) {
            return Err(format!(
                "{} was made by pqmsg 0.1, whose keys 0.2 no longer uses.\n\
                 Move it aside and make a new profile: pqmsg --profile {name} init {server} <handle>",
                path.display()
            ));
        }
        let state = ClientState::from_bytes(state).map_err(bad)?;
        Ok(Self { name: name.into(), server, state })
    }

    /// A callback that writes new state to this profile's file.
    pub fn saver(&self) -> impl Fn(&[u8]) + Send + 'static {
        let path = Self::path(&self.name);
        let server = self.server.clone();
        move |state: &[u8]| {
            if let Err(e) = write_private(&path, &encode(&server, state)) {
                eprintln!("pqmsg: could not save {}: {e}", path.display());
            }
        }
    }
}

/// Writes atomically, readable only by the owner.
fn write_private(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}
