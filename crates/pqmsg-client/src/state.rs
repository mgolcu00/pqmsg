//! What a client keeps between runs. Save it after every change: it holds
//! the identity and the ratchet state of every conversation.

use std::collections::BTreeMap;

use pqmsg_crypto::keys::{Identity, PrekeySecrets, PublicIdentity};
use pqmsg_crypto::session::Session;
use pqmsg_proto::{Decode, DecodeError, Encode, Reader, UserId, Writer, codec};

/// Version 2 (pqmsg 0.2) changed every key type; a version 1 state cannot be
/// carried over.
const STATE_VERSION: u8 = 2;
/// Sessions kept per peer (more than one only after simultaneous starts).
pub const MAX_SESSIONS_PER_PEER: usize = 3;

/// Someone this client has talked to.
#[derive(Clone, Debug)]
pub struct Contact {
    pub handle: Option<String>,
    pub identity: PublicIdentity,
}

/// The full client state.
#[derive(Clone)]
pub struct ClientState {
    pub identity: Identity,
    pub prekeys: PrekeySecrets,
    /// Fingerprint of the server's keys, pinned on first connect.
    pub server_pin: Option<String>,
    /// The handle this client has claimed on the server.
    pub handle: Option<String>,
    pub(crate) sessions: BTreeMap<UserId, Vec<Session>>,
    pub(crate) contacts: BTreeMap<UserId, Contact>,
}

impl ClientState {
    /// A fresh identity with no sessions.
    pub fn new() -> Self {
        Self {
            identity: Identity::generate(),
            prekeys: PrekeySecrets::default(),
            server_pin: None,
            handle: None,
            sessions: BTreeMap::new(),
            contacts: BTreeMap::new(),
        }
    }

    pub fn user_id(&self) -> UserId {
        self.identity.user_id()
    }

    pub fn contacts(&self) -> impl Iterator<Item = (&UserId, &Contact)> {
        self.contacts.iter()
    }

    pub fn contact_by_handle(&self, handle: &str) -> Option<(UserId, &Contact)> {
        self.contacts.iter().find(|(_, c)| c.handle.as_deref() == Some(handle)).map(|(id, c)| (*id, c))
    }

    pub fn has_session(&self, peer: &UserId) -> bool {
        self.sessions.get(peer).is_some_and(|s| !s.is_empty())
    }
}

impl Default for ClientState {
    fn default() -> Self {
        Self::new()
    }
}

impl Encode for ClientState {
    fn encode(&self, w: &mut Writer) {
        w.u8(STATE_VERSION)
            .put(&self.identity)
            .put(&self.prekeys)
            .opt(self.server_pin.as_deref(), |w, s| {
                w.str(s);
            })
            .opt(self.handle.as_deref(), |w, s| {
                w.str(s);
            });
        let sessions: Vec<_> = self.sessions.iter().collect();
        w.list(&sessions, |w, (id, list)| {
            w.put(*id).list(list, |w, s| {
                w.put(s);
            });
        });
        let contacts: Vec<_> = self.contacts.iter().collect();
        w.list(&contacts, |w, (id, c)| {
            w.put(*id)
                .opt(c.handle.as_deref(), |w, h| {
                    w.str(h);
                })
                .put(&c.identity);
        });
    }
}

impl Decode for ClientState {
    fn decode(r: &mut Reader<'_>) -> codec::Result<Self> {
        match r.u8()? {
            STATE_VERSION => {}
            1 => {
                return Err(DecodeError::Invalid(
                    "state from pqmsg 0.1, whose keys 0.2 no longer uses; make a new one",
                ));
            }
            _ => return Err(DecodeError::Invalid("client state version")),
        }
        const MAX: usize = 1_000_000;
        let identity = r.get()?;
        let prekeys = r.get()?;
        let server_pin = r.opt(|r| r.str_max(64).map(str::to_owned))?;
        let handle = r.opt(|r| r.str_max(64).map(str::to_owned))?;
        let sessions = r
            .list(MAX, |r| Ok((r.get::<UserId>()?, r.list(MAX_SESSIONS_PER_PEER, Reader::get)?)))?
            .into_iter()
            .collect();
        let contacts = r
            .list(MAX, |r| {
                Ok((
                    r.get::<UserId>()?,
                    Contact { handle: r.opt(|r| r.str_max(64).map(str::to_owned))?, identity: r.get()? },
                ))
            })?
            .into_iter()
            .collect();
        Ok(Self { identity, prekeys, server_pin, handle, sessions, contacts })
    }
}
