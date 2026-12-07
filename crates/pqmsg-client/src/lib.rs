//! The pqmsg client SDK.
//!
//! * [`Engine`] is the whole client as a sans-IO state machine: feed it the
//!   frames you receive, send the frames it gives you, read its events. It
//!   runs anywhere Rust runs, including the browser.
//! * [`Client`] (feature `net`, on by default) drives the engine over a
//!   WebSocket with tokio and reconnects on its own.
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use pqmsg_client::{Client, ClientState, Event};
//!
//! let state = ClientState::new();
//! let mut alice = Client::connect("ws://127.0.0.1:7400", state, |bytes| {
//!     std::fs::write("alice.state", bytes).unwrap();
//! })
//! .await?;
//! alice.set_handle("alice").await?;
//! alice.send_text("@bob", "hello from the post-quantum side").await?;
//! while let Some(event) = alice.next_event().await {
//!     if let Event::Message(m) = event {
//!         println!("{:?}: {}", m.from_handle, m.text);
//!     }
//! }
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]

pub mod engine;
#[cfg(feature = "net")]
pub mod net;
pub mod state;

pub use engine::{Engine, Event, Group, IncomingMessage, MessageId, OpId, Outcome, Target, new_group_id};
#[cfg(feature = "net")]
pub use net::{Client, ClientError};
pub use pqmsg_proto::UserId;
pub use state::ClientState;
