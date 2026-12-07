//! Wire format for pqmsg: a strict binary codec and the frames a client and
//! the server exchange inside the encrypted transport.
//!
//! This crate has no dependencies.

pub mod codec;
pub mod id;
pub mod wire;
pub mod ws;

pub use codec::{Decode, DecodeError, Encode, Reader, Writer};
pub use id::UserId;
