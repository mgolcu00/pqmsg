//! Cryptography for pqmsg.
//!
//! Every key agreement is hybrid: X25519 and ML-KEM-768 secrets are both fed
//! into the key derivation, so a session stays secret as long as either one
//! holds. Identity signatures are hybrid too (Ed25519 and ML-DSA-65).

#![forbid(unsafe_code)]

pub mod primitives;

mod error;
pub use error::Error;
pub mod keys;
pub mod pqxdh;
pub mod ratchet;
pub mod session;
pub mod transport;
