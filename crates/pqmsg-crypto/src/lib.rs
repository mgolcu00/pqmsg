//! Cryptography for pqmsg.
//!
//! pqmsg does not bet on one kind of mathematics. Every session key is
//! derived from secrets of three unrelated families: elliptic curves
//! (P-384), structured lattices (ML-KEM-1024) and error-correcting codes
//! (HQC-256), so it stays secret as long as any one of them holds. The
//! ratchet renews the curve and lattice secrets on every reply. Identity
//! signatures are hybrid too (ECDSA P-384 and ML-DSA-87).

#![forbid(unsafe_code)]

pub mod primitives;

mod error;
pub use error::Error;
pub mod keys;
pub mod pqxdh;
pub mod ratchet;
pub mod session;
pub mod transport;
