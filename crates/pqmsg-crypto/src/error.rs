use core::fmt;

use pqmsg_proto::DecodeError;

/// Every way a cryptographic operation can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A key had the wrong size or was not a valid point or encoding.
    BadKey(&'static str),
    /// A signature did not verify.
    BadSignature,
    /// Authenticated decryption failed: the message was tampered with,
    /// or it was encrypted under another key.
    Decrypt,
    /// A message could not be parsed.
    Decode(DecodeError),
    /// A protocol rule was broken.
    Protocol(&'static str),
    /// A prekey that the message names is not (or no longer) held.
    UnknownPrekey,
    /// A message arrived twice or far too late.
    Replay,
    /// Too many messages were skipped in one chain.
    TooManySkipped,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadKey(what) => write!(f, "bad key: {what}"),
            Self::BadSignature => f.write_str("signature did not verify"),
            Self::Decrypt => f.write_str("decryption failed"),
            Self::Decode(e) => write!(f, "decode: {e}"),
            Self::Protocol(why) => write!(f, "protocol error: {why}"),
            Self::UnknownPrekey => f.write_str("unknown prekey"),
            Self::Replay => f.write_str("message already received"),
            Self::TooManySkipped => f.write_str("too many skipped messages"),
        }
    }
}

impl std::error::Error for Error {}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}
