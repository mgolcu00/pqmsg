//! A small, strict binary codec.
//!
//! Integers are LEB128 varints, byte strings are length-prefixed, and every
//! decoder checks lengths against what is left in the buffer before it
//! allocates. Decoding a whole value fails if any bytes are left over.

use core::fmt;

/// Why a value could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ended in the middle of a value.
    UnexpectedEnd,
    /// A varint was longer than its type allows.
    VarintOverflow,
    /// A length or count is larger than the input or the allowed maximum.
    TooLong,
    /// A fixed-size field had the wrong length.
    BadLength { expected: usize, got: usize },
    /// An enum tag is unknown.
    UnknownTag(u64),
    /// A string is not valid UTF-8.
    BadUtf8,
    /// Bytes were left over after the value.
    TrailingBytes(usize),
    /// The value is well formed but not allowed.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEnd => f.write_str("input ended early"),
            Self::VarintOverflow => f.write_str("varint overflow"),
            Self::TooLong => f.write_str("length out of range"),
            Self::BadLength { expected, got } => {
                write!(f, "expected {expected} bytes, got {got}")
            }
            Self::UnknownTag(t) => write!(f, "unknown tag {t}"),
            Self::BadUtf8 => f.write_str("string is not UTF-8"),
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes"),
            Self::Invalid(why) => write!(f, "invalid value: {why}"),
        }
    }
}

impl std::error::Error for DecodeError {}

pub type Result<T> = core::result::Result<T, DecodeError>;

/// Appends encoded values to a byte vector.
#[derive(Default, Debug)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(n: usize) -> Self {
        Self { buf: Vec::with_capacity(n) }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(v as u8)
    }

    pub fn varint(&mut self, mut v: u64) -> &mut Self {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(byte);
                return self;
            }
            self.buf.push(byte | 0x80);
        }
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.varint(v as u64)
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.varint(v)
    }

    /// Raw bytes with no length prefix. Use for fixed-size fields.
    pub fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// Length-prefixed bytes.
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.varint(v.len() as u64);
        self.fixed(v)
    }

    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }

    pub fn opt<T>(&mut self, v: Option<&T>, f: impl FnOnce(&mut Self, &T)) -> &mut Self
    where
        T: ?Sized,
    {
        match v {
            Some(x) => {
                self.u8(1);
                f(self, x);
            }
            None => {
                self.u8(0);
            }
        }
        self
    }

    pub fn list<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) -> &mut Self {
        self.varint(items.len() as u64);
        for it in items {
            f(self, it);
        }
        self
    }

    pub fn put<T: Encode + ?Sized>(&mut self, v: &T) -> &mut Self {
        v.encode(self);
        self
    }
}

/// Reads values from a byte slice.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Fails if any bytes are left.
    pub fn finish(&self) -> Result<()> {
        match self.remaining() {
            0 => Ok(()),
            n => Err(DecodeError::TrailingBytes(n)),
        }
    }

    pub fn u8(&mut self) -> Result<u8> {
        let b = *self.buf.get(self.pos).ok_or(DecodeError::UnexpectedEnd)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Invalid("bool")),
        }
    }

    pub fn varint(&mut self) -> Result<u64> {
        let mut v: u64 = 0;
        for i in 0..10 {
            let b = self.u8()?;
            let part = (b & 0x7f) as u64;
            if i == 9 && part > 1 {
                return Err(DecodeError::VarintOverflow);
            }
            v |= part << (7 * i);
            if b & 0x80 == 0 {
                // Reject non-minimal encodings so every value has one byte form.
                if i > 0 && b == 0 {
                    return Err(DecodeError::Invalid("non-minimal varint"));
                }
                return Ok(v);
            }
        }
        Err(DecodeError::VarintOverflow)
    }

    pub fn u32(&mut self) -> Result<u32> {
        u32::try_from(self.varint()?).map_err(|_| DecodeError::VarintOverflow)
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.varint()
    }

    pub fn fixed(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(DecodeError::UnexpectedEnd);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.fixed(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    /// Length-prefixed bytes, at most `max` long.
    pub fn bytes_max(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.len_prefix(max)?;
        self.fixed(n)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        self.bytes_max(usize::MAX)
    }

    /// Length-prefixed bytes that must be exactly `n` long.
    pub fn bytes_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        let got = self.len_prefix(usize::MAX)?;
        if got != n {
            return Err(DecodeError::BadLength { expected: n, got });
        }
        self.fixed(n)
    }

    pub fn str_max(&mut self, max: usize) -> Result<&'a str> {
        core::str::from_utf8(self.bytes_max(max)?).map_err(|_| DecodeError::BadUtf8)
    }

    pub fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => f(self).map(Some),
            _ => Err(DecodeError::Invalid("option tag")),
        }
    }

    /// A list of at most `max` items. Each item must take at least one byte,
    /// so a count larger than the remaining input is rejected up front.
    pub fn list<T>(&mut self, max: usize, mut f: impl FnMut(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        let n = self.len_prefix(max)?;
        if n > self.remaining() {
            return Err(DecodeError::TooLong);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(f(self)?);
        }
        Ok(out)
    }

    pub fn get<T: Decode>(&mut self) -> Result<T> {
        T::decode(self)
    }

    fn len_prefix(&mut self, max: usize) -> Result<usize> {
        let n = self.varint()?;
        let n = usize::try_from(n).map_err(|_| DecodeError::TooLong)?;
        if n > max || n > self.remaining() {
            return Err(DecodeError::TooLong);
        }
        Ok(n)
    }
}

/// A type with a binary encoding.
pub trait Encode {
    fn encode(&self, w: &mut Writer);

    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// A type that can be read back from its binary encoding.
pub trait Decode: Sized {
    fn decode(r: &mut Reader<'_>) -> Result<Self>;

    /// Decodes a whole buffer; trailing bytes are an error.
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let v = Self::decode(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for v in [0u64, 1, 127, 128, 300, 16_383, 16_384, u32::MAX as u64, u64::MAX] {
            let mut w = Writer::new();
            w.varint(v);
            let bytes = w.into_bytes();
            let mut r = Reader::new(&bytes);
            assert_eq!(r.varint().unwrap(), v);
            r.finish().unwrap();
        }
    }

    #[test]
    fn rejects_non_minimal_varint() {
        let mut r = Reader::new(&[0x80, 0x00]);
        assert!(r.varint().is_err());
    }

    #[test]
    fn rejects_length_past_end() {
        let mut w = Writer::new();
        w.varint(1 << 40);
        let bytes = w.into_bytes();
        assert_eq!(Reader::new(&bytes).bytes(), Err(DecodeError::TooLong));
    }

    #[test]
    fn random_input_never_panics() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let len = (seed % 40) as usize;
            let bytes: Vec<u8> = (0..len).map(|i| (seed >> (i % 8 * 8)) as u8).collect();
            let mut r = Reader::new(&bytes);
            let _ = r.list(1000, |r| r.bytes().map(|b| b.len()));
            let _ = Reader::new(&bytes).str_max(64);
            let _ = Reader::new(&bytes).opt(|r| r.u64());
        }
    }
}
