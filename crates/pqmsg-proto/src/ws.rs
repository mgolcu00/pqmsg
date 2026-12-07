//! A sans-IO WebSocket (RFC 6455) codec: framing, masking, fragment
//! reassembly and the opening handshake key. Only binary messages, ping,
//! pong and close are used by pqmsg; text frames are refused.
//!
//! SHA-1 and base64 live here only for `Sec-WebSocket-Accept`, which the
//! RFC defines with them. They play no part in pqmsg's security.

/// What a frame carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    Continuation = 0,
    Text = 1,
    Binary = 2,
    Close = 8,
    Ping = 9,
    Pong = 10,
}

impl Opcode {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Continuation,
            1 => Self::Text,
            2 => Self::Binary,
            8 => Self::Close,
            9 => Self::Ping,
            10 => Self::Pong,
            _ => return None,
        })
    }

    fn is_control(self) -> bool {
        (self as u8) & 0x8 != 0
    }
}

/// A complete message or control frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    /// A frame broke the RFC (reserved bits, bad opcode, bad control frame...).
    Protocol(&'static str),
    /// A message is larger than allowed.
    TooLarge,
}

impl core::fmt::Display for WsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protocol(why) => write!(f, "websocket protocol error: {why}"),
            Self::TooLarge => f.write_str("websocket message too large"),
        }
    }
}

impl std::error::Error for WsError {}

/// Encodes one unfragmented frame. Clients must pass a mask; servers must not.
pub fn encode(opcode: Opcode, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode as u8);
    let m = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(m | n as u8),
        n if n <= u16::MAX as usize => {
            out.push(m | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(m | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// Which side of the connection the decoder is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Expects masked frames from clients.
    Server,
    /// Expects unmasked frames from the server.
    Client,
}

/// Buffers bytes from the socket and yields whole messages.
#[derive(Debug)]
pub struct Decoder {
    role: Role,
    max: usize,
    buf: Vec<u8>,
    partial: Option<Vec<u8>>,
}

impl Decoder {
    pub fn new(role: Role, max_message: usize) -> Self {
        Self { role, max: max_message, buf: Vec::new(), partial: None }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next complete message, if the buffer holds one.
    #[allow(clippy::should_implement_trait)] // fallible, so not an Iterator
    pub fn next(&mut self) -> Result<Option<Message>, WsError> {
        loop {
            let Some((fin, opcode, payload, used)) = self.parse_frame()? else { return Ok(None) };
            self.buf.drain(..used);
            if opcode.is_control() {
                if !fin || payload.len() > 125 {
                    return Err(WsError::Protocol("bad control frame"));
                }
                return Ok(Some(match opcode {
                    Opcode::Ping => Message::Ping(payload),
                    Opcode::Pong => Message::Pong(payload),
                    _ => Message::Close,
                }));
            }
            match (opcode, self.partial.as_mut()) {
                (Opcode::Text, _) => return Err(WsError::Protocol("text frames are not used")),
                (Opcode::Binary, None) if fin => return Ok(Some(Message::Binary(payload))),
                (Opcode::Binary, None) => self.partial = Some(payload),
                (Opcode::Continuation, Some(p)) => {
                    if p.len() + payload.len() > self.max {
                        return Err(WsError::TooLarge);
                    }
                    p.extend_from_slice(&payload);
                    if fin {
                        return Ok(Some(Message::Binary(self.partial.take().unwrap_or_default())));
                    }
                }
                _ => return Err(WsError::Protocol("unexpected continuation")),
            }
        }
    }

    /// `(fin, opcode, payload, bytes used)` for the first whole frame.
    #[allow(clippy::type_complexity)]
    fn parse_frame(&self) -> Result<Option<(bool, Opcode, Vec<u8>, usize)>, WsError> {
        let b = &self.buf;
        if b.len() < 2 {
            return Ok(None);
        }
        let fin = b[0] & 0x80 != 0;
        if b[0] & 0x70 != 0 {
            return Err(WsError::Protocol("reserved bits set"));
        }
        let opcode = Opcode::from_u8(b[0] & 0x0f).ok_or(WsError::Protocol("unknown opcode"))?;
        let masked = b[1] & 0x80 != 0;
        match (self.role, masked) {
            (Role::Server, false) => return Err(WsError::Protocol("client frames must be masked")),
            (Role::Client, true) => return Err(WsError::Protocol("server frames must not be masked")),
            _ => {}
        }
        let (len, mut pos) = match b[1] & 0x7f {
            126 => {
                if b.len() < 4 {
                    return Ok(None);
                }
                (u16::from_be_bytes([b[2], b[3]]) as u64, 4)
            }
            127 => {
                if b.len() < 10 {
                    return Ok(None);
                }
                (u64::from_be_bytes(b[2..10].try_into().expect("8 bytes")), 10)
            }
            n => (n as u64, 2),
        };
        if len > self.max as u64 {
            return Err(WsError::TooLarge);
        }
        let len = len as usize;
        let key = if masked {
            if b.len() < pos + 4 {
                return Ok(None);
            }
            let k: [u8; 4] = b[pos..pos + 4].try_into().expect("4 bytes");
            pos += 4;
            Some(k)
        } else {
            None
        };
        if b.len() < pos + len {
            return Ok(None);
        }
        let mut payload = b[pos..pos + len].to_vec();
        if let Some(k) = key {
            for (i, x) in payload.iter_mut().enumerate() {
                *x ^= k[i % 4];
            }
        }
        Ok(Some((fin, opcode, payload, pos + len)))
    }
}

/// The `Sec-WebSocket-Accept` value for a client's `Sec-WebSocket-Key`.
pub fn accept_key(client_key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = client_key.trim().as_bytes().to_vec();
    input.extend_from_slice(GUID.as_bytes());
    base64(&sha1(&input))
}

/// Standard base64 with padding.
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// SHA-1, for the WebSocket handshake only.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().expect("4 bytes"));
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6455_accept_example() {
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn base64_vectors() {
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn masked_round_trip_in_pieces() {
        for len in [0usize, 5, 125, 126, 300, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let wire = encode(Opcode::Binary, &payload, Some([1, 2, 3, 4]));
            let mut d = Decoder::new(Role::Server, 1 << 20);
            for chunk in wire.chunks(7) {
                d.push(chunk);
            }
            assert_eq!(d.next().unwrap(), Some(Message::Binary(payload)));
            assert_eq!(d.next().unwrap(), None);
        }
    }

    #[test]
    fn fragments_are_reassembled() {
        let mut d = Decoder::new(Role::Client, 1 << 20);
        let mut first = encode(Opcode::Binary, b"hel", None);
        first[0] &= 0x7f; // not final
        let ping = encode(Opcode::Ping, b"p", None);
        let last = encode(Opcode::Continuation, b"lo", None);
        d.push(&first);
        d.push(&ping);
        d.push(&last);
        assert_eq!(d.next().unwrap(), Some(Message::Ping(b"p".to_vec())));
        assert_eq!(d.next().unwrap(), Some(Message::Binary(b"hello".to_vec())));
    }

    #[test]
    fn rules_are_enforced() {
        let mut d = Decoder::new(Role::Server, 1 << 20);
        d.push(&encode(Opcode::Binary, b"x", None));
        assert!(d.next().is_err(), "unmasked client frame");

        let mut d = Decoder::new(Role::Server, 10);
        d.push(&encode(Opcode::Binary, &[0; 11], Some([0; 4])));
        assert_eq!(d.next(), Err(WsError::TooLarge));

        let mut d = Decoder::new(Role::Client, 100);
        d.push(&encode(Opcode::Text, b"hi", None));
        assert!(d.next().is_err(), "text frames");
    }
}
