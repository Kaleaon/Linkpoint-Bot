//! Clean-room protocol primitives for Linkpoint-Bot, a Rust scripted-agent
//! bot for Second Life / OpenSim grids.
//!
//! Everything here is a pure codec or state machine: no sockets, no clock,
//! no filesystem. The session layer (later slices) owns transport and
//! timers and drives these primitives. Protocol facts and their public
//! sources are recorded in `docs/SOURCES.md` at the repository root.
//!
//! Slice 1 contents: packet framing, zerocoding, reliable-delivery
//! bookkeeping, the session-handshake message encoders, and grid login
//! (XML-RPC request/response plus the password-hash rule).

pub mod login;
pub mod md5;
pub mod messages;
pub mod packet;
pub mod reliable;
pub mod uuid;
pub mod zerocode;

pub use packet::{MessageId, Packet};
pub use uuid::Uuid;

/// Errors from the pure codecs in this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    /// Input ended before a complete structure could be read.
    Truncated,
    /// Zerocoded data contained a zero run-length.
    InvalidZerocode,
    /// A value exceeds what the wire format can carry.
    TooLarge,
    /// A message body did not carry the expected message number.
    UnexpectedMessage,
    /// A login response was not an XML-RPC method response.
    MalformedLoginResponse,
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            ProtocolError::Truncated => "truncated input",
            ProtocolError::InvalidZerocode => "invalid zerocode run",
            ProtocolError::TooLarge => "value too large for wire format",
            ProtocolError::UnexpectedMessage => "unexpected message number",
            ProtocolError::MalformedLoginResponse => "malformed login response",
        };
        f.write_str(text)
    }
}

impl std::error::Error for ProtocolError {}
