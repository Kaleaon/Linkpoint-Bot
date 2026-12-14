//! UDP packet framing: header, message-number encoding and appended ACKs.
//!
//! Layout (see docs/SOURCES.md):
//! - byte 0: flags (zerocoded 0x80, reliable 0x40, resent 0x20, ack 0x10)
//! - bytes 1..5: sequence number, big-endian u32
//! - byte 5: extra-header length, followed by that many extra bytes
//! - then the body: message number (1, 2 or 4 bytes by frequency) followed
//!   by the message fields, zerocoded as a whole when the flag is set
//! - if the ack flag is set, appended ACKs follow the body: one little-endian
//!   u32 sequence number each, with a final count byte.
//!
//! TODO-verify: whether appended ACKs sit outside the zerocoded region on
//! every grid implementation; this codec treats them as unencoded tail bytes,
//! matching the documented packet layout.

use crate::zerocode::{zerocode_decode, zerocode_encode};
use crate::ProtocolError;

/// Packet flag: body is zerocoded.
pub const FLAG_ZEROCODED: u8 = 0x80;
/// Packet flag: sender wants an acknowledgement.
pub const FLAG_RELIABLE: u8 = 0x40;
/// Packet flag: this is a retransmission.
pub const FLAG_RESENT: u8 = 0x20;
/// Packet flag: appended ACKs follow the body.
pub const FLAG_ACK: u8 = 0x10;

/// Message-number frequency classes from the message template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageId {
    /// 1 byte: `0x01..=0xFE`.
    High(u8),
    /// 2 bytes: `0xFF` then the number.
    Medium(u8),
    /// 4 bytes: `0xFFFF` then the number, big-endian.
    Low(u16),
    /// 4 bytes: a fixed assigned value `0xFFFFFFFA..=0xFFFFFFFF`.
    Fixed(u32),
}

impl MessageId {
    /// Append the wire encoding of this message number to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            MessageId::High(n) => out.push(n),
            MessageId::Medium(n) => out.extend_from_slice(&[0xFF, n]),
            MessageId::Low(n) => {
                out.extend_from_slice(&[0xFF, 0xFF]);
                out.extend_from_slice(&n.to_be_bytes());
            }
            MessageId::Fixed(n) => out.extend_from_slice(&n.to_be_bytes()),
        }
    }

    /// Decode a message number from the front of `body`, returning it and
    /// the number of bytes consumed.
    pub fn decode(body: &[u8]) -> Result<(MessageId, usize), ProtocolError> {
        let first = *body.first().ok_or(ProtocolError::Truncated)?;
        if first != 0xFF {
            return Ok((MessageId::High(first), 1));
        }
        let second = *body.get(1).ok_or(ProtocolError::Truncated)?;
        if second != 0xFF {
            return Ok((MessageId::Medium(second), 2));
        }
        if body.len() < 4 {
            return Err(ProtocolError::Truncated);
        }
        let value = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        if value >= 0xFFFF_FFFA {
            Ok((MessageId::Fixed(value), 4))
        } else {
            Ok((MessageId::Low((value & 0xFFFF) as u16), 4))
        }
    }
}

/// One framed UDP packet. `body` is the decoded (un-zerocoded) message
/// number plus message fields; framing handles zerocoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Flag bits other than zerocoded/ack, which are derived on encode.
    pub reliable: bool,
    /// True when this packet is a retransmission of an earlier sequence.
    pub resent: bool,
    /// Sequence number assigned by the circuit.
    pub sequence: u32,
    /// Extra header bytes (usually empty).
    pub extra: Vec<u8>,
    /// Whether the body should be zerocoded on the wire.
    pub zerocoded: bool,
    /// Message number and fields, un-zerocoded.
    pub body: Vec<u8>,
    /// Sequence numbers acknowledged by appending them to this packet.
    pub appended_acks: Vec<u32>,
}

impl Packet {
    /// A plain unreliable packet with no extra header or appended ACKs.
    pub fn new(sequence: u32, body: Vec<u8>) -> Packet {
        Packet {
            reliable: false,
            resent: false,
            sequence,
            extra: Vec::new(),
            zerocoded: false,
            body,
            appended_acks: Vec::new(),
        }
    }

    /// The message number at the front of the body, if it decodes.
    pub fn message_id(&self) -> Result<MessageId, ProtocolError> {
        Ok(MessageId::decode(&self.body)?.0)
    }

    /// Serialize to wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.extra.len() > u8::MAX as usize || self.appended_acks.len() > u8::MAX as usize {
            return Err(ProtocolError::TooLarge);
        }
        let mut flags = 0u8;
        if self.zerocoded {
            flags |= FLAG_ZEROCODED;
        }
        if self.reliable {
            flags |= FLAG_RELIABLE;
        }
        if self.resent {
            flags |= FLAG_RESENT;
        }
        if !self.appended_acks.is_empty() {
            flags |= FLAG_ACK;
        }
        let mut out = Vec::with_capacity(6 + self.extra.len() + self.body.len() + 8);
        out.push(flags);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.push(self.extra.len() as u8);
        out.extend_from_slice(&self.extra);
        if self.zerocoded {
            out.extend_from_slice(&zerocode_encode(&self.body));
        } else {
            out.extend_from_slice(&self.body);
        }
        if !self.appended_acks.is_empty() {
            for ack in &self.appended_acks {
                out.extend_from_slice(&ack.to_le_bytes());
            }
            out.push(self.appended_acks.len() as u8);
        }
        Ok(out)
    }

    /// Parse wire bytes into a packet, decoding zerocoding and appended ACKs.
    pub fn decode(wire: &[u8]) -> Result<Packet, ProtocolError> {
        if wire.len() < 6 {
            return Err(ProtocolError::Truncated);
        }
        let flags = wire[0];
        let sequence = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]);
        let extra_len = wire[5] as usize;
        let body_start = 6usize
            .checked_add(extra_len)
            .filter(|start| *start <= wire.len())
            .ok_or(ProtocolError::Truncated)?;
        let extra = wire[6..body_start].to_vec();
        let mut rest = &wire[body_start..];

        let mut appended_acks = Vec::new();
        if flags & FLAG_ACK != 0 {
            let count = *rest.last().ok_or(ProtocolError::Truncated)? as usize;
            let ack_bytes = count.checked_mul(4).ok_or(ProtocolError::TooLarge)?;
            if rest.len() < ack_bytes + 1 {
                return Err(ProtocolError::Truncated);
            }
            let split = rest.len() - ack_bytes - 1;
            for chunk in rest[split..rest.len() - 1].chunks_exact(4) {
                appended_acks.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            rest = &rest[..split];
        }

        let zerocoded = flags & FLAG_ZEROCODED != 0;
        let body = if zerocoded {
            zerocode_decode(rest)?
        } else {
            rest.to_vec()
        };

        Ok(Packet {
            reliable: flags & FLAG_RELIABLE != 0,
            resent: flags & FLAG_RESENT != 0,
            sequence,
            extra,
            zerocoded,
            body,
            appended_acks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_id_encodings() {
        let cases = [
            (MessageId::High(4), vec![4]),
            (MessageId::Medium(2), vec![0xFF, 2]),
            (MessageId::Low(249), vec![0xFF, 0xFF, 0, 249]),
            (
                MessageId::Fixed(0xFFFF_FFFB),
                vec![0xFF, 0xFF, 0xFF, 0xFB],
            ),
        ];
        for (id, wire) in cases {
            let mut out = Vec::new();
            id.encode(&mut out);
            assert_eq!(out, wire);
            let (decoded, used) = MessageId::decode(&wire).unwrap();
            assert_eq!(decoded, id);
            assert_eq!(used, wire.len());
        }
    }

    #[test]
    fn packet_round_trip_plain() {
        let mut packet = Packet::new(0x0102_0304, vec![0xFF, 0xFF, 0, 3, 9, 8, 7]);
        packet.reliable = true;
        let wire = packet.encode().unwrap();
        assert_eq!(wire[0], FLAG_RELIABLE);
        assert_eq!(&wire[1..5], &[1, 2, 3, 4]);
        assert_eq!(wire[5], 0);
        assert_eq!(Packet::decode(&wire).unwrap(), packet);
    }

    #[test]
    fn packet_round_trip_zerocoded_with_acks_and_extra() {
        let mut packet = Packet::new(42, vec![4, 0, 0, 0, 0, 1, 0, 0]);
        packet.zerocoded = true;
        packet.extra = vec![0xAA, 0xBB];
        packet.appended_acks = vec![7, 0x0102_0304];
        let wire = packet.encode().unwrap();
        assert_eq!(wire[0], FLAG_ZEROCODED | FLAG_ACK);
        assert_eq!(wire[5], 2);
        // Appended ACKs are little-endian with a trailing count byte.
        assert_eq!(&wire[wire.len() - 9..], &[7, 0, 0, 0, 4, 3, 2, 1, 2]);
        assert_eq!(Packet::decode(&wire).unwrap(), packet);
    }

    #[test]
    fn truncated_packets_are_errors() {
        assert_eq!(Packet::decode(&[0, 0, 0]), Err(ProtocolError::Truncated));
        // Extra-header length runs past the end.
        assert_eq!(
            Packet::decode(&[0, 0, 0, 0, 1, 9, 1]),
            Err(ProtocolError::Truncated)
        );
        // ACK flag set but no room for the claimed ACKs.
        assert_eq!(
            Packet::decode(&[FLAG_ACK, 0, 0, 0, 1, 0, 3]),
            Err(ProtocolError::Truncated)
        );
    }
}
