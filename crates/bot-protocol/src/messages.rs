//! Encoders (and the few decoders slice 1 needs) for the session-handshake
//! messages. Layouts are the public message-template facts cited in
//! docs/SOURCES.md. Field values are little-endian; only the message number
//! and the packet sequence are big-endian. Each function returns the packet
//! body: message number followed by fields, ready for `Packet` framing.

use crate::packet::MessageId;
use crate::uuid::Uuid;
use crate::ProtocolError;

fn body(id: MessageId, fields: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + fields.len());
    id.encode(&mut out);
    out.extend_from_slice(fields);
    out
}

/// `UseCircuitCode` (Low 3): first message on a circuit, sent reliably.
/// Fields: Code U32, SessionID LLUUID, ID (agent) LLUUID.
pub fn use_circuit_code(circuit_code: u32, session_id: Uuid, agent_id: Uuid) -> Vec<u8> {
    let mut fields = Vec::with_capacity(36);
    fields.extend_from_slice(&circuit_code.to_le_bytes());
    fields.extend_from_slice(&session_id.0);
    fields.extend_from_slice(&agent_id.0);
    body(MessageId::Low(3), &fields)
}

/// `CompleteAgentMovement` (Low 249): establishes avatar presence after
/// `UseCircuitCode`. Fields: AgentID, SessionID, CircuitCode U32.
pub fn complete_agent_movement(agent_id: Uuid, session_id: Uuid, circuit_code: u32) -> Vec<u8> {
    let mut fields = Vec::with_capacity(36);
    fields.extend_from_slice(&agent_id.0);
    fields.extend_from_slice(&session_id.0);
    fields.extend_from_slice(&circuit_code.to_le_bytes());
    body(MessageId::Low(249), &fields)
}

/// Agent state for `AgentUpdate`. Only the flags a bot needs are named;
/// the raw byte is always available.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentUpdate {
    /// Body rotation quaternion (x, y, z); w is derived by the simulator.
    pub body_rotation: [f32; 3],
    /// Head rotation quaternion (x, y, z).
    pub head_rotation: [f32; 3],
    /// State byte (typing 0x04, editing 0x10).
    pub state: u8,
    /// Camera centre in region-local coordinates.
    pub camera_center: [f32; 3],
    /// Camera forward axis.
    pub camera_at_axis: [f32; 3],
    /// Camera left axis.
    pub camera_left_axis: [f32; 3],
    /// Camera up axis.
    pub camera_up_axis: [f32; 3],
    /// Draw distance in metres.
    pub far: f32,
    /// Control flags bitfield (movement keys and friends).
    pub control_flags: u32,
    /// Flags byte (hide-title 0x01).
    pub flags: u8,
}

impl AgentUpdate {
    /// A stationary heartbeat: identity rotations, camera looking +X,
    /// no controls pressed.
    pub fn idle() -> AgentUpdate {
        AgentUpdate {
            body_rotation: [0.0, 0.0, 0.0],
            head_rotation: [0.0, 0.0, 0.0],
            state: 0,
            camera_center: [0.0, 0.0, 0.0],
            camera_at_axis: [1.0, 0.0, 0.0],
            camera_left_axis: [0.0, 1.0, 0.0],
            camera_up_axis: [0.0, 0.0, 1.0],
            far: 128.0,
            control_flags: 0,
            flags: 0,
        }
    }
}

/// `AgentUpdate` (High 4, zerocoded on the wire — the caller sets
/// `Packet::zerocoded`). Sent regularly as the presence heartbeat.
pub fn agent_update(agent_id: Uuid, session_id: Uuid, update: &AgentUpdate) -> Vec<u8> {
    let mut fields = Vec::with_capacity(111);
    fields.extend_from_slice(&agent_id.0);
    fields.extend_from_slice(&session_id.0);
    for value in update
        .body_rotation
        .iter()
        .chain(update.head_rotation.iter())
    {
        fields.extend_from_slice(&value.to_le_bytes());
    }
    fields.push(update.state);
    for value in update
        .camera_center
        .iter()
        .chain(update.camera_at_axis.iter())
        .chain(update.camera_left_axis.iter())
        .chain(update.camera_up_axis.iter())
    {
        fields.extend_from_slice(&value.to_le_bytes());
    }
    fields.extend_from_slice(&update.far.to_le_bytes());
    fields.extend_from_slice(&update.control_flags.to_le_bytes());
    fields.push(update.flags);
    body(MessageId::High(4), &fields)
}

/// `StartPingCheck` (High 1): PingID U8, OldestUnacked U32.
pub fn start_ping_check(ping_id: u8, oldest_unacked: u32) -> Vec<u8> {
    let mut fields = Vec::with_capacity(5);
    fields.push(ping_id);
    fields.extend_from_slice(&oldest_unacked.to_le_bytes());
    body(MessageId::High(1), &fields)
}

/// Decode a `StartPingCheck` body into (ping id, oldest unacked).
pub fn decode_start_ping_check(body_bytes: &[u8]) -> Result<(u8, u32), ProtocolError> {
    let (id, used) = MessageId::decode(body_bytes)?;
    if id != MessageId::High(1) {
        return Err(ProtocolError::UnexpectedMessage);
    }
    let fields = body_bytes.get(used..).ok_or(ProtocolError::Truncated)?;
    if fields.len() < 5 {
        return Err(ProtocolError::Truncated);
    }
    Ok((
        fields[0],
        u32::from_le_bytes([fields[1], fields[2], fields[3], fields[4]]),
    ))
}

/// `CompletePingCheck` (High 2): the reply to `StartPingCheck`, echoing
/// the PingID. Field: PingID U8.
pub fn complete_ping_check(ping_id: u8) -> Vec<u8> {
    body(MessageId::High(2), &[ping_id])
}

/// `PacketAck` (Fixed 0xFFFFFFFB): a variable block of U32 sequence numbers,
/// count byte first, each ID little-endian.
pub fn packet_ack(sequences: &[u32]) -> Result<Vec<u8>, ProtocolError> {
    if sequences.len() > u8::MAX as usize {
        return Err(ProtocolError::TooLarge);
    }
    let mut fields = Vec::with_capacity(1 + sequences.len() * 4);
    fields.push(sequences.len() as u8);
    for sequence in sequences {
        fields.extend_from_slice(&sequence.to_le_bytes());
    }
    Ok(body(MessageId::Fixed(0xFFFF_FFFB), &fields))
}

/// Decode a `PacketAck` body into the acknowledged sequence numbers.
pub fn decode_packet_ack(body_bytes: &[u8]) -> Result<Vec<u32>, ProtocolError> {
    let (id, used) = MessageId::decode(body_bytes)?;
    if id != MessageId::Fixed(0xFFFF_FFFB) {
        return Err(ProtocolError::UnexpectedMessage);
    }
    let fields = body_bytes.get(used..).ok_or(ProtocolError::Truncated)?;
    let count = *fields.first().ok_or(ProtocolError::Truncated)? as usize;
    if fields.len() < 1 + count * 4 {
        return Err(ProtocolError::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    for chunk in fields[1..1 + count * 4].chunks_exact(4) {
        out.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Uuid {
        Uuid::parse("123e4567-e89b-12d3-a456-426614174000").unwrap()
    }

    fn session() -> Uuid {
        Uuid::parse("123e4567-e89b-12d3-a456-426614174001").unwrap()
    }

    #[test]
    fn use_circuit_code_layout() {
        let body = use_circuit_code(0x0102_0304, session(), agent());
        assert_eq!(&body[0..4], &[0xFF, 0xFF, 0, 3]);
        // Circuit code is little-endian.
        assert_eq!(&body[4..8], &[4, 3, 2, 1]);
        assert_eq!(&body[8..24], &session().0);
        assert_eq!(&body[24..40], &agent().0);
        assert_eq!(body.len(), 40);
    }

    #[test]
    fn complete_agent_movement_layout() {
        let body = complete_agent_movement(agent(), session(), 0x0102_0304);
        assert_eq!(&body[0..4], &[0xFF, 0xFF, 0, 249]);
        assert_eq!(&body[4..20], &agent().0);
        assert_eq!(&body[20..36], &session().0);
        assert_eq!(&body[36..40], &[4, 3, 2, 1]);
    }

    #[test]
    fn agent_update_layout_and_length() {
        let body = agent_update(agent(), session(), &AgentUpdate::idle());
        assert_eq!(body[0], 4);
        // 1 id + 16 + 16 uuids + 12 + 12 quaternions + 1 state
        // + 4 * 12 camera vectors + 4 far + 4 controls + 1 flags.
        assert_eq!(body.len(), 1 + 32 + 24 + 1 + 48 + 4 + 4 + 1);
        // Far = 128.0 little-endian sits before control flags and flags.
        let far = &body[body.len() - 9..body.len() - 5];
        assert_eq!(far, &128.0f32.to_le_bytes());
    }

    #[test]
    fn ping_check_round_trip() {
        // Documented example: ping 0x58, oldest unacked 1364 (0x554).
        let body = start_ping_check(0x58, 1364);
        assert_eq!(body, vec![1, 0x58, 0x54, 0x05, 0x00, 0x00]);
        assert_eq!(decode_start_ping_check(&body).unwrap(), (0x58, 1364));
        assert_eq!(complete_ping_check(0x58), vec![2, 0x58]);
        assert_eq!(
            decode_start_ping_check(&complete_ping_check(1)),
            Err(ProtocolError::UnexpectedMessage)
        );
    }

    #[test]
    fn packet_ack_round_trip() {
        let body = packet_ack(&[1, 0x0102_0304]).unwrap();
        assert_eq!(&body[0..4], &[0xFF, 0xFF, 0xFF, 0xFB]);
        assert_eq!(body[4], 2);
        assert_eq!(&body[5..9], &[1, 0, 0, 0]);
        assert_eq!(&body[9..13], &[4, 3, 2, 1]);
        assert_eq!(decode_packet_ack(&body).unwrap(), vec![1, 0x0102_0304]);
        assert!(packet_ack(&vec![0; 256]).is_err());
    }
}
