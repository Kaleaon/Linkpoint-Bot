# Protocol sources (clean-room record)

Linkpoint-Bot is written from public protocol facts. No code was copied
from Corrade, from any earlier Linkpoint Rust tree, or from any other
client implementation. Behaviour references were used as specification
only. Facts that could not be verified from a public source are marked
TODO-verify in the code instead of being invented.

## Packet framing and message numbers

- Second Life Wiki, "Packet Layout":
  <http://wiki.secondlife.com/wiki/Packet_Layout>
  Header layout (flags byte, big-endian sequence, extra-header length),
  flag values (zerocoded 0x80, reliable 0x40, resent 0x20, ack 0x10),
  zerocode run encoding (0x00 + count, 1..=255), message-number frequency
  ranges (High 0x01..=0xFE, Medium 0xFF01..=0xFFFE,
  Low 0xFFFF0001..=0xFFFFFFF9, Fixed 0xFFFFFFFA..=0xFFFFFFFF), variable
  blocks carry a one-byte repeat count, appended ACKs are little-endian
  sequence numbers with a trailing count.
- The message template the layout references:
  <https://github.com/secondlife/viewer/blob/develop/scripts/messages/message_template.msg>

## Handshake message layouts

- `UseCircuitCode` Low 3, fields Code U32 / SessionID / ID:
  <https://wiki.secondlife.com/wiki/UseCircuitCode> (via search extract)
- `CompleteAgentMovement` Low 249, fields AgentID / SessionID /
  CircuitCode U32, sent after `UseCircuitCode`:
  <https://wiki.secondlife.com/wiki/CompleteAgentMovement>
- `AgentUpdate` High 4 Zerocoded, AgentData block layout and control-flag
  values: <https://wiki.secondlife.com/wiki/AgentUpdate>
- `StartPingCheck` High 1, PingID U8 / OldestUnacked U32 (little-endian),
  with the documented example packet `00 00 00 05 55 00 01 58 54 05 00 00`
  used as a test vector; recipient replies `CompletePingCheck` (High 2)
  echoing the PingID: <https://wiki.secondlife.com/wiki/StartPingCheck>
  (via search extract)
- `PacketAck` Fixed 0xFFFFFFFB, Packets variable block of U32 IDs,
  count byte first, IDs little-endian:
  <https://wiki.secondlife.com/wiki/PacketAck>

Field values in message bodies are little-endian; only the message
number and packet sequence are big-endian. Quaternions travel as three
f32 components (x, y, z) with w derived; vectors as three f32.

## Login

- Second Life Wiki, "Current login protocols":
  <http://wiki.secondlife.com/wiki/Current_login_protocols>
  XML-RPC `login_to_simulator`, required parameters
  (first/last/passwd/start/channel/platform/mac/id0/options),
  `passwd` is `$1$` + MD5 hex, and the presence sequence
  UseCircuitCode → CompleteAgentMovement → AgentUpdate.
- Password truncation rule: Linden login hosts only read the first 16
  password characters, so truncation happens before hashing for
  `lindenlab.com` / `secondlife.com` hosts (including subdomains) and
  never for OpenSim grids. Established by Linkpoint's own live testing
  against its OpenSim test grid (Nov 28, 2026), mirroring documented
  LibreMetaverse login behaviour as specification.

## MD5

- RFC 1321, "The MD5 Message-Digest Algorithm", including the appendix
  A.5 test suite used as unit-test vectors. MD5 is used only because the
  login protocol mandates it.

## Open TODO-verify items

- Whether appended ACKs sit outside the zerocoded region on every grid
  implementation (codec treats them as unencoded tail bytes).
- Login response parser against a captured OpenSim response before the
  first live login.
- RegionHandshake reply details (slice 1 session core, next session).
