# Linkpoint-Bot

A clean-room Rust scripted-agent bot for Second Life / OpenSim grids — a
successor to the Corrade concept, written from public protocol facts
(see [docs/SOURCES.md](docs/SOURCES.md)), not from Corrade's source.

Part of the Linkpoint family. Open source under LGPL-3.0-only.

## Status

Session 1 (2026-12-14): workspace scaffold plus slice-1 protocol
primitives with unit tests. No live grid connection yet — the session
layer is the next slice, and its proof runs against a local OpenSim test
grid from a UDP-capable host before any Second Life login.

## Architecture

- `crates/bot-protocol` — pure codecs and state machines, zero
  dependencies, no sockets/clock/filesystem:
  - packet framing (flags, big-endian sequence, extra header, appended ACKs)
  - zerocoding encode/decode
  - reliable-delivery bookkeeping (ack tracking, duplicate suppression,
    retransmit scheduling as caller-driven logic)
  - session-handshake message encoders (`UseCircuitCode`,
    `CompleteAgentMovement`, `AgentUpdate`, `StartPingCheck` /
    `CompletePingCheck`, `PacketAck`)
  - grid login: XML-RPC `login_to_simulator` request builder, response
    parser, and the password-hash rule (MD5 `$1$` prefix; truncate to 16
    characters only for Linden hosts; pre-hashed values pass through)
- `crates/linkpoint-bot` — the bot binary (stub entry point in slice 1).

Later slices add the session layer (UDP circuit + HTTPS caps), bot
commands, the control API, and reconnect/packaging. Transport and timers
live there, never in `bot-protocol`, so every protocol transition stays
unit-testable.

## Security model

- Dedicated scripted-agent account only — never a main avatar.
- Secrets come from the environment or the OS keyring on the host.
  The config file holds no password and no password hash, and secrets
  never appear in chat, logs, or this repository.
- Control API binds `127.0.0.1:18810` by default, token-authenticated,
  with per-group permission scopes and rate limits. No default password;
  exposing it beyond localhost is an explicit operator decision.
- Every command the bot executes is audit-logged.
- Builds run in GitHub Actions; the bot runs on a UDP-capable host
  (operator's PC or a small VPS).

## Configuration

Copy `linkpoint-bot.example.toml` to `linkpoint-bot.toml` and fill in the
placeholders. The example contains no real credentials.

## Roadmap (MVP slices, each with its proof)

1. **Session core.** Login, `UseCircuitCode`, `CompleteAgentMovement`,
   RegionHandshake reply, `AgentUpdate` heartbeat, ping replies,
   `PacketAck` handling, logout. Proof: stays in-region on the local
   OpenSim test grid from a UDP-capable host for 30 minutes.
   *(Slice 1 of this repo: the primitives underneath it.)*
2. **Caps + event queue.** Seed capability fetch, EventQueueGet long
   poll with ack/id handling and backoff. Proof: receives chat and IM
   events on the test grid.
3. **Bot commands v1.** Local chat, IMs, group chat, teleport,
   sit/stand, follow, offer handling, region/agent info. Proof:
   scripted command run against the test grid, each command audit-logged.
4. **Control API.** Localhost HTTP JSON + WebSocket event stream,
   per-group scopes, rate limits, token auth. Proof: drive slices 1–3
   entirely through the API; unauthenticated/out-of-scope calls refused.
5. **Reconnect + packaging.** Backoff reconnect, region-crossing
   recovery, single static Windows/Linux binary from GitHub Actions,
   TOML config. Proof: kill/restart the grid connection and watch it
   recover; Windows binary verified on the operator's PC against the
   test grid before any Second Life login.

After the MVP: an optional Corrade-compatibility shim for the common
command/notification subset, then the long tail (inventory, objects,
land, economy, appearance) as its own slices.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

CI runs the same checks on Linux and Windows and uploads the bot binary
as a build artifact.
