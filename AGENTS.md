# SkadiCore — Project Instructions

Rust proxy core for censorship circumvention (hybrid of Xray and sing-box ideas).
License: AGPL-3.0-or-later.

## Read first (on demand, not preloaded)

- `README.md` — current state and quick start
- `TODO.md` — roadmap, priorities, definition of done
- `docs/ARCHITECTURE.md` — layers, data flow, decisions
- `docs/PROTOCOLS.md` — SOCKS5/VLESS wire details

## Crate map

| Crate | Responsibility |
| --- | --- |
| `skadi-core` | Types only (`Endpoint`, `Session`, `UserId`, `Error`); no `tokio::net`, no protocols |
| `skadi-transport` | TCP/TLS/XHTTP/REALITY (+ AWG/Hy2/TUIC backends); knows nothing about SOCKS5/VLESS |
| `skadi-protocol` | Pure parsers in `parse.rs`; I/O in `handler.rs` |
| `skadi-config` | Server TOML schema + validation |
| `skadi-api` | Protobuf schema (`proto/skadi.proto`) + tonic-generated gRPC |
| `skadi-client` | Client mode (TUN, sidecars) |
| `skadi-server` | Accept loop, protocol selection, relay; binary `skadicore` |

Layer order: `skadi-core` → `skadi-transport` / `skadi-protocol` → `skadi-server`.
Crossing crate boundaries is a sign the architecture drifted.

## Hard rules

- **Never edit `third_party/rustls-reality/`** in normal tasks. Only when explicitly
  asked to sync upstream — follow `third_party/rustls-reality/UPSTREAM.md`.
- Any parser change in `crates/skadi-protocol` must pass `proptest` and must not
  break the `crates/skadi-api/proto/skadi.proto` contract.
- Respect `deny.toml` (banned TLS stacks: `openssl`, `native-tls`) and `.gitleaks.toml`.

## Security

- No custom crypto. Use vetted crates only: `rustls`, `ring`, `aes-gcm`, `x25519-dalek`.
- REALITY via `rustls-reality`, never from scratch.
- Constant-time comparison (`subtle`) for passwords and UUIDs.
- VLESS auth failure: close silently, no reply.
- Never log passwords, UUIDs, keys, or traffic payloads.
- Never disable TLS certificate verification.

## Code style

- `thiserror` for library errors, `anyhow` for binary context.
- `tracing`, not `println!`/`eprintln!`.
- No `unwrap()`/`expect()` on the hot path or in parsers.
- `unsafe` only with a `// SAFETY:` justification.
- `rustfmt.toml`: `max_width = 100`. Workspace edition: 2021.

## Parsers (critical)

- Pure functions, no I/O: `fn parse_request(input: &[u8]) -> Result<(T, usize), ParseError>`.
- Enforce length limits before allocation (`MAX_DOMAIN`, `MAX_ADDONS`, ...).
- No panics: `checked_add`, length checks before indexing.
- Unit tests + fuzz target + proptest for every parser.

## Protocol asymmetry

- SOCKS5: `send_reply` after `connect()` (reply carries the bound address).
- VLESS: 2-byte response header inside `handshake()`, before connect.
- Do not unify prematurely.

## Adding a protocol / transport

- Protocol: `crates/skadi-protocol/src/<proto>/` (`parse.rs`, `handler.rs`, `config.rs`),
  impl `InboundHandler`, fuzz target, config section, then update `docs/PROTOCOLS.md`,
  `docs/CONFIGURATION.md`, and `CHANGELOG.md`.
- Transport: new file in `crates/skadi-transport/src/`, impl `OutboundTransport`
  (`connect` → `Self::Stream: AsyncRead + AsyncWrite + Unpin`), keep handlers generic
  over `S: AsyncRead + AsyncWrite + Unpin`.

## Verification before commit

```bash
cargo fmt
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

## Soak test

```bash
./scripts/soak.sh --quick          # ~2 min smoke
SOAK_DURATION=24h ./scripts/soak.sh
```

## Commits & PRs

- Commit messages: full sentences describing what and why.
- Commit `Cargo.lock` (application/binary).
- Never commit `target/`, `.env`, `minisign.key`, or secrets.
- PRs: draft by default, base `main`.

## Keep docs in sync

| Change | Files |
| --- | --- |
| New protocol | `docs/PROTOCOLS.md`, `docs/CONFIGURATION.md` |
| Architecture | `docs/ARCHITECTURE.md` |
| Any feature | `CHANGELOG.md` (`[Unreleased]`) |
| Public API | `README.md` |
| Roadmap shift | `TODO.md` |

## Escalation

- REALITY/TLS uncertainty → `docs/RISKS.md`, do not invent.
- Vulnerability → `SECURITY.md`, not a public issue.
