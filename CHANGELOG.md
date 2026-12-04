# Changelog

Все значимые изменения в SkadiCore фиксируются в этом файле.

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
проект следует [Semantic Versioning](https://semver.org/lang/ru/).

## [Unreleased]

### Changed

- **TUIC backend → Itsusinn v2.1.0 (протокол v5)**: рендер `tuic-server` TOML переведён на `[backend.quinn.congestion_control] controller = "bbr"`, клиентский JSON — на top-level `server`/`uuid`/`password` + `[tls]` + `[backend]` (congestion_control — вложенная таблица `{ controller = ... }`); поле `udp_relay_mode` убрано (в v5 отсутствует)

### Security

- `cargo deny` / `cargo audit`: ignore `RUSTSEC-2026-0620` (curve25519-dalek AVX-512 backend, не собирается на stable; 4.1.3 тянется через vendored rustls и не имеет фикса в 4.x). Advisory `tokio`, `rustix`, `rustls-webpki`, `webpki-roots`, `etherparse` закрыты `cargo update`. `heapless` 0.8 unsound-адвизори (`RUSTSEC-2026-0574..0582`) закрыты bump `netstack-smoltcp` 0.2.4 → 0.2.5 (`smoltcp` 0.14.0 → `heapless` 0.9.4); попутно `pin-project-lite` 0.2.17 (yanked) → 0.2.19.

## [0.1.3] - 2026-09-27

### Changed

- **Vendored rustls REALITY fork → 0.23.45**; `tokio-rustls` 0.26 (`ring`); unify gRPC TLS with workspace rustls; install process-level `ring` CryptoProvider
- **`skadi-core`**: drop unused `tokio` / `tracing`; optional feature `serde` (default on) for config types
- Dependabot cargo wave: bump `clap` 4.6.7, `base64` 0.23, `thiserror` 2; ignore `sha2`≥0.11 / `aes-gcm`≥0.11 / `ml-kem`≥0.3 until RustCrypto/hkdf coordinated bump
- GitHub Actions: `checkout` v7, `setup-go` v7, `upload-artifact` v7, `download-artifact` v8, `softprops/action-gh-release` v3
- Dependabot triage: bump `toml` 1.1, `rcgen` 0.14, `x509-parser` 0.18, `criterion` 0.8, `metrics-exporter-prometheus` 0.18; ignore `tokio-rustls`≥0.26 / `rand`≥0.9 / `hkdf`≥0.13 / `x25519-dalek`≥3 / `prost`/`tonic` majors until rustls rebase or coordinated bump
- **rcgen 0.14**: `CertifiedKey.key_pair` → `signing_key` in tests/helpers

### Security

- SSRF `is_forbidden_ip`: block CGNAT (`100.64/10`), benchmarking (`198.18/15`), IPv4 multicast, and IPv4-mapped IPv6 (`::ffff:…`) under the same rules

### Added

- **Client SOCKS5 auth** — `[client.socks5] auth = "user-pass"` + `[[client.socks5.users]]` (RFC 1929); warn if non-loopback listen without auth
- **IPv6 client configs** — `remote.server` / `client.listen` в форме `[IPv6]:port`; примеры `client-ipv6.toml`, `client-xray-ipv6.json`
- **`docs/THROTTLING.md`** — обход троттлинга через zapret / ByeDPI / SpoofDPI (без NFQUEUE в ядре)
- **examples × Xray Docker e2e** — `scripts/examples-xray-docker-e2e.sh` + CI job `examples-xray-e2e` (REALITY / VLESS-TLS / REALITY+XHTTP)
- **rustls-reality upstream sync** — `UPSTREAM.toml`/`UPSTREAM.md`, weekly Action `sync-rustls-reality`, `renovate.json` + Dependabot (cargo/actions)
- **InboundHandler / OutboundTransport** — трейты + `handshake_inbound` / `OutboundTransport::connect`; `handle_connection` без жёстких веток negotiate/handshake
- **AWG traffic e2e** (`awg_traffic_e2e`): L3 TCP echo через два netns + реальные `amneziawg-go`/`awg`
- `scripts/install-sidecar-bins.sh`: установка AmneziaWG tools + `go install` amneziawg-go v3

### Fixed

- Client `remote.server`: корректный разбор bracketed IPv6 (`[::1]:443`); без скобок — явная ошибка
- AWG `awg setconf`: strip `Address`/`MTU`/`DNS` (wg-quick-only) перед setconf
- AWG managers: `ip addr replace` + `ip link set up` после setconf

## [0.1.2] - 2026-09-20

### Added

- **Клиентский Hysteria2** (`[hysteria2]`): `skadicore client` → `hysteria client` → локальный SOCKS5
- **Клиентский TUIC** (`[tuic]`): `skadicore client` → `tuic-client` → локальный SOCKS5
- Примеры `examples/client-hysteria2/`, `examples/client-tuic/`
- Документация `[transport.hysteria2]` / `[transport.tuic]` и клиентских секций в `CONFIGURATION.md`
- **Traffic e2e** Hy2/TUIC с реальными бинарниками: `hysteria2_traffic_e2e`, `tuic_traffic_e2e` (skip без bins)
- CI job **`sidecar-traffic-e2e`** + `scripts/install-sidecar-bins.sh` (hysteria v2.10.0, tuic 1.7.2)

### Fixed

- TUIC server render (Itsusinn 1.7+): top-level `server`, `[users]`, `dual_stack = false`, `drop_loopback/private = false`
- TUIC client render: `allow_insecure` → `skip_cert_verify`

## [0.1.1] - 2026-09-19

### Added

- **Клиентский XHTTP** (`[remote.xhttp]`): stream-one / stream-up / packet-up поверх plain, TLS или REALITY
- Пример **`examples/client-reality-xhttp-vless/`** + e2e `client_socks5_vless_reality_xhttp_e2e`
- **`remote.reality.kex_mode`** на клиенте (`classic` / `hybrid_pq`, паритет с сервером)
- Пример **`examples/client-reality-vless-tun/`** (TUN + REALITY)
- **`CODE_OF_CONDUCT.md`** (Contributor Covenant 2.1), шаблоны GitHub PR/issue

### Changed

- При включённом `[remote.xhttp]` REALITY/TLS outbound использует ALPN только `http/1.1`
- **`docs/RELEASING.md`** — подробное руководство по релизам и minisign
- **`docs/CONFIGURATION.md`** — секции `[remote.reality]`, `[remote.xhttp]`
- **`SECURITY.md`** — политика поддержки для релизных тегов
- README: дорожная карта VLESS/REALITY, статус релизов

### Fixed

- Release workflow: путь к бинарнику minisign в официальном tarball (`minisign-linux/x86_64/`)
- Release signing: поддержка `MINISIGN_KEY_PASSPHRASE` и sync `sign-release.sh` с default branch

## [0.1.0] - 2026-09-19

Первый публичный релиз: сервер `skadicore`, VLESS/SOCKS5, TLS/REALITY (inbound и нативный клиент), TUN, observability, CI и GitHub Releases.

### Added

#### Сервер и конфигурация

- Workspace: `skadi-core`, `skadi-protocol`, `skadi-transport`, `skadi-server`, `skadi-api`, `skadi-config`
- TOML-конфиг, `skadicore check-config`, SIGHUP reload `[protocol.*]`
- `skadicore genkey reality` / `genkey awg`
- `skadi_server::run()` для интеграционных тестов
- `skadi_core::Protocol`, sniffing SOCKS5/VLESS

#### Протоколы

- **SOCKS5** — CONNECT, user/pass (RFC 1929), fuzz; CONNECT over TLS (e2e); опционально BIND и UDP ASSOCIATE
- **VLESS** — TCP/UDP, Mux, XUDP hit/reconnect, flow `xtls-rprx-vision` (reject)
- Hot reload пользователей (`UserStore`), gRPC API + Bearer, rate limit, опциональный TLS API
- **gRPC audit log** — `api.audit_log` (default `true`), target `skadi.grpc.audit`

#### Транспорт

- **TLS inbound** — PEM, SNI (`[[transport.tls.certificates]]`), ALPN, TLS 1.3
- **TLS outbound** — проверка CA
- **REALITY** — `rustls-reality`, fallback на `dest`, short_ids, e2e с Xray-core
- **`rustls::reality::RealityServerCertVerifier`** — проверка REALITY leaf по HMAC-SHA512; re-export в `skadi_transport::reality`
- **REALITY-rkn-fix** — per-connection Ed25519, `impersonate_cert` / fetch с `dest`
- **XHTTP** — stream-one, stream-up, packet-up; пример REALITY+XHTTP + e2e
- **AmneziaWG** — `[transport.awg]`, client mode, NAT, export, `examples/awg-vpn/`
- **Hysteria2 / TUIC** — MVP через внешние бинарники + examples

#### Клиент

- `skadicore client` — локальный SOCKS5 → VLESS+TLS
- **REALITY outbound (native)** — vendored rustls ClientHello seal, `RealityTlsOutboundTransport`, `[remote.reality]`; TCP на `remote.server`, SNI на `remote.reality.server_name`
- E2E: `client_socks5_vless_reality_e2e`, `reality_native_tls_e2e`
- **TUN (Linux)** — routing, DNS hijack, DoH/DoT upstream, block system DoT/DoH, PMTUD (Phase 1 + runtime ICMP Phase 2)
- Предупреждения DNS-утечек (`socks5` vs `socks5h`)
- Пример `examples/client-reality-vless/`

#### Безопасность и аудит

- Per-IP auth rate limit, SSRF `outbound.allow_private`, маскирование Bearer в логах
- UUID не в plaintext при auth failure
- `deny.toml` (supply chain), документация PQ/SN-DL (`docs/RISKS.md`, `SECURITY.md`)
- PQ-KEX `kex_mode = "hybrid_pq"` для TLS и REALITY

#### Наблюдаемость и ops

- Prometheus `/metrics`, `/healthz`, structured logging (`json` / `pretty`)
- **`scripts/probe-test.sh`** — TLS summary, опциональный JA3, тайминги dest vs Skadi
- **`scripts/smoke-transports.sh`** — `check-config` для AWG / Hysteria2 / TUIC

#### Тестирование и CI

- fmt, clippy, test, audit, deny, miri, tarpaulin (≥70%), proptest, soak (`scripts/soak.sh`)
- Кросс-сборка musl (x86_64, aarch64), Windows/macOS, Docker, GitHub Releases + minisign
- IPv6 `listen` (dual-stack), property/load/soak e2e
- CI: optional job `smoke-transports`

#### Документация и примеры

- `README`, `docs/*`, `examples/` (REALITY, VLESS TLS, SOCKS5 TLS, client, soak)
- **`CONTRIBUTING.md`**, `AGENTS.md` для AI-агентов
- **`docs/RELEASING.md`** — теги и GitHub Releases

### Changed

- Handlers на `AsyncRead + AsyncWrite` вместо привязки к `TcpStream`
- Парсеры SOCKS5/VLESS вынесены в `parse.rs` для fuzz и юнит-тестов
- **`skadi-config`** — server TOML + validation вынесены из `skadi-server`
- Пример AWG — плейсхолдеры ключей; `check-config` пропускает криптопроверку для `<...>`

### Fixed

- Дублирование `MAX_METHODS` в SOCKS5
- Экспорт модуля `vless` из `skadi-protocol`

### Security

- Constant-time сравнение паролей и UUID; лимиты парсеров; таймауты handshake
- VLESS: молчаливое закрытие при неверном UUID (anti-probe)

---

## Как вести этот файл

1. Значимые изменения — в `[Unreleased]` сразу, не ждать релиза.
2. При релизе: переименовать `[Unreleased]` в `[X.Y.Z] - YYYY-MM-DD`, открыть новый пустой `[Unreleased]`.
3. Писать с точки зрения пользователя; для security — отдельная секция **Security**.
4. Ссылки на PR/issue по возможности: `([#42](https://github.com/RioTwWks/SkadiCore/pull/42))`.

Типы секций: **Added**, **Changed**, **Deprecated**, **Removed**, **Fixed**, **Security**.

[Unreleased]: https://github.com/RioTwWks/SkadiCore/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/RioTwWks/SkadiCore/releases/tag/v0.1.3
[0.1.2]: https://github.com/RioTwWks/SkadiCore/releases/tag/v0.1.2
[0.1.1]: https://github.com/RioTwWks/SkadiCore/releases/tag/v0.1.1
[0.1.0]: https://github.com/RioTwWks/SkadiCore/releases/tag/v0.1.0
