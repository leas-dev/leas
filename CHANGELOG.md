# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
adapted for this project: no releases are tagged yet, so entries are
grouped by month instead of version, newest first. Heading dates are
month precision only, and headings carry no version links because no
versions exist yet. Categories follow the Keep a Changelog order:
Added, Changed, Deprecated, Removed, Fixed, Security.

## Unreleased

No unreleased changes yet.

## 2026-12

### Added

- Pure link-state law in its own crate. Link and endpoint state is derived
  from probe facts, persisted, and exposed through page and batch filters.
- Pair gate applied on success, with probe targets pinned per link.
- Endpoint state summaries for the page filter.
- Panel state tokens rebuilt after identity re-keying.

### Changed

- The link domain is now per-link, and the test menu acts on one target.
- DNS uses a single-resolver pool policy with wired source refresh and
  DNSCrypt deadlines.

### Fixed

- Hysteria2 certificate pin migration preserves pin identity, including
  mixed-order re-keying. Undialable REALITY configs are refused instead
  of stored.
- Routing sniff walks populated rule sets again. QUIC sniffing, mapped
  IPv4 handling, and the single geo scan were repaired.
- Logs window mapping, Alt-arrow resize, and the search quit hint in the UI.

## 2026-11

### Added

- WireGuard as a layer-3 outbound on a userspace network stack: one
  device per profile identity, SOCKS legs handled as flows over it.
- NapsterV subscription import for legacy and passphrase-protected bundles.
- Native TUIC v5 client.
- Hysteria2 Gecko obfuscation with ingestion gates.
- Opt-in TLS 1.3 session resumption.
- Shadowsocks-2022 multi-user PSK lists served natively.
- DNSCrypt v2 server stamps resolved, and the resolver pool is picked
  from measured resolvers.

### Changed

- Protocol configs are stored in a versioned binary codec instead of JSON
  text. Identities were re-keyed in one pass (identity v5), with canonical
  wire fields and UUID normalization.
- Bulk ingest uses bounded prepared statements with binary binds.
- Time handling moved from chrono and humantime to jiff 1.0.
- Stored credentials are zeroized, and codec buffers are wiped after use.

### Fixed

- A successful real test counts as an approval. Probe outcomes are typed,
  confirmed by a second observation, and gated at ingestion.
- Configs no shipped codec can dial are retired when the database opens,
  and malformed Vision flow values are repaired instead of stored.

## 2026-10

### Added

- Speed Test (Successful) batch mode and a Speed column in the link list.
- Pane-2 Details rebuilt with database aggregates, plus a Tasks pane that
  acts as the job queue.
- Smart Compact and Mass DNS retry maintenance commands.

### Changed

- Schema migrations own the schema through a cursor instead of wiping on
  mismatch. A local Turso driver fork is owned in-tree.
- Endpoint ranking uses a binned law over one covering index. The
  representative link owns the Test and Stab display.
- Probe workflow: one probe per link, two measurements, one group barrier.

### Fixed

- A failed speed-test download no longer writes a link verdict.
- A link measured over DNS keeps its measured band instead of the DNS band.
- The Real cell no longer contradicts the Fast cell.

## 2026-09

### Added

- Real ping runs on the in-process native engine instead of only fast
  checks.
- SIP003 plugin support for Shadowsocks, plus VLESS TCP mux.
- Streaming subscription export.
- VLESS account encryption with ML-KEM (`mlkem768x25519plus`) served
  natively.
- Purge classifier: links that are not confirmed live and recent sink to
  the lowest tier with a visible verdict, and a feed sweep skips purged
  links.

### Changed

- Protocol canonicalization for WebSocket paths and early-data queries.
- Post-quantum key exchange moved to RustCrypto ML-KEM. The previous
  liboqs dependency was dropped.
- Turso MVCC mode available as an opt-in.
- Probe failures are classified from typed evidence. Per-result chatter
  is no longer stored.

### Fixed

- Clipboard selection stays alive for the process lifetime on export.
- Batch DNS lookups are deduplicated.
- Log reading releases its LMDB reader slots.

## 2026-08

### Added

- Native protocol engine, starting with Trojan and Hysteria2 clients.
- SOCKS5 inbound server with routing outbounds.
- Routing engine: typed rule IR, compiled domain and CIDR matchers, a
  first-match loop with default fallback, and multi-source ruleset merge.
- Routing compilers that emit sing-box and xray-core JSON.
- SNI sniffing from QUIC Initial packets (v1 and v2) and from TLS/HTTP
  payload prefixes.
- TLS fingerprint engine with a generated profile roster gated by JA4
  checks.

### Changed

- The workspace is split into crates by responsibility: native protocols,
  TLS, routing, configuration, database, and the terminal application.
- Connection handling unified behind one link context.

### Fixed

- Certificate decompression is bounded to 1 MiB against zip-bomb payloads.
- HTTP header scanning stops at the blank line, with SNI wire case pinned
  by test.
