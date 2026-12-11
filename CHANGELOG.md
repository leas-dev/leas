# Changelog

Milestones of the leas codebase, grouped by month. Dates are month-only;
entries summarize themes of many commits rather than listing them.

## 2026-08

- Native protocol engine foundations: Trojan and Hysteria2 clients
- TLS engine: ClientHello fingerprint construction and catalogs
- Routing engine work: SNI sniffing from QUIC Initial packets
- Developer quality gates: unified fmt/clippy/test/dependency checks

## 2026-09

- Protocol canonicalization: WebSocket path and early-data handling
- Database layer on Turso, including an opt-in MVCC mode
- Crypto modernization: post-quantum key exchange via RustCrypto
- Export and clipboard lifetime fixes
- Subscription parsing hardening for real-world dirty feeds

## 2026-10

- Database upgrade resilience: stability data survives interrupted upgrades
- Settings popup parity pass: layout, theming, validation, and focus behavior
- Speed-test verdict correctness: failed downloads no longer write verdicts
- Toolchain and CI portability for Linux and Windows runners

## 2026-11

- Binary protocol-config codec with identity re-keying (schema v5 era)
- Prepared-statement bulk ingest for large subscription imports
- WireGuard L3 outbound on a userspace network stack
- NapsterV subscription import (legacy and passphrase-protected bundles)
- Real-core oracle harness: pinned xray-core/sing-box/mihomo end-to-end rows
- Link probing semantics: confirmed-failure pairs and stability sampling

## 2026-12

- Database identity and re-key hardening; single rank law; gated writers
- Memory discipline: exact allocation-count gates on hot paths
- Allocation tracing for whole-app and workload profiles
- UI polish: logs window mapping, resize behavior, search/speed-test fixes
- Research audits: heap allocation and memory-retention reviews
