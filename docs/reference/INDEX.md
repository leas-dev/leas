# reference/

Factual specifications of this repository. Each file owns one subject; the tables above the fold state scope.

| File | What it owns |
|---|---|
| `database.md` | Persistent state: tables, schema cursor, indexes, derived-state invariants, flows, query map, schema change procedure |
| `database-manual-sql.md` | Every hand-written SQL and DDL site, the cause of each, its measurement and its pinning test |
| `pair-test-expectations.md` | The decision table for testing an arbitrary pair of server configs: best outcome, stage-conditioned second-test gate, diagnosis and retention |
| `ordering-law.md` | The Profiles ordering law: link key versus endpoint key, bins, static weight, the covering index |
| `crypto-dependencies.md` | Every non-default cryptographic site with its independent oracle, plus the dependency advisories and hazmat checklist |
| `protocols.md` | Per-protocol share-URL and config reference, and the backend coverage matrix |
| `clash.md` | Clash and mihomo YAML mapping |
| `npvt.md` | NapsterV Tunnel `.npvt`/`.npvs` exchange formats: containers, key derivation, field schemas |
| `native-core.md` | The native core and TLS engine: capability, protocol and transport roadmaps, verification tiers |
| `tls-fingerprint-roster.md` | JA4-fidelity evidence for the TLS profile roster |
| `glossary.md` | Domain terms, one line each |
