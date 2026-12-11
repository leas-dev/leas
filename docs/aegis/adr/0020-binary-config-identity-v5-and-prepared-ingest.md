# ADR 0020 — Binary config storage, identity v5, and prepared ingest

- **Status:** Accepted
- **Date:** 2026-11-30
- **Supersedes:** none
- **Related:** ADR 0001 (raw SQL), ADR 0002 (write-behind), ADR 0003 (rank keys), ADR 0012 (owned driver and migrations), ADR 0018 (ingestion refusal)

## Context

`Protocol.config` was JSON text. Every consumer re-parsed it, the UID was a
framed hash of field *spelling*, and bulk writers inlined literals so each
window compiled a new program. The 2026-11-30 research measured the codec and
statement shapes; this ADR fixes the durable design.

## Decision

1. **Storage format.** `Protocol.config` is `Deferred<Bin<ProtocolConfig>>`:
   one format byte (`1`) followed by `rmp-serde`'s named map. `Bin<T>` is a
   local toasty 0.11 adapter (`Load`, `Field`, `IntoExpr`, `Assign`,
   `CompatibleWith<tag::Blob>`). The format byte is the only version switch;
   an unknown byte fails the open, never wipes.
2. **Read compatibility.** `Value::Bytes` is the codec; `Value::String` is
   legacy JSON and is accepted only by the migration path. The codec is the
   only writer after migration.
3. **Canonical identity v5.** Wire-sensitive fields are canonical bytes before
   the UID is hashed: REALITY `pbk` 32 bytes, `sid` fixed 8 zero-padded bytes,
   SPKI pin 32, ML-DSA-65 1952, WireGuard keys 32, UUID 16. Invalid legacy
   values hash their framed text so distinct malformed rows do not collapse.
   `IDENTITY_VERSION` is 5.
4. **One migration pass.** `app_meta.identity_version` gates a single
   transaction that decodes every protocol, canonicalizes it, encodes the blob,
   computes the v5 uid/sig, merges same-uid collisions, and rebuilds
   `protocols`/`profile_stats` through a temporary identity map. The VLESS
   `encryption`/`flow` normalizers run first and rebuild only when they changed
   a row. There is no `config_codec` marker and no second re-encode.
5. **Prepared ingest.** Bulk SQL carries `/*leas:prepared*/`; only marked
   statements enter a bounded 16-entry per-connection cache. One fixed template
   per family plus the exact tail, typed binds, no per-width table, no padding.
   Unmarked raw SQL stays uncached.
6. **Retirement.** The JSON decode arm stays until every supported database has
   marker 5 and one release has passed. The literal config writers and the
   per-row rekey copy are retired. No down-migration is written; a pre-migration
   copy is the rollback.

## Evidence

Real feed copy (108,056 protocols, 171,529 links), release build:

- open/migrate **355.2 s** wall, 315.7 s user, 37.5 s sys, peak RSS **844 MB**
- second open **56 ms** (marker 5, no rewrite)
- protocols after alias merge **107,825** (231 duplicate identities)
- config blob **27,972,476 B** vs canonical JSON **35,325,466 B** (0.792)
- `typeof(config) = blob`; `identity_version = 5`; `invalid_shapes_purged = 5`

Pinned oracles: 462/462. Default suite: 3167 passed; two `leas-memtrace`
attribution tests fail in isolation and are unrelated to this change.

## Consequences

- A 100k feed pays a one-time multi-minute migration; later opens are
  millisecond-scale.
- The DB file is not human-readable for configs; export remains canonical text.
- A malformed canonical field survives as `Invalid` and is stamped
  `config_invalid` instead of aborting the open.
- New fields must stay backward-readable in the named map; never switch to
  array mode.
