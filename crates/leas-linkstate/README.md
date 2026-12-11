# leas-linkstate

The pure link law behind leas' profiles, coverage scopes and pair gate.

- `#![no_std]`, zero allocation, only `bitflags`.
- `LinkFacts` are the facts a writer persists; `apply` is the only mutation.
- `State` is the seven-value lifecycle; `purged` is orthogonal.
- `EvidenceClass` is the legacy ordering bin (delay/error/DNS/purge), kept so
  the page order does not move.
- The crate knows no database, protocol parser or async runtime.
