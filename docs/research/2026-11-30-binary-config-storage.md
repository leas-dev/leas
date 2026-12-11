# Binary protocol-config storage: a custom toasty field and a codec choice

Evidence study, 2026-11-30. The question: can `leas-db` store
`ProtocolConfig` as a compact binary blob through a custom toasty field type
(a `Json<T>`-shaped adapter), and which serde codec should that blob use?

**Verdict.** Yes to the adapter; `rmp-serde` with struct-as-map
(`to_vec_named`) for the blob. Postcard and bincode are disqualified by
`ProtocolConfig`'s internally tagged enum (and, secondarily, by
`XHttpConfig.extra`); bitcode has no serde feature at all. CBOR4ii is
disqualified by a lossy `null` encoding. Ciborium is correct
but slower to deserialize than JSON on the reference benchmark.

Every number below is from a command run on this machine or from the
`rust_serialization_benchmark` README dated 2026-11-05. The app's real feed was
not benchmarked; the 1 000-config fixture is synthetic.

## 0. Basis

| Source | What was read or run |
|---|---|
| `toasty 0.11.0`, `toasty-core 0.11.0` | published crate sources in `~/.cargo/registry` |
| scratch crate `/tmp/toastytest` | `toasty = "=0.11.0"` with `serde` + `sqlite`, `toasty-driver-sqlite 0.11.0`, `rmp-serde 1.3.1`, `cbor4ii 1.2.5`, `ciborium 0.2.2`, `postcard 1.2.0`, `bincode 2.0.1` |
| `turso 0.6.1` CLI | BLOB-in-TEXT-column affinity test |
| `docs/research/2026-11-27-toasty-0.11-delta.md` | the pinned toasty surface this crate already uses |
| `crates/leas-db`, `crates/leas-proto`, `crates/leas-native` | current model, readers/writers, UUID handling |

No app database or real subscription feed was used. The scratch crate is not
committed.

## 1. The toasty adapter works, end to end

`Json<T>` is not special in the engine. `SerializeFormat` has exactly one
variant (`Json`) and is metadata only: the actual encode happens in
`Json<T>::IntoExpr` (`toasty-0.11.0/src/stmt/json.rs`), and the decode in its
`Load` impl. A local wrapper can do the same and report `Type::Bytes` as its
field type. No fork, no upstream patch.

The public surface used (toasty 0.11.0):

- `toasty::schema::{Field, Load}`
- `toasty::stmt::{Assign, Assignment, Expr, IntoExpr, List, Path, Value}`
- `toasty::schema::app::{FieldPrimitive, FieldTy}`
- `toasty::codegen_support::storage::{CompatibleWith, tag}` (only needed for
  `#[column(type = blob)]`)

### 1.1 Wrapper

```rust
use toasty::schema::app::{FieldPrimitive, FieldTy};
use toasty::schema::{Field, Load};
use toasty::stmt::{Assign, Assignment, Expr, IntoExpr, List, Path, Value as StmtValue};

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Bin<T>(pub T);

impl<T> Load for Bin<T>
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de>,
{
    type Output = Self;

    fn ty() -> toasty::stmt::Type {
        toasty::stmt::Type::Bytes
    }

    fn load(value: StmtValue) -> Result<Self, toasty::Error> {
        let StmtValue::Bytes(bytes) = value else {
            return Err(toasty::Error::from_args(format_args!(
                "binary field got {value:?}"
            )));
        };
        Ok(Bin(rmp_serde::from_slice(&bytes).map_err(|e| {
            toasty::Error::from_args(format_args!("msgpack decode: {e}"))
        })?))
    }

    fn reload(target: &mut Self, value: StmtValue) -> Result<(), toasty::Error> {
        *target = Self::load(value)?;
        Ok(())
    }
}

fn encode<T: serde::Serialize>(value: &T) -> Expr<Bin<T>> {
    let mut buf = Vec::new();
    rmp_serde::encode::write_named(&mut buf, value).expect("msgpack encode");
    Expr::from_untyped(StmtValue::Bytes(buf))
}

impl<T: serde::Serialize> IntoExpr<Bin<T>> for Bin<T> {
    fn into_expr(self) -> Expr<Bin<T>> { encode(&self.0) }
    fn by_ref(&self) -> Expr<Bin<T>> { encode(&self.0) }
}

impl<T: serde::Serialize> Assign<Bin<T>> for Bin<T> {
    fn into_assignment(self) -> Assignment<Bin<T>> {
        toasty::stmt::set(self.into_expr())
    }
}

impl<T> Field for Bin<T>
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de>,
{
    type ExprTarget = Self;
    type Path<Origin> = Path<Origin, Self>;
    type ListPath<Origin> = Path<Origin, List<Self::ExprTarget>>;
    type Update<'a> = ();
    type Inner = Self;

    fn new_path<Origin>(path: Path<Origin, Self>) -> Self::Path<Origin> { path }
    fn new_list_path<Origin>(path: Path<Origin, List<Self::ExprTarget>>) -> Self::ListPath<Origin> { path }
    fn new_update<'a>(
        _: &'a mut toasty_core::stmt::Assignments,
        _: toasty_core::stmt::Projection,
    ) -> Self::Update<'a> {}

    fn field_ty(storage_ty: Option<toasty::schema::db::Type>) -> FieldTy {
        FieldTy::Primitive(FieldPrimitive {
            ty: toasty::stmt::Type::Bytes,
            storage_ty,
            serialize: None,
        })
    }

    fn key_constraint<Origin>(&self, _: Path<Origin, Self::Inner>) -> Expr<bool> {
        unreachable!("binary fields cannot be foreign keys")
    }
}

// Needed only for `#[column(type = blob)]`: the local type makes the impl legal.
impl<T> toasty::codegen_support::storage::CompatibleWith<
    toasty::codegen_support::storage::tag::Blob,
> for Bin<T> {}
```

Model field:

```rust
#[column(type = blob)]
pub config: Deferred<Bin<ProtocolConfig>>,
```

Optional ergonomics, mirroring `Json<T>`: implement `IntoExpr<Bin<T>>` and
`Assign<Bin<T>>` for bare `T: Serialize`, so setters accept the value without
the `Bin(..)` wrapper.

### 1.2 Proof

Scratch model `Thing { id, payload: Deferred<Bin<Data>> }`, `Data { uuid,
extra: serde_json::Value }`. Against a real `toasty-driver-sqlite`
in-memory database:

```text
create! -> success
query with .include(fields().payload()) -> decoded
roundtrip ok: Bin(Data { uuid: "36106e0f-4d9a-470b-a3fd-535f3b7a1e92",
  extra: Object {"a": Array [Number(1), Number(2)]} })
```

This covers the derive macro, the schema builder, the engine's SELECT typing,
and the custom `Load` path — not just compilation.

### 1.3 Pitfalls found

- `Expr::from_value` is private; construct with
  `Expr::from_untyped(Value::Bytes(..))`.
- `Load` is `toasty::schema::Load`, not the crate root.
- `Deferred<Json<T>>`'s "only `Json` inside `Deferred`" is documentation, not
  an enforced bound; `Deferred<Bin<T>>` works.
- Deferred fields are omitted from default loads. A typed read must
  `.include(Model::fields().config())`; otherwise `.get()` panics with
  "deferred field not loaded". Raw `toasty::sql::query` returns the blob as
  `Value::Bytes`.
- `SerializeFormat` has only `Json` and must not be extended. The wrapper's own
  `Load`/`IntoExpr` carry the codec.
- Do **not** set `storage_ty = Some(Text)` to keep the old declared type.
  `db::Type::bridge_type` maps `(Text, _)` to `Type::String`, so the engine
  would expect text values. Let it default to BLOB.

## 2. Codec: hard requirements first

Four constraints decide this, before any benchmark:

1. **Internally tagged enum.** `ProtocolConfig` is
   `#[serde(tag = "schema")]` (`crates/leas-proto/src/proto_spec/mod.rs:579`).
   Serde's internal tagging buffers the content through `Content`, which calls
   `deserialize_any`. A codec without `deserialize_any` cannot decode it.
2. **Arbitrary nested data.** `XHttpConfig.extra: Option<serde_json::Value>`
   (`crates/leas-proto/src/proto_spec/common.rs:329`), documented as "stored
   raw"; unknown keys must survive export.
3. **Schema evolution.** Persisted config structs gained fields across
   releases (`mux`, `encryption`, `flow`). The blob must survive a field
   inserted anywhere, not only appended.
4. **UUID as bytes.** `uuid::Uuid` already emits 16 bytes when the format is
   not human-readable; no hand-rolled UUID codec is needed.

Constraint 1 alone rules out the fastest benchmark entries.

### 2.1 Disqualifications, with evidence

A scratch test used the exact shape of `ProtocolConfig`:

```rust
#[derive(Serialize, Deserialize)]
#[serde(tag = "schema")]
enum Cfg { Vless(Vless) }
```

Result:

```text
postcard bytes  05566c657373017500
postcard decode Err(WontImplement)
bincode  bytes  05566c657373017500
bincode  decode Err(Serde(AnyNotSupported))
```

Both **encode** and then refuse to decode. Postcard is worse than unusable
here: it writes a blob that cannot be read back. This is not caused by
`extra`; removing `Value` would not help. Only dropping internal tagging
(external or adjacent tagging), plus migrating every stored blob, would make
postcard/bincode viable — a larger proto-spec change with less payoff than
map-mode MessagePack.

`bitcode 0.6.9` has no serde feature at all (crates.io features:
`default, derive, std`), so it cannot drive `ProtocolConfig`'s serde types —
it is out before the tagging question even arises.

CBOR4ii 1.2.5 loses `serde_json::Value::Null` on **encode**:
`serialize_unit()` writes an empty array (`0x80`) instead of CBOR null
(`0xf6`) (`cbor4ii-1.2.5/src/serde/ser.rs:132-135`).

```text
cbor4ii  a1617680   # {"v": []}   <- null lost
ciborium a16176f6   # {"v": null}
rmp      81a176c0   # {"v": null}
```

Ciborium is correct; its deserialize cost is the issue (§2.2).

### 2.2 Measurements

Upstream `log` dataset, typed path, lower is better
(`rust_serialization_benchmark` README, 2026-11-05):

| codec | serialize | deserialize | size | note |
|---|--:|--:|--:|---|
| serde_json | 2.329 ms | 4.599 ms | 1 827 461 | baseline |
| rmp-serde default (arrays) | 1.058 ms | 2.527 ms | 784 997 | positional |
| cbor4ii | 0.386 ms | 4.197 ms | 1 407 835 | null-lossy |
| ciborium | 1.714 ms | 7.366 ms | 1 407 835 | correct, slow |
| postcard | 0.256 ms | 1.948 ms | 724 953 | cannot decode `Cfg` |
| bitcode | 0.175 ms | 1.435 ms | 703 710 | cannot decode `Cfg` |

Note: the upstream rmp-serde bench uses `encode::write` (struct-as-array), so
its size/speed advantage over CBOR partly comes from dropping field names —
exactly the property that breaks schema evolution.

Local fixture: 1 000 `Vless` configs with REALITY + WS + `extra: Value`,
internally tagged, release build:

| layout | serialize | deserialize | size |
|---|--:|--:|--:|
| serde_json | 651 µs | 1.713 ms | 358 001 |
| rmp array (`to_vec`) | 273 µs | 1.210 ms | 199 003 |
| **rmp named (`to_vec_named`)** | **420 µs** | **1.416 ms** | **276 003** |
| cbor4ii | 347 µs | 1.460 ms | 275 003 |

Map mode is 23 % smaller than JSON and ~17 % faster to decode in this
fixture. Array mode is smaller and faster but positional.

The two tables are not directly comparable: upstream rows are Criterion
release timings on the `log` dataset; the local rows are one-shot `Instant`
runs on 1 000 synthetic configs. Treat the 23 %/17 % figures as directional,
not feed-wide.

### 2.3 Why map mode is mandatory

A v1 blob decoded by a v2 struct with one defaulted field inserted **between**
existing fields:

```text
json:    decoded v2
rmp_arr: ERROR invalid length 2, expected struct VlessV2 with 3 elements
rmp_map: decoded v2
cbor:    decoded v2
```

Appending a field happened to work in all four; inserting one did not for
array mode. Config structs in this repo add fields in place, so array mode is
unacceptable for a persisted blob.

### 2.4 Decision

- Codec: `rmp-serde 1.3.1`, serializer `to_vec_named`, decoder `from_slice`.
- Add a one-byte codec/version header inside the blob. Cost is negligible and
  a future codec swap becomes detectable without a DB format step.
- Keep `serde_json` for `Value` fields and for xray/sing-box JSON generation.
  Only the DB storage encoding changes.
- MessagePack remains self-describing, map-based, and tolerant of unknown
  fields, matching today's JSON semantics.

The measured decode delta is 0.297 ms per 1 000-config fixture (1.713 ms JSON
vs 1.416 ms rmp map), so the per-config CPU saving is small. The real wins are
size, removal of the JSON tokenizer from the connect/test read path, and
16-byte UUIDs.

## 3. UUID normalization: what is actually gained

### 3.1 Current state

- `VlessConfig.uuid` is a `String`; the parser canonicalizes: a valid UUID is
  kept, any other userinfo becomes `Uuid::new_v5(&Uuid::nil(), username)` and
  the original goes to `uuid_origin` (`vless.rs:355-360`). So the stored
  `uuid` is always canonical — typing it as `Uuid` is safe while
  `uuid_origin` keeps the export spelling.
- Every VLESS/VMess dial re-parses that string:
  `header::uuid_bytes` calls `Uuid::parse_str` (`vless/header.rs:25`), used at
  `vless/mod.rs:63/94/285/395` and `vmess/mod.rs:67`; TUIC does the same at
  `protocol/tuic/quic.rs:160`, and capability checks at `capability.rs:457`.
- `uuid::Uuid` serializes as 16 raw bytes under rmp (`c4 10 …`) and CBOR
  (`0x50 …`). The CBOR promise is not text: `0x50` is major type 2, length 16.

### 3.2 Proposed change

Change `VlessConfig.uuid` from `String` to `uuid::Uuid` (and consume
`*uuid.as_bytes()` in `uuid_bytes`, or pass `Uuid` down). This removes one
parse per connect and makes the blob 20 bytes smaller per config; it also
makes the invalid-UUID state unrepresentable after ingestion.

Scope: 58 `.uuid` references in the workspace — 31 in the three proto config
structs (`vless.rs` 14, `vmess.rs` 9, `tuic.rs` 8), 11 in `leas-config`, 14 in
`leas-native` dial/capability/mux paths, plus one each in `leas-db` and the
oracle test. TUIC validates UUID at parse; VMess does **not** — its parser
accepts any `id` string (`vmess.rs:143`), so typing VMess as `Uuid` without an
origin arm would change semantics. But the wire does not carry the string:
VMess derives a 16-byte UUID and sends only `MD5(uuid16 || salt)`-keyed data.
Xray's `uuid.ParseString` parses 32-36 hex forms, hashes 1-31-byte strings to
UUIDv5, and rejects empty/>36 (`common/uuid/uuid.go:66-100`); sing-vmess parses
the gofrs UUID forms and falls back to `uuid.NewV5(uuid.Nil, userId)` for every
other string (`sing-vmess/client.go:37-40`, `service.go:87-90`). So VMess is a
candidate for `Uuid` + `uuid_origin`, not a permanent string exception. VLESS
already does exactly that; TUIC is the next safe typing candidate. **Do VLESS
first, then define VMess's parser/fallback.**

Do not cache wire header bytes or derived key material in the blob. That
duplicates secrets and makes the blob a second source of truth. The typed
value is the right level.

### 3.3 What binary storage does not fix

Canonicalization already happens at ingestion: `canonicalize` /
`normalize_transport` before identity hashing. The blob change removes the
storage re-serialization and the per-dial text parse; it does not remove the
ingestion-time work, and it does not remove derivations that must happen per
connection (SS keys, salts, wire headers).

## 4. Storage and migration

### 4.1 SQLite column compatibility

A BLOB inserted into an existing `TEXT`-affinity column stays a BLOB. On turso
0.6.1:

```sql
CREATE TABLE t(c TEXT);
INSERT INTO t VALUES (x'01ffaa');
SELECT typeof(c), length(c) FROM t;
-- blob | 3
```

So the format change is a DATA migration, not a table rebuild. A fresh
database gets `BLOB` from `push_schema` because the field reports
`Type::Bytes`; an old database keeps its declared `TEXT` and stores blobs
unchanged. The declaration difference is cosmetic and preferable to a rebuild
or a `storage_ty = Some(Text)` hint that would make the engine expect strings.

### 4.2 Call sites

| Site | Current | Change |
|---|---|---|
| `crates/leas-db/src/models_toasty.rs:602` | `Deferred<Json<ProtocolConfig>>` | `Deferred<Bin<ProtocolConfig>>` |
| `crates/leas-db/src/database.rs:542-553` | purge scan matches `Value::String` | decode `String` (legacy JSON) or `Bytes` (msgpack) |
| `crates/leas-db/src/database.rs:3035-3060` | bulk upsert `serde_json::to_string` + `sql_lit` | `to_vec_named` + `x'{hex}'` (the `hex` crate is already a dep) |
| `crates/leas-db/src/database.rs:1506` | typed upsert `.config(protocol.config.get().0.clone())` | unchanged if `Bin` keeps `.get().0` |
| `crates/leas-db/src/export.rs:224,258` | `text(row, 7)` + `serde_json::from_str` | blob decode |
| `crates/leas-db/src/schema/rekey.rs:293-320` | `text_at` + `serde_json::from_str` | accept `Value::String` and `Value::Bytes` |
| `crates/leas-db/src/schema/rekey.rs:80,147` | typed writes `.config(Json(..))`; rebuild reads at `:210` | `Bin(..)` |
| `crates/leas-db/src/schema/rekey.rs:868` | test helper parses JSON text | use the codec |
| tests (~15) | `Deferred::from(Json(config))` | `Deferred::from(Bin(config))` |

The page projection deliberately omits `config`
(`profiles_query.rs:901-902`), so list rendering never decodes it. The decode
cost lands on connect/probe prep (`load_protocol_with_config`), purge/rekey
passes, and export.

That hot path already asks for the deferred column explicitly:
`state::load_protocol_with_config` (`state.rs:752-763`) uses
`.include(Protocol::fields().config())`, and the connect/probe callers go
through it (`ping.rs:331/2879/3537`, `connect.rs:157`). `Deferred<Bin<T>>`
therefore fits the existing path without a loader change.

### 4.3 Migration order

This is **not DDL**, so it does not bump `PRAGMA user_version` (currently 23).
Follow the repo rule for data steps: an `app_meta` marker.

Ordering matters. `schema::migrate` already runs marker-gated rekeys after the
step list and again on every `cursor == LATEST` open:

- `rekey_once` (identity v4)
- `normalize_encryption_once`
- `normalize_flow_once`

All three read configs as JSON through `read_protocols`. Put the re-encode
**after all three**, in both arms:

- `schema/mod.rs:155` (current cursor, after `normalize_flow_once`)
- `schema/mod.rs:213-215` (migrated cursor, after the same three calls)

`encode_configs_once` reads each row's `Value::String`, decodes JSON, encodes
MessagePack, writes `Value::Bytes`, and stamps `app_meta.config_codec = 1` in
the same transaction. If a crash interrupts it, the transaction rolls back and
the marker stays unset; the next open retries. No half-migrated state.

`read_protocols` and `purge_shapes_once` must accept both representations.
`Value::String` vs `Value::Bytes` is an unambiguous discriminator; no sniffing
and no dual content on a row.

### 4.4 Fresh vs migrated files

- Fresh file (`cursor == 0`): `push_schema` creates the column as `BLOB`, no
  data step.
- Existing file (`cursor < LATEST`): the SQL steps 19–23 run first, then the
  three marker-gated rekeys (these read config JSON), then
  `encode_configs_once`.
- Already-current file whose codec marker is unset: same rekey order, then the
  encode step.

## 5. Risks and open items

- **toasty is 0.x.** The adapter uses public traits but 0.x semver allows
  breakage on a minor bump. Keep the workspace pin at `"0.11"` and re-check
  after any toasty upgrade.
- **Deferred reads.** Any future typed read that forgets `.include(config)`
  panics. Raw SQL paths already handle the column explicitly.
- **Map robustness is not versioning.** MessagePack maps preserve old rows
  when a new field is added with `#[serde(default)]`; a new **required** field
  still fails to decode old blobs, exactly as JSON would. Do not treat this as
  a migration-free schema.
- **Blob opacity.** `protocols.config` stops being greppable text. `export.rs`
  and the migration helpers are the production readers outside `leas-db`.
- **SQL statement size.** The bulk writer's blob literals double the config
  bytes as hex. At ~300 B/config and 400 rows per statement, the statement
  grows by ~240 KB. This is within current practice (`ip_key` already uses
  `x'…'` literals), but measure the import statement if it grows further.
- **No zero-copy.** Serde still copies strings out of the blob. `rkyv` would
  give borrowed access but cannot carry `serde_json::Value` through serde and
  is `unsafe`; not compatible with the requirement.
- **Synthetic numbers.** The 1 000-config fixture is not the real feed. Re-run
  `just memtrace`/import timing with real data before claiming a wall-clock
  win.

## 6. Verification log

Proof boundary: the adapter ran against upstream `toasty-driver-sqlite`, not
this repo's vendored Turso driver. The vendored driver's `Value::Bytes` ↔
`TursoValue::Blob` mapping is verified by source read
(`crates/leas-db/src/driver/value.rs:36,76,90`), and the BLOB-in-TEXT check
below used the turso CLI; the typed wrapper itself has not been executed
through the vendored driver.

All commands below ran in the throwaway scratch crate, not in this repo:

```text
# adapter compile + real sqlite roundtrip
cargo run --offline              # -> roundtrip ok: Bin(Data { .. extra: Object {..} })

# internally tagged enum, both codecs
cargo run --release --bin tagged # -> postcard/bincode encode then WontImplement/AnyNotSupported

# null shape
cargo run --release --bin nullshape
# -> cbor4ii a1617680 (empty array), ciborium a16176f6, rmp 81a176c0

# field insertion between existing fields
cargo run --release --bin versioning
# -> json/rmp_map/cbor decoded; rmp_arr invalid length 2, expected 3 elements

# sizes/speed on the 1 000-config fixture
cargo run --release --bin typedcmp

# SQLite BLOB in TEXT affinity
~/.turso/tursodb blobtest.db "CREATE TABLE t(c TEXT); INSERT INTO t VALUES (x'01ffaa'); SELECT typeof(c), length(c) FROM t;"
# -> blob | 3

# prepared-ingest shapes (same scratch dir; 100k rows, 400-row chunks)
./target/release/tursob lit_text   100000 400
./target/release/tursob lit_blob   100000 400
./target/release/tursob prep_multi 100000 400
./target/release/tursob prep_multi_cached_lookup 100000 400
./target/release/tursob prep_multi_uncached 100000 400
./target/release/tursob prep_row   100000 400
./target/release/tursob prepare_multi 20000 400   # prepare-only
./target/release/tursob build_prep_multi 100000 100
# file variant: pass a path as arg 5, e.g. b.db; WAL + synchronous=NORMAL

# two-row prepared insert, flat params, ON CONFLICT DO NOTHING
./target/release/multi
# -> first execute changed=2, second changed=0, rows (1,2) and (3,4)

# row-list bind is a compile error (expected)
cargo build --release --bin tuple
# -> E0277 turso::Value: From<(i64,i64)> not satisfied
```

## 7. Prepared ingest statements: wall time and memory

Follow-up measurement, 2026-11-30. Question: replace the ingest writers'
literal-inlined `INSERT` text with a fixed placeholder template executed as a
prepared statement, binding binary configs directly instead of hexifying them.
What happens to time and memory?

### 7.1 Current shape and the seam

Every ingest family builds one multi-row `INSERT … ON CONFLICT` string per
400-row chunk, inlining every value. The raw route is:

`toasty::sql::statement(sql)` → `Operation::RawSql` → driver
`Prepare::Uncached` (`crates/leas-db/src/driver/mod.rs:629-638`), so the chunk
is parsed and compiled on every call. The binary form of a config would be
hexified into the text (`x'…'`), doubling its bytes.

`RawSql` already carries typed parameters and the public builder has
`.bind()`/`.bind_typed()`; the driver converts `Value::Bytes` to
`TursoValue::Blob` (`driver/value.rs:36`). The missing piece is not the API —
it is the prepare policy. `Operation::Insert`/`QuerySql` already take
`Prepare::Cached` (`driver/mod.rs:619-628`); raw SQL does not.

So there are two separable changes:

1. **Bind values instead of inlining.** Works today, uncached. Removes hex and
   the SQL string build; each chunk is still prepared once.
2. **Reuse the prepared template.** Requires the driver to cache a raw
   statement whose text is stable. Without this, the template is re-prepared
   per chunk.

### 7.2 Measurement

Scratch crate, `turso 0.9.0-pre.6`, release build, 100 000 rows into the
10-column `protocols` shape, one transaction, 339-byte config per row.
`lit_text` is the pre-binary writer, `lit_blob` is the current writer after a
binary storage switch (hex literal), `prep_*` binds `Value::Blob`.

In-memory database (CPU/parse cost, no disk):

| shape | wall | SQL text total | prepares | allocated total | transient per chunk |
|---|--:|--:|--:|--:|--:|
| literal text, 400 rows | 493 ms | 43.2 MB | 250 | 1.04 GB | 210 KB |
| literal hex blob, 400 rows | 785 ms | 77.2 MB | 250 | 1.28 GB | 363 KB |
| prepared single row, cached | 435 ms | 502 B | 1 | 2.12 GB | 696 B + 19.5 KB stmt |
| **prepared 400-row, cached** | **230-260 ms** | **24.2 KB** | **1** | **465 MB** | **279 KB + 1.03 MB stmt** |
| prepared 400-row, cached lookup per chunk | 248 ms | 24.2 KB | 250 | 532 MB | — |
| prepared 400-row, uncached | 449-457 ms | 24.2 KB | 250 | 1.02 GB | — |

File database, WAL + `synchronous=NORMAL`, fresh file per run (write cost):

| shape | wall (2 runs) |
|---|--:|
| literal text, 400 rows | 754-799 ms |
| literal blob hex, 400 rows | 1 067-1 098 ms |
| **prepared 400-row, cached** | **486-501 ms** |
| prepared 400-row, uncached | 692-2 005 ms (high variance) |
| prepared single row, cached | 1 917-2 009 ms |

The in-memory numbers isolate parsing, SQL construction and binding. The file
numbers include WAL writes; disk dominates enough that the prepared win over
text literals shrinks to ~1.6x, and over hex to ~2.1x. File WAL numbers are
fresh-file runs with run-to-run variance from checkpointing; treat them as
production-like, not controlled. The uncached prepared rows have high
run-to-run variance; each chunk also allocates and compiles a new
4 000-parameter program, so the shape is both slower and less predictable.

Both tables are insert-only measurements on the 10-column protocol fixture
with a 339-byte config; they are not whole-import timings and do not include
the link family (26 columns).

Storage class was checked after insert: bound blob, hex literal and text
literal all store the same 339 bytes; `typeof(config)` is `blob` for the first
two and `text` for the last. Binding does not change the column type.

### 7.3 The 0.8 ms/bind claim, and what raw inserts actually cost

The existing raw-SQL rule says turso charges ~0.8 ms per bound parameter
(`database-manual-sql.md` §1). That did not reproduce on the raw path here:

- 100 000 rows × 10 binds + 100 000 inserts = 230-260 ms cached (`< 0.3 µs`
  per bind including the insert work).
- Prepare-only, same statement: ~24 µs for 10 parameters, **~0.84 ms for
  4 000 parameters** (`prepare_multi`, 50 calls in 41.8 ms).
- Preparing the single-row statement once per call was the slow shape:
  20 000 prepares + executes = 537 ms, versus 80 ms when the statement is
  prepared once and reused.

So on `0.9.0-pre.6`, the expensive operation for a large statement is its
**prepare/compile**, scaling with parameter count; binding is cheap. The
source of the reference's 0.8 ms figure was not reproduced here; it should
not be applied to raw `INSERT` binds without re-measuring. Scope of this
measurement: direct `turso::Statement`, not the toasty typed
`Operation::Insert` path. The `RawSql` route adds one `Value` → `TypedValue`
conversion and one clone per parameter in `to_turso` (`driver/value.rs:36`);
that wrapper cost is not in these numbers.

The incumbent ~0.8 ms number was measured on the typed page-hydration/read
path (ADR 0001), not on a raw parameterized `INSERT`. This lab did not repeat
the 200-id `SELECT … IN (…)` shape, so the incumbent claim is not falsified
for reads; it is simply not reproducible for raw inserts on this engine.

### 7.4 Statement memory and chunk width

Prepared program + parameter slots, measured as live-heap delta after
`prepare`:

| rows per statement | params | prepared statement | transient params |
|---|--:|--:|--:|
| 1 | 10 | 19.5 KB | 696 B |
| 100 | 1 000 | 267 KB | 70 KB |
| 200 | 2 000 | 521 KB | 140 KB |
| 400 | 4 000 | 1.03 MB | 279 KB |
| 800 | 8 000 | 2.04 MB | `[INFERENCE]` ~559 KB |

Cached wall time is flat across chunk widths at 100 000 rows in memory:
50 rows 262 ms, 100 251 ms, 200 248 ms, 400 260 ms, 800 250 ms. Statement
memory is not flat. A 100-row template keeps the cached program at 267 KB and
the transient `params` vector at 70 KB, with no wall-time penalty.
400-row templates are only justified if matching the existing chunk constant
matters more than the cache footprint.

### 7.5 How to reach the cached path

Three options, in increasing cost:

- **A. Marker on stable templates.** A `leas-db` helper prepends
  `/*leas:prepared*/` to the fixed SQL and the driver maps that prefix to
  `Prepare::Cached`; every other `RawSql` stays `Uncached`. Minimal, explicit,
  no toasty fork. The cache is turso's unbounded text-keyed map, so the marker
  must be used only for templates built from constants.
- **B. Bounded cache in the driver.** Key by SQL text, cap entries (e.g. 8),
  store the `turso::Statement` and execute with new params. Avoids the marker
  and the unbounded upstream cache, at the cost of owning eviction and
  `&mut` statement reuse in the driver.
- **C. Emit typed `Operation::Insert`.** Cached already, but the engine's
  per-row insert is the shape the 400-row literal writer replaced for being
  4.6x slower; not viable for these families.

**Recommendation: B (bounded local cache).** The vendored fork exists because
turso's `prepare_cached` is an unbounded `HashMap<String, …>` keyed by full SQL
text (`turso_sdk_kit-0.9.0-pre.6/src/rsapi.rs:1149,1372,1405-1408`); flipping
raw SQL to it would reintroduce exactly the leak the fork removed. Use A only
if the smaller diff is worth accepting that cache contract with a strict
"fixed-template-only" rule and a test that pins the emitted SQL count. In
either case, never cache arbitrary filtered SQL.

With A or B, the last chunk is a different width and therefore a second
template. Keep two templates per family (full width + single row) rather than
one per possible remainder, or pad the final chunk; otherwise the per-width
cache entries accumulate.

Binding details: use `bind_typed` for nullable columns and for explicit types
(`Value::Null` cannot infer one), and `bind(config_bytes)` for the blob. The
driver clones each value once in `to_turso` (`driver/value.rs:36`), which is
still one copy versus the current JSON/hex string build.

Parameter shape is **flat positional**, not row-shaped; the exact shape and
the compile-time rejection of a `Vec` of tuples are in §7.8.

Transaction semantics do not change: the cached statement executes on the same
driver connection that holds the toasty transaction.

### 7.6 Expected effect on the import

- **Protocol family:** in-memory insert CPU ~1.9x lower than text literals and
  ~3.1x lower than hex literals; file WAL ~1.6x and ~2.1x. The whole import
  also writes endpoints, links, groups, ranks and addresses, and pays WAL
  commits, so expect less than the insert-only ratio end to end. Measure with
  the real import timer.
- **Allocation volume:** file-backed run 2.6x lower than text and 3.4x lower
  than hex for the 100 000-protocol write; in-memory the ratios are 2.2x and
  2.7x. Peak heap/RSS in the lab did not move (database pages dominate); the
  win is churn and transient SQL text, not the high-water mark.
- **Prepared-cache cost:** 0.27 MB per 100-row template per physical
  connection, 1.03 MB at 400 rows. The pool's default is `logical_cpu_count ×
  2` connections (deadpool `PoolConfig::default`, adopted by toasty's builder);
  in practice only the writer connection runs the bulk writer. Use 100-200
  rows for a bounded footprint.
- **Link family:** 26 columns per row; 100 rows = 2 600 parameters. Under
  SQLite's classic 32 766-variable ceiling. Prepared memory is `[INFERENCE]`
  about 0.7 MB at 100 rows, from the measured bytes-per-parameter; the link
  family itself was not benchmarked. Keep the chunk at 100-200 for it too.

### 7.7 Risks and next steps

- Binary storage must land first; binding JSON text still avoids quoting but
  not the storage change.
- The marker/cache must be tested against the driver's schema-compatibility
  check after a migration or `push_schema`.
- Guard against cache growth: one functional test can assert that the ingest
  helper emits exactly two SQL texts per family for a full-plus-remainder
  import.
- Re-measure the `~0.8 ms/bind` sentence in `database-manual-sql.md` before
  changing the rule; if it belongs to the typed path, narrow the wording
  rather than deleting it.
- Order: land the binary codec (§1-§4), then add the prepared helper and
  convert `upsert_protocols_bulk` first (largest per-row payload), measure the
  real import, then convert the link family.

### 7.8 Multi-row prepared INSERT: accepted parameter shape

Turso supports one prepared statement with many value rows:

```sql
INSERT INTO t (a, b) VALUES (?1, ?2), (?3, ?4) ON CONFLICT DO NOTHING
```

With four flat parameters, the first execute reported 2 changed rows; the
second execute of the same parameters reported 0, and both rows were present.

There is no row-list bind. A `Vec<(i64, i64)>` does not compile as params:

```text
error[E0277]: the trait bound `turso::Value: From<(i64, i64)>` is not satisfied
  = note: required for `(i64, i64)` to implement `turso::params::IntoValue`
  = note: required for `Vec<(i64, i64)>` to implement `IntoParams`
```

`IntoValue` is the blanket `T: TryInto<Value>`
(`turso-0.9.0-pre.6/src/params.rs:263-276`), and there is no tuple/row
conversion. Flatten to `Vec<Value>` (or `params!` for a fixed list) and use one
placeholder per cell. The SQL text is tied to the row count, so a variable
batch needs a fixed width, a remainder template, or padding.

### 7.9 Unknown-length batches: no `executemany`, three workable shapes

A prepared statement has fixed SQL text and fixed parameter arity. Turso has
no row-list/array bind that expands at execute time, so "one prepared
statement whose row count comes from a `Vec`" does not exist. There is also no
`executemany` method. Unknown total length is handled one of three ways:

1. **Single-row prepared statement, executed in a loop** — the direct
   `psycopg.executemany` analogue. Prepare
   `INSERT … VALUES (?1, …, ?N) ON CONFLICT …` once and execute it per row; the
   loop length can be arbitrary. Measured at 100 000 rows: 435 ms in memory,
   1.92-2.01 s file WAL, 2.12 GB allocated. Correct, but the slowest and
   allocation-heaviest shape.
2. **Fixed-width buffer, dynamic flush** — accumulate rows to 100-200, execute
   the cached multi-row template, then use a second template for the
   remainder. The total length can be unknown and streamed; memory is bounded
   by the chunk. This keeps the cached multi-row numbers (230-260 ms in
   memory, ~0.5 s file WAL) and is the recommended ingest shape.
3. **`Connection::execute_batch` / `transactional_batch`** — accepts an
   iterator of `(sql, params)` or `BatchStatement`s, gives ordered error
   indexing and all-or-nothing for the transactional form. It is **not** a
   reuse path: `execute_batch_statement` calls `self.prepare(&stmt.sql)` for
   every element (`turso-0.9.0-pre.6/src/connection.rs:326`), so N inserts
   compile N statements. Use it when transaction/error semantics matter, not
   for performance.

A `%s`-style client-side expander is therefore not available; the SQL text
must carry one placeholder per cell, and the caller must flatten and batch.
For unknown length, buffer (2) rather than collapsing to (1).

### 7.10 Can we bypass the `turso` wrapper for our own `executemany`?

Technically yes, but the measured ceiling is low and the integration cost is
high. The layers:

| Layer | What it gives | Access from `leas-db` |
|---|---|---|
| `turso` 0.9.0-pre.6 | async `Connection`/`Statement`, operation guard, IO driver, `execute_batch` | public API, but `Connection.inner` / `Statement.inner` are private |
| `turso_sdk_kit` | `TursoDatabase`/`TursoConnection`/`TursoStatement`, `prepare_single`/`prepare_cached`, `bind_positional`, `execute` | public types; own open + IO loop required |
| `turso_core` | `Statement::bind_at`, `step`, `reset`, VDBE | lowest; pager/IO/transaction ownership becomes ours |

The high-level `turso::Statement` already reuses a prepared statement across
executions; there is no missing server-side `executemany`. A direct
`turso_sdk_kit` loop — prepare once, `reset`, `bind_positional` ×10, `execute`
per row, inside one transaction — measured **370 ms** for 100k rows in memory,
against **448 ms** for the high-level `Statement::execute` loop on the same
10-column shape. That is ~17%: the wrapper's per-call `Execute` future,
`Params` vector and operation-guard work, not the VDBE row execution, is what
is removed. The cached multi-row shape remains **230-260 ms**; the bypass does
not reach it because it still executes one VDBE program per row.

Practical options:

- **No fork (recommended):** fixed-width buffer + cached multi-row template.
  Unknown length is a buffering problem, not a driver problem.
- **Patch/vendor `turso`:** add an `executemany(sql, rows)` that prepares once
  and loops, or change `execute_batch_statement` to `prepare_cached`
  (`turso-0.9.0-pre.6/src/connection.rs:326`). Small diff, but it forks a
  moving pre-release wrapper and still tops out at the ~17% single-row gain;
  `execute_batch` also buffers a `BatchResult` per statement.
- **Use `turso_sdk_kit` directly:** possible only by replacing the wrapper in
  the driver, not by opening a second connection beside it. A second
  connection is a different transaction/WAL/MVCC participant; it cannot join
  the toasty transaction and would break atomicity with the rest of the
  import.
- **Use `turso_core` directly:** not worth it. It owns IO, pager, transaction
  and statement state; bypassing the guards and reset rules risks corruption
  for a single-digit-percent win. The API is also unpinned internal surface.

Caveat: the direct loop used `async_io = false` with the memory VFS; the
high-level number used the async wrapper. The 17% is directional, not a
production grade.

### 7.11 Tail handling: two templates, not 400

A batch of `n` rows is `full = n / W` statements of width `W` plus one tail
`r = n % W`, `0 <= r < W`. Do not prepare one template per possible `r`.

Recommended policy:

- Cache the **full-width template** `W` once.
- Cache **one exact-width tail template**, keyed by `r`; when `r` changes, evict
  the old tail and prepare the new one. `r == 0` has no tail.
- Optionally keep a cached single-row template for `r == 1`; otherwise the
  exact-width template for `r == 1` is the same shape.
- Cap the tail cache at 1-2 widths (LRU). A larger cap only helps if batch
  sizes alternate between several values; miss cost is a single prepare.

With `W = 100` the memory is bounded: full template ~267 KB, tail template
~267 KB worst case, so ~0.5-0.6 MB per physical connection for the family.
With `W = 400` the same pair is ~2 MB, which is why the 100-200 width is the
better default.

Tail cost is one statement, not an `r`-step loop:

- `r` near `W`: one prepare (~0.2 ms at 1 000 params, ~0.8 ms at 4 000) plus
  one execute. This is roughly the same wall as `r` single-row executions
  (measured 4.4 µs each), but it is one VDBE run instead of `r`.
- `r` small: prepare is proportionally cheaper; the single-row template may
  win only at `r == 1`.

Bounded cache vs marker: a variable `r` produces a new SQL text per width. A
marker-based `prepare_cached` (option A) would therefore accumulate widths. If
tails are variable, use the bounded cache (option B) or prepare the tail
uncached and drop it; never mark arbitrary tail widths as cacheable.

If rows can be buffered before the transaction commits, do that instead:
carrying the residual into the next flush gives at most one tail per
transaction, not one per input batch. When the caller commits every batch, the
tail is per batch and the two-template policy bounds its cost.

Do not pad a tail with repeated rows to reach `W`: it writes rows twice and
depends on every conflict action being idempotent. Do not use a per-width
template table.

#### Measured ladder check (400 → 200 → 100 → tail)

100k protocol rows, 10 columns, in memory, batches processed independently
(the import shape: each batch can carry a tail):

| batch | single-row tail | exact-width tail | 400/200/100 + exact | full binary ladder |
|---|--:|--:|--:|--:|
| 500 | 320 ms, 2 cache | **278 ms, 2** | 282 ms, 2 | 272 ms, 2 |
| 550 | 344 ms, 2 | **269 ms, 3** | 280 ms, 3 | 271 ms, 3 |
| 999 | 323 ms, 2 | **275 ms, 3** | 275 ms, 3 | 284 ms, 6 |

The ladder is not faster. Exact-width tail matches or beats it in two of
three runs (the 6 ms edge at batch 500 is noise) and uses no more cache
entries. The binary ladder adds cache entries (up to 6 here) and more
executions for no wall gain; at batch 999 it is slower than the exact tail.
File WAL runs agree in direction but are noisy (`tail_single` 608-615 ms,
`tail_exact` 534-557 ms, ladders 559-569 ms on the clean runs; one checkpoint
outlier reached 2.3 s).

Conclusion: keep full width + one exact tail for constant batch sizes. A fixed
ladder only helps when tail widths vary enough to thrash a 1-2 entry exact-tail
cache; even then, 400/200/100 + exact showed no advantage, and the full binary
ladder pays in executions and cache entries.

### 7.12 A common `BulkInsert` adapter: shape and traps

The idea is sound: the six ingest families differ in row binding and conflict
SQL, not in chunking, tail handling, or statement caching. But the proposed
shape has three traps.

1. **`table: &str` is not enough and invites a second source of truth.**
   The adapter needs the full `INSERT INTO … (columns) VALUES` prefix and the
   trailing conflict/`OR REPLACE` clause. Store them as `&'static str`:
   `statement_prefix`, `suffix`. A separate `table` field can disagree with the
   column list, and a runtime table name is an injection surface with no
   benefit — the six families are fixed constants.
2. **`prepared: usize` has no clear owner.** The full-width and tail templates
   are exactly two per family; the cache belongs to the driver (bounded LRU),
   not to the row sink. If it means "how many templates to hold", it should be
   the tail-cache policy, not a count on the spec.
3. **A row sink cannot own the transaction.** `push` must take the executor
   per flush; holding a pooled connection across the import is what the current
   writers avoid. The lifecycle needs an explicit `finish` (or `flush`) because
   an async `Drop` cannot write and a forgotten tail is silent data loss.

A workable shape:

```rust
pub(crate) struct BulkSpec {
    statement_prefix: &'static str, // INSERT INTO t (...) VALUES
    suffix: &'static str,           // ON CONFLICT ... / nothing for OR REPLACE
    cols: usize,
    width: usize,
}

pub(crate) trait BindRow {
    fn bind(&self, out: &mut Vec<toasty_core::driver::operation::TypedValue>);
}

pub(crate) struct BulkSink<'s, T> {
    spec: &'s BulkSpec,
    buf: Vec<T>,
}

impl<T: BindRow> BulkSink<'_, T> {
    async fn push(&mut self, tx: &mut impl Executor, row: T) -> Result<()> { /* flush at width */ }
    async fn finish(&mut self, tx: &mut impl Executor) -> Result<()> { /* tail */ }
}
```

Details that matter:

- SQL is generated per width: full `width` template and exact tail `r`.
  `debug_assert_eq!` the placeholder count to `rows * cols`; validate
  `width * cols` against the variable ceiling.
- On flush error, keep the buffered rows; the caller's transaction rolls back
  and retries. Do not clear before `execute` succeeds.
- `finish` is mandatory before commit. Test `0`, `1`, `width-1`, `width`,
  `width+1`, `2*width-1` rows.
- The conflict clause is per family and sometimes dynamic (`apply_link_patches`
  buckets by action). Pass it to the flush/spec, not a hard-coded constant.
- Start with `upsert_protocols_bulk` only. Extract the adapter after the second
  family proves the same shape; otherwise the generic row binder is more code
  than the duplicated SQL builders it replaces.
- Pin prepared-vs-literal parity with a test like
  `protocols_bulk_matches_the_typed_writer`, including every stored column and
  the conflict action — table CHECKs and `ON CONFLICT` columns must stay
  byte-identical.
- Do not expose this as a public API until a second crate needs it; it is
  `pub(crate)` shape behind `leas-db`.

The adapter removes duplication of chunking/tail/cache/SQL assembly. It does
not remove the per-family row-to-parameter mapping, which is the part that
actually differs and must stay typed.

### 7.13 Typed normalization, zeroize, and identity v5

The UID is already a hash over the config's fields, not over a serialized
string (`IdentityWriter` frames tag + length + bytes). So "regenerate the uid
from pre-normalized fields" means: make each field's identity write **canonical
bytes**, then let the existing rekey rebuild `uid`/`sig`. No second hash of the
config blob is needed.

Fields with exact binary semantics:

| field | current | typed form | canonical form |
|---|---|---|---|
| REALITY `pbk` | `Option<String>` | `Option<RealityPbk([u8; 32])>` | base64url, no padding |
| REALITY `sid` | `Option<TinyText>` | `Option<ShortId>` (fixed `[u8; 8]`) | decode hex, right-pad zeros; empty/all-zero collapses to `None`; export minimal lower-case hex |
| TLS `pin_sha256` | `Option<TinyText>` | `Option<SpkiPin([u8; 32])>` | base64 of the SPKI digest |
| REALITY `mldsa65Verify` | `Option<String>` | `Option<Mldsa65Verify>` (1 952 B) | one canonical base64 alphabet |
| WireGuard keys | `String` | `[u8; 32]` / `SecretBytes<32>` | base64 key, exact 32 bytes |
| VLESS UUID | `String` | `Uuid` + `uuid_origin` | 16 bytes |
| TUIC UUID | `String` | `Uuid` (validated at parse) | 16 bytes |
| VMess `id` | `String` | `Uuid` + `uuid_origin` (after v5 fallback) | 16 bytes; origin kept for export |

Note: `pinSHA256` is an **SPKI** SHA-256 pin, not a certificate SHA-256; the
native verifier compares the leaf SPKI digest. Hysteria2 carries the same pin
twice (`security.tls.pin_sha256` and `Hysteria2Config.pin_sha256`) but its
identity writes only the security copy. Normalize one owner and validate the
mirror, or remove it.

REALITY `sid` needs more than case folding. All mainstream implementations
decode the hex string into a fixed 8-byte buffer and zero-pad on the right:

- Xray-core: `len > 16` rejected, `make([]byte, 8)`, `hex.Decode`
  (`infra/conf/transport_security.go:202-206`).
- sing-box: `var shortID [8]byte; hex.Decode(shortID[:], ...)`
  (`common/tls/reality_client.go:79-83`); server with an empty `short_id`
  list accepts the all-zero ID (`common/tls/reality_server.go:107-118`).
- mihomo: `hex.Decode(config.ShortID[:], ...)` with a fixed-size array
  (`adapter/outbound/reality.go:35-40`).
- REALITY reference: `ShortId [8]byte` in the handshake.

Consequences for canonicalization:

- Odd-length hex is invalid, not "shortened"; all three reject it. Keep the
  `Invalid` arm rather than padding.
- `"01"` and `"0100"` are the same wire value; trailing zero bytes are not
  significant. `""`, `"00"`, and `"0000000000000000"` are all the zero ID.
- Store the fixed `[u8; 8]` (or the significant prefix) and collapse the zero
  ID to `None`; export the minimal lower-case hex prefix. That makes every
  spelling of one semantic ID hash to one `uid`.
- Identity should write the fixed 8 bytes (or the canonical prefix) for a
  non-zero ID and nothing for `None`/zero. The old string hash is wrong: it
  separates `"01"` from `"0100"` and `"AB"` from `"ab"`.

VMess `id` shares the VLESS shape once the fallback is implemented. The wire
value is the 16-byte UUID, never the original string:

- `cmdKey = MD5(uuid16 || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`
  (Xray `common/protocol/id.go:42-47`, sing-vmess `protocol.go:106-111`,
  leas `vmess/keys.rs:12-18`).
- Legacy `idHash = MD5(uuid16 || timestamp_be8)`; alter-id keys derive from
  the same UUID (`vmess/legacy.rs:48`).

So store the canonical `Uuid` and put the original `id` in `uuid_origin` when
the input is not already a canonical UUID. That is what VLESS does, and it
makes case/hyphenation aliases (and the v5-derived form) one row. Exclude
`uuid_origin` from identity, as VLESS does; export/reconstruct uses the origin
when present.

Parser policy to pin before typing: Xray accepts 32-36 hex forms and hashes
1-31 bytes; sing-vmess accepts the wider gofrs UUID forms and v5-hashes
everything else. A shared `parse_or_v5` should match the narrower Xray set for
interop, or explicitly document which extra forms are accepted. Empty and
>36-byte IDs are rejected by Xray; do not silently derive them unless the
capability gate marks the row as sing-box/mihomo-only.

Leas native currently calls `header::uuid_bytes(&cfg.uuid)`
(`vmess/mod.rs:67`), which parses only a UUID; arbitrary VMess IDs are accepted
by the parser but fail at dial. Implement the v5 fallback in native before
typing, then store `Uuid` + `uuid_origin`.

#### Serialization must be mode-aware

A typed field has to serve both the human-readable surfaces (share-link export,
xray/sing-box JSON) and the binary DB blob:

```rust
impl serde::Serialize for RealityPbk {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&base64url_no_pad(self.0))
        } else {
            s.serialize_bytes(&self.0)
        }
    }
}
```

Deserialize must accept the legacy string spellings (upper/lower hex, padded
or unpadded base64), canonicalize, and use `visit_bytes` for the binary arm.
That is the same pattern `uuid::Uuid` already follows. Without the
`is_human_readable` branch, rmp-serde stores a 32-element array of integers
instead of a 32-byte blob, or JSON export gets raw bytes.

#### Zeroize scope

`pbk`, `sid`, `pin_sha256`, `mldsa65Verify` are **public server parameters**.
Zeroizing them has no threat benefit; it only adds `Drop`, removes `Copy`, and
complicates `Debug`. The actual secrets are UUID credentials, passwords,
WireGuard private/preshared keys, and auth keys. If zeroize is wanted, apply it
there, with a redacted `Debug`, no `Display`, and a `Zeroizing<Vec<u8>>` around
the codec buffer. Note the limit: zeroize on the struct does not erase the DB
file, JSON export strings, or intermediate parser buffers.

A tolerant invalid arm is required for legacy rows:
`Canonical<T> { Valid(T), Invalid(TinyText) }` (the `VlessMux::Invalid`
pattern). A plain typed field makes `Deserialize` reject a malformed stored
`pbk`/`sid`; `rekey` reads every row at open, so one bad row would abort the
whole open. The invalid arm keeps the row, lets `is_undialable_shape` mark it
`config_invalid`, and keeps export lossless. Do not silently pad an odd-length
`sid` or drop an unparseable pin.

#### Identity v5 and dedup

1. Add `IdentityWriter::cred_bytes(key, &[u8])` and
   `nonempty_bytes(tag, Option<&[u8]>)`.
2. Write canonical bytes in `write_security` / each `write_identity`; never
   feed the human-readable string into the hasher.
3. Bump `IDENTITY_VERSION` to **5**. Rationale: even a canonical lowercase
   string differs from 16 raw UUID bytes, and every stored row must be
   recomputed so old duplicate spellings converge.
4. The existing `rekey_once` (marker `app_meta.identity_version`) already
   rebuilds `protocols`/`profile_stats`, finds collision groups with the same
   recomputed uid, and merges losers with the link evidence law. That is the
   dedup mechanism: uppercase/lowercase UUID, padded/unpadded `pbk`, and
   upper/lower `sid` collapse to one row. Do not add a second dedup pass.
5. Rewrite stored configs to the canonical form in the same data step;
   otherwise the DB keeps the old spelling after the uid changes. Read with a
   tolerant deserializer, re-serialize canonically, and rekey in one
   transaction (or reuse the binary-codec migration to write canonical bytes).
6. Run it after `normalize_encryption_once`/`normalize_flow_once` in both
   migration arms, or fold it into the existing rekey pass, so those rewrites
   cannot invalidate the just-computed uid. One rebuild is enough.

Tests that matter: two rows differing only in UUID case, `pbk` padding, `sid`
case, or pin base64 alphabet must collapse to one protocol after rekey; an
invalid legacy value must survive with `config_invalid`, not abort the open;
the identity byte stream must pin the 16/32-byte frames; and JSON export must
still emit canonical strings.

## 8. Recommendation

1. Land `Bin<T>` plus a small `leas_db::codec` module (encode/decode, one-byte
   version header) with unit tests first. Then switch the field and every raw
   reader in one change, because a half-switched writer/reader pair is a
   silent decode failure.
2. Add `encode_configs_once` after `normalize_flow_once` in both migration
   arms, behind `app_meta.config_codec`.
3. Switch the bulk writer to `x'{hex}'` literals and the readers to
   `Value::String | Value::Bytes`.
4. Then change `VlessConfig.uuid` to `Uuid` and consume `as_bytes()` in
   `header::uuid_bytes`. TUIC can follow; VMess needs a `UuidOrId` arm because
   it accepts arbitrary IDs and has no `uuid_origin`.
5. If the import measurement justifies it, add the prepared-raw path from §7:
   fixed 100-200-row templates, `bind_typed`, a cached policy for marked
   templates, and the protocol family converted first.
6. Measure import and connect-prep CPU on a real feed before/after. The
   expected gains are size and removed parse work, not a rewrite of
   canonicalization.
