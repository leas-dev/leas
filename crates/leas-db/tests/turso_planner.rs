//! T2 (db-rewamp plan): the **turso** planner gate for the proposed rank-key
//! index.
//!
//! The design spec's §9 numbers were measured with the SQLite planner
//! (python `sqlite3`) on a copy of `data.db`; production runs **turso 0.7.2**,
//! whose planner is its own. Before any §9 number is quoted as production
//! truth, the exact proposed shape must be shown to be picked by turso.
//!
//! This test builds the PROPOSED `endpoint_rank` columns and the raw
//! `endpoint_rank_key` covering index in a scratch turso database, seeds it at
//! reference scale, and prints `EXPLAIN QUERY PLAN` for the three page paths
//! plus the two traps (`band IN (0,1)` must filesort; the scope-bin scan and
//! the reband range must be index-served).
//!
//! Ignored by default — it is a perf/planner gate, not a CI test.
//!
//! ```text
//! cargo test -p leas-db --release --test turso_planner -- --ignored --nocapture
//! ```

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]
#![allow(
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::significant_drop_tightening,
    clippy::used_underscore_binding
)]
use turso::Builder;

/// Reference-feed scale (the 2026-10-06 `data.db` endpoint count).
#[cfg(feature = "perf-lab")]
const N: usize = 74_723;

/// The covering index the shipped schema uses (`endpoint_rank_key`, v18) —
/// `rank_stab` between the bin and the weight, `rank_proven` TRAILING.
const KEY_INDEX: &str = "CREATE INDEX endpoint_rank_key ON endpoint_rank(\
     band, rank_bin, rank_stab, rank_weight DESC, rank_domain, rank_sub_domain, rank_addr, \
     endpoint_id, rank_proven)";

/// The ORDER BY term list (the binned law), band-less so the same text serves
/// the Active/Purgatory seek and the All `(band, key)` scan.
const KEY: &str = "band, rank_bin, rank_stab, rank_weight DESC, rank_domain, rank_sub_domain, rank_addr, endpoint_id";

fn value_row(i: usize) -> String {
    let band = i64::from(!(i % 10).is_multiple_of(10));
    let bin = (i % 18) as i64;
    // A descending 8-byte BE blob, the real column's shape.
    let weight = format!("x'{:016x}'", u64::MAX - (i as u64 % 1000));
    let domain = format!("d{}", i % 5000);
    let sub = format!("s{}", i % 200);
    let addr = format!("x'04{:08x}'", (i as u32) & 0x00ff_ffff);
    let seen = 1_700_000_000i64 + (i as i64 % 100_000);
    // One in four proven, and a stability bin spread so the index's third term
    // is not constant (a constant column cannot mask a missing term, but a
    // spread one makes a wrong column ORDER show up in the plan).
    let stab = (i % 8) as i64;
    let proven = i64::from(i.is_multiple_of(4));
    format!("({i},{band},{bin},{weight},'{domain}','{sub}',{addr},{seen},{stab},{proven})")
}

async fn plan(conn: &turso::Connection, sql: &str) -> Vec<String> {
    let mut rows = conn
        .query(format!("EXPLAIN QUERY PLAN {sql}"), ())
        .await
        .expect("explain");
    let mut out = Vec::new();
    while let Some(row) = rows.next().await.expect("row") {
        // SQLite/turso EXPLAIN QUERY PLAN: (id, parent, notused, detail).
        let detail = (0..)
            .find_map(|i| row.get::<String>(i).ok())
            .unwrap_or_default();
        out.push(detail);
    }
    out
}

#[tokio::test(flavor = "current_thread")]
#[cfg(feature = "perf-lab")]
#[ignore = "turso planner gate (db-rewamp T2); prints plans, not an assertion suite (run with --features perf-lab -- --ignored)"]
async fn turso_planner_gate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("planner.db");
    let db = Builder::new_local(path.to_str().expect("path"))
        .build()
        .await
        .expect("build");
    let conn = db.connect().expect("connect");

    conn.execute(
        "CREATE TABLE endpoint_rank (\
         endpoint_id INTEGER PRIMARY KEY, band INTEGER NOT NULL, rank_bin INTEGER NOT NULL, \
         rank_weight BLOB NOT NULL, rank_domain TEXT NOT NULL, rank_sub_domain TEXT NOT NULL, \
         rank_addr BLOB NOT NULL, rank_newest_seen INTEGER NOT NULL, \
         rank_stab INTEGER NOT NULL, rank_proven INTEGER NOT NULL)",
        (),
    )
    .await
    .expect("create");

    // Seed in chunks (a single 74k-row VALUES tuple would blow the parser).
    let ids: Vec<usize> = (0..N).collect();
    for chunk in ids.chunks(5000) {
        let values = chunk
            .iter()
            .map(|&i| value_row(i))
            .collect::<Vec<_>>()
            .join(",");
        conn.execute(format!("INSERT INTO endpoint_rank VALUES {values}"), ())
            .await
            .expect("seed");
    }
    conn.execute(
        "CREATE INDEX endpoint_rank_window ON endpoint_rank(band, rank_newest_seen)",
        (),
    )
    .await
    .expect("window index");
    conn.execute(KEY_INDEX, ()).await.expect("key index");

    conn.execute(
        "CREATE TABLE endpoint_rank_scope (\
         endpoint_id INTEGER NOT NULL, domain INTEGER NOT NULL, band INTEGER NOT NULL, \
         rank_bin INTEGER NOT NULL, rank_weight BLOB NOT NULL, rank_domain TEXT NOT NULL, \
         rank_sub_domain TEXT NOT NULL, rank_addr BLOB NOT NULL, \
         rank_newest_seen INTEGER NOT NULL, rank_stab INTEGER NOT NULL, \
         rank_proven INTEGER NOT NULL, PRIMARY KEY (endpoint_id, domain))",
        (),
    )
    .await
    .expect("scope table");
    for domain in 0..2 {
        conn.execute(
            format!(
                "INSERT INTO endpoint_rank_scope \
                 SELECT endpoint_id, {domain}, band, rank_bin, rank_weight, rank_domain, \
                   rank_sub_domain, rank_addr, rank_newest_seen, rank_stab, rank_proven \
                 FROM endpoint_rank"
            ),
            (),
        )
        .await
        .expect("seed scope");
    }
    conn.execute(
        "CREATE INDEX endpoint_rank_scope_key ON endpoint_rank_scope(\
         domain, band, rank_bin, rank_stab, rank_weight DESC, rank_domain, \
         rank_sub_domain, rank_addr, endpoint_id, rank_proven)",
        (),
    )
    .await
    .expect("scope index");

    // Queries: the three page paths + the two traps.
    let scope_key = "band, rank_bin, rank_stab, rank_weight DESC, rank_domain, rank_sub_domain, rank_addr, endpoint_id";
    let cases: [(&str, String); 7] = [
        (
            "Active band<2 seek",
            format!(
                "SELECT endpoint_id FROM endpoint_rank WHERE band<2 ORDER BY {KEY} LIMIT 200 OFFSET 5000"
            ),
        ),
        (
            "Purgatory band=2 seek",
            format!(
                "SELECT endpoint_id FROM endpoint_rank WHERE band=2 ORDER BY {KEY} LIMIT 200 OFFSET 5000"
            ),
        ),
        (
            "All ORDER band,key (wanted)",
            format!(
                "SELECT endpoint_id FROM endpoint_rank WHERE 1=1 ORDER BY {KEY} LIMIT 200 OFFSET 5000"
            ),
        ),
        (
            "All band IN (0,1) key (trap)",
            format!(
                "SELECT endpoint_id FROM endpoint_rank WHERE band IN (0,1) ORDER BY {KEY} LIMIT 200 OFFSET 5000"
            ),
        ),
        (
            "scope rank_bin IN (13,14,15)",
            format!(
                "SELECT endpoint_id FROM endpoint_rank WHERE rank_bin IN (13,14,15) ORDER BY {KEY} LIMIT 200"
            ),
        ),
        (
            "Active scope domain=0",
            format!(
                "SELECT endpoint_id FROM endpoint_rank_scope WHERE domain=0 ORDER BY {scope_key} LIMIT 200 OFFSET 5000"
            ),
        ),
        (
            "Purgatory scope domain=1",
            format!(
                "SELECT endpoint_id FROM endpoint_rank_scope WHERE domain=1 ORDER BY {scope_key} LIMIT 200 OFFSET 5000"
            ),
        ),
    ];

    for (label, sql) in cases {
        let p = plan(&conn, &sql).await;
        let sorted = p.iter().any(|s| s.to_lowercase().contains("temp b-tree"));
        println!("\n[{label}]\n  {p:?}\n  temp-b-tree={sorted}");
    }
    // The reband sweep's range — must be an index range, no scan of the table.
    let p = plan(
        &conn,
        "UPDATE endpoint_rank SET band=2 WHERE band<2 AND rank_newest_seen < 100",
    )
    .await;
    println!("\n[reband sweep]\n  {p:?}");
}

/// The planner ASSERTION the design's acceptance rests on: the All page scans
/// `endpoint_rank` in index order, and Active/Purgatory seek
/// `endpoint_rank_scope` by `domain` with NO sorter. `rank_proven` is a trailing
/// covering column; moving it into the order terms makes these cases filesort.
#[tokio::test(flavor = "current_thread")]
async fn every_scope_plan_is_index_served_without_a_sorter() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("planner_assert.db");
    let db = Builder::new_local(path.to_str().expect("path"))
        .build()
        .await
        .expect("build");
    let conn = db.connect().expect("connect");
    conn.execute(
        "CREATE TABLE endpoint_rank (\
         endpoint_id INTEGER PRIMARY KEY, band INTEGER NOT NULL, rank_bin INTEGER NOT NULL, \
         rank_weight BLOB NOT NULL, rank_domain TEXT NOT NULL, rank_sub_domain TEXT NOT NULL, \
         rank_addr BLOB NOT NULL, rank_newest_seen INTEGER NOT NULL, \
         rank_stab INTEGER NOT NULL, rank_proven INTEGER NOT NULL)",
        (),
    )
    .await
    .expect("create");
    // Small but non-trivial: enough rows that a filesort is chosen if one is
    // possible, cheap enough to seed on every run.
    let ids: Vec<usize> = (0..8_000).collect();
    let values = ids
        .iter()
        .map(|&i| value_row(i))
        .collect::<Vec<_>>()
        .join(",");
    conn.execute(format!("INSERT INTO endpoint_rank VALUES {values}"), ())
        .await
        .expect("seed");
    conn.execute(KEY_INDEX, ()).await.expect("key index");

    conn.execute(
        "CREATE TABLE endpoint_rank_scope (\
         endpoint_id INTEGER NOT NULL, domain INTEGER NOT NULL, band INTEGER NOT NULL, \
         rank_bin INTEGER NOT NULL, rank_weight BLOB NOT NULL, rank_domain TEXT NOT NULL, \
         rank_sub_domain TEXT NOT NULL, rank_addr BLOB NOT NULL, \
         rank_newest_seen INTEGER NOT NULL, rank_stab INTEGER NOT NULL, \
         rank_proven INTEGER NOT NULL, PRIMARY KEY (endpoint_id, domain))",
        (),
    )
    .await
    .expect("scope table");
    for domain in 0..2 {
        conn.execute(
            format!(
                "INSERT INTO endpoint_rank_scope \
                 SELECT endpoint_id, {domain}, band, rank_bin, rank_weight, rank_domain, \
                   rank_sub_domain, rank_addr, rank_newest_seen, rank_stab, rank_proven \
                 FROM endpoint_rank"
            ),
            (),
        )
        .await
        .expect("seed scope");
    }
    conn.execute(
        "CREATE INDEX endpoint_rank_scope_key ON endpoint_rank_scope(\
         domain, band, rank_bin, rank_stab, rank_weight DESC, rank_domain, \
         rank_sub_domain, rank_addr, endpoint_id, rank_proven)",
        (),
    )
    .await
    .expect("scope index");
    let scope_key = "band, rank_bin, rank_stab, rank_weight DESC, rank_domain, rank_sub_domain, rank_addr, endpoint_id";
    for (label, domain) in [("Active", 0), ("Purgatory", 1)] {
        let sql = format!(
            "SELECT endpoint_id FROM endpoint_rank_scope WHERE domain={domain} \
             ORDER BY {scope_key} LIMIT 200"
        );
        let p = plan(&conn, &sql).await;
        let joined = p.join(" | ").to_lowercase();
        assert!(
            !joined.contains("temp b-tree") && !joined.contains("sorter"),
            "{label}: the scope must not filesort, plan was {p:?}"
        );
    }

    // The unstricted All view: the index order IS the ORDER BY, no sorter.
    let all = plan(
        &conn,
        &format!("SELECT endpoint_id FROM endpoint_rank ORDER BY {KEY} LIMIT 200"),
    )
    .await;
    let joined = all.join(" | ").to_lowercase();
    assert!(
        !joined.contains("temp b-tree") && !joined.contains("sorter"),
        "All must scan in index order, plan was {all:?}"
    );
}

/// The two reload/open-time `profile_stats` sweeps: the error-TTL pass
/// (`docs/research/2026-11-16-turso-0.9-delta.md` §7 measured 9.0 ms for its
/// projection and 16.2 ms for its update at 74k) and the one-time stability
/// seed. Both scan by design — a partial index was measured and declined — so
/// what this gate pins is the absence of a SORTER or a TEMP B-TREE: a future
/// statement edit that adds `ORDER BY`, a `DISTINCT`, or a join must not slip
/// one in unnoticed.
#[tokio::test(flavor = "current_thread")]
#[cfg(feature = "perf-lab")]
#[ignore = "turso planner gate for the profile_stats sweeps (run with --features perf-lab -- --ignored)"]
async fn profile_stats_sweep_plans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("sweeps.db");
    let db = Builder::new_local(path.to_str().expect("path"))
        .build()
        .await
        .expect("build");
    let conn = db.connect().expect("connect");
    conn.execute(
        "CREATE TABLE profile_stats (\
         protocol_id INTEGER NOT NULL, endpoint_id INTEGER NOT NULL, \
         latency_real_delay INTEGER, latency_fast_delay INTEGER, \
         error INTEGER, error_kind TEXT, error_text TEXT, \
         updated_at INTEGER NOT NULL, stab_mask INTEGER NOT NULL DEFAULT 0, \
         stab_len INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (protocol_id, endpoint_id))",
        (),
    )
    .await
    .expect("create");

    const ROWS: usize = 20_000;
    for chunk in (1..=ROWS).collect::<Vec<_>>().chunks(2000) {
        let values = chunk
            .iter()
            .map(|i| {
                let error = if i % 5 == 0 {
                    "1, 'fast', 'timeout'"
                } else {
                    "NULL, NULL, NULL"
                };
                format!("({i}, {i}, 12, NULL, {error}, 1, 0, 0)")
            })
            .collect::<Vec<_>>()
            .join(",");
        conn.execute(
            format!(
                "INSERT INTO profile_stats (protocol_id, endpoint_id, latency_real_delay, \
                 latency_fast_delay, error, error_kind, error_text, updated_at, stab_mask, \
                 stab_len) VALUES {values}"
            ),
            (),
        )
        .await
        .expect("seed");
    }

    let sweeps = [
        (
            "error_sweep_select",
            "SELECT endpoint_id FROM profile_stats WHERE error IS NOT NULL AND updated_at < 2",
        ),
        (
            "error_sweep_update",
            "UPDATE profile_stats SET error = NULL WHERE error IS NOT NULL AND updated_at < 2",
        ),
        (
            "stab_seed",
            "UPDATE profile_stats SET stab_mask = 1, stab_len = 1 \
             WHERE latency_real_delay IS NOT NULL",
        ),
    ];
    for (label, sql) in sweeps {
        let p = plan(&conn, sql).await;
        let joined = p.join(" | ").to_lowercase();
        assert!(
            !joined.contains("sorter") && !joined.contains("temp b-tree"),
            "{label} must not sort or spill to a temp b-tree, plan was {p:?}"
        );
        println!("SWEEP PLAN {label}: {}", p.join(" | "));
    }
}

/// T14 gate: does turso 0.7.2 actually support `WITHOUT ROWID` behind its
/// experimental flag, and does it round-trip data through it?
///
/// The design defers WITHOUT ROWID (5 integer-key tables ≈ −4.9% disk) unless
/// this proves the engine honours it end-to-end — the SQLite-planner disk
/// numbers alone are not enough, because turso's implementation is
/// experimental and default-off.
#[tokio::test(flavor = "current_thread")]
#[ignore = "turso capability gate (db-rewamp T14)"]
async fn turso_without_rowid_support() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("wr.db");
    // Default builder: the flag is OFF.
    let db_off = Builder::new_local(path.to_str().expect("path"))
        .build()
        .await
        .expect("build off");
    let conn_off = db_off.connect().expect("connect off");
    let err = conn_off
        .execute(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT) WITHOUT ROWID",
            (),
        )
        .await;
    println!("[flag OFF] CREATE ... WITHOUT ROWID -> {err:?}");

    let dir2 = tempfile::tempdir().expect("tempdir");
    let path2 = dir2.path().join("wron.db");
    let db_on = Builder::new_local(path2.to_str().expect("path"))
        .experimental_without_rowid(true)
        .build()
        .await
        .expect("build on");
    let conn_on = db_on.connect().expect("connect on");
    let create = conn_on
        .execute(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT) WITHOUT ROWID",
            (),
        )
        .await;
    println!("[flag ON ] CREATE ... WITHOUT ROWID -> {create:?}");
    assert!(create.is_ok(), "flag ON must allow WITHOUT ROWID");

    conn_on
        .execute("INSERT INTO t VALUES (1, 'hello'), (2, 'world')", ())
        .await
        .expect("insert");
    let mut rows = conn_on
        .query("SELECT v FROM t WHERE id = 2", ())
        .await
        .expect("select");
    let row = rows.next().await.expect("next").expect("row");
    let v: String = row.get(0).expect("v");
    println!("[flag ON ] round-trip id=2 -> {v:?}");
    assert_eq!(v, "world", "WITHOUT ROWID round-trips");
    let mut rows = conn_on
        .query("SELECT id FROM t ORDER BY id DESC", ())
        .await
        .expect("ordered");
    let mut order = Vec::new();
    while let Some(r) = rows.next().await.expect("next") {
        order.push(r.get::<i64>(0).expect("id"));
    }
    println!("[flag ON ] ORDER BY id DESC -> {order:?}");
    assert_eq!(order, vec![2, 1], "ordered scan over a WITHOUT ROWID table");
    println!("\nVERDICT: turso honours WITHOUT ROWID behind experimental_without_rowid(true).");
}
