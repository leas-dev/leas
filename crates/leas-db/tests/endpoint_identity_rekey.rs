//! Issue 043 / T7.1: the one-way `endpoints.id` re-key on a POPULATED file.
//!
//! The fixture is synthetic but populated in the production shape: the same
//! child tables (`endpoint_ip`, `endpoint_groups`, `profile_stats`) and the
//! same five derived caches (`endpoint_rank`, `endpoint_state`,
//! `endpoint_rank_scope`, `link_state`, `rank_weight_meta`), all keyed by the
//! OLD endpoint ids, with `app_meta.identity_version` stamped to the previous
//! identity version. Opening it is the migration under test.
//!
//! The assertions are the acceptance evidence: the join to every child stays
//! whole, no old-id row survives in a derived table, `PRAGMA foreign_key_check`
//! is empty, the caches are repopulated to their per-table shapes, and a second
//! open changes nothing.

use leas_db::endpoint_ip::key_of;
use leas_db::{Database, stable_hash};
use toasty_core::stmt::Value;

fn hash(name: &str, port: u16) -> i64 {
    stable_hash(name, port)
}

fn scalar(rows: &[Value]) -> i64 {
    rows.first()
        .and_then(|row| match row {
            Value::Record(record) => record.fields.first().cloned(),
            _ => None,
        })
        .and_then(|value| match value {
            Value::I64(n) => Some(n),
            _ => None,
        })
        .unwrap_or(0)
}

async fn count(conn: &mut toasty::Connection, sql: &str) -> i64 {
    scalar(&toasty::sql::query(sql).exec(conn).await.expect("count"))
}

fn ip_hex(ip: &str) -> String {
    key_of(ip.parse().expect("ip"))
        .iter()
        .fold(String::new(), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

/// Insert the OLD-id world: three endpoints, their children, and stale derived
/// rows (including unreachable orphans) that only the migration's clearing
/// removes.
async fn populate(conn: &mut toasty::Connection) {
    let now = 1_700_000_000i64;
    for (id, domain, sub, port) in [
        (101i64, "example.com", "www", 443i64),
        (102, "", "", 8443),
        (103, "example.com", "api", 443),
    ] {
        toasty::sql::query(format!(
            "INSERT INTO endpoints (id, domain, sub_domain, port, ports, created_at) \
             VALUES ({id}, '{domain}', '{sub}', {port}, '[]', 0)"
        ))
        .exec(conn)
        .await
        .expect("endpoint");
    }
    for (id, ip) in [
        (101i64, "198.51.100.9"),
        (102, "198.51.100.9"),
        (103, "203.0.113.7"),
    ] {
        toasty::sql::query(format!(
            "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES ({id}, x'{}')",
            ip_hex(ip)
        ))
        .exec(conn)
        .await
        .expect("address");
    }
    for id in [101i64, 102] {
        toasty::sql::query(format!(
            "INSERT INTO endpoint_groups (endpoint_id, group_id, last_seen_at) \
             VALUES ({id}, 'g1', 0)"
        ))
        .exec(conn)
        .await
        .expect("group link");
    }
    for (protocol, endpoint) in [(1001i64, 101i64), (1001, 102), (1002, 103)] {
        toasty::sql::query(format!(
            "INSERT INTO profile_stats (protocol_id, endpoint_id, last_seen_at, created_at, \
             updated_at, version, stab_mask, stab_len, traffic_today_up, traffic_today_down, \
             traffic_total_up, traffic_total_down) \
             VALUES ({protocol}, {endpoint}, {now}, {now}, {now}, 1, 0, 0, 0, 0, 0, 0)"
        ))
        .exec(conn)
        .await
        .expect("link");
    }

    // Derived caches, OLD ids, plus one row per table that no endpoint owns.
    for id in [101i64, 102, 103, 999] {
        toasty::sql::query(format!(
            "INSERT INTO endpoint_rank (endpoint_id, rank_bin, rank_stab, rank_proven, \
             rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, \
             rank_alive, band) \
             VALUES ({id}, 0, 0, 0, x'0000000000000000', '', '', x'', 0, 1, 0)"
        ))
        .exec(conn)
        .await
        .expect("rank");
        toasty::sql::query(format!(
            "INSERT INTO endpoint_state (endpoint_id, active_mask, purgatory_mask) \
             VALUES ({id}, 1, 0)"
        ))
        .exec(conn)
        .await
        .expect("state");
        toasty::sql::query(format!(
            "INSERT INTO endpoint_rank_scope (endpoint_id, domain, band, rank_bin, rank_stab, \
             rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, \
             rank_alive, rank_proven) \
             VALUES ({id}, 0, 0, 0, 0, x'0000000000000000', '', '', x'', 0, 1, 0)"
        ))
        .exec(conn)
        .await
        .expect("scope rank");
    }
    for (protocol, endpoint) in [(1001i64, 101i64), (1001, 102), (1002, 103), (1001, 999)] {
        toasty::sql::query(format!(
            "INSERT INTO link_state (protocol_id, endpoint_id, state, purged, domain) \
             VALUES ({protocol}, {endpoint}, 0, 0, 0)"
        ))
        .exec(conn)
        .await
        .expect("link state");
    }
    toasty::sql::query("INSERT OR REPLACE INTO rank_weight_meta (id, weight_version, state_version) VALUES (0, -1, 0)")
        .exec(conn)
        .await
        .expect("meta");
    // The migration under test is gated on the PREVIOUS identity version.
    toasty::sql::query("UPDATE app_meta SET value = '5' WHERE key = 'identity_version'")
        .exec(conn)
        .await
        .expect("stamp v5");
}

#[tokio::test]
async fn a_populated_file_rekeys_endpoint_identity_without_losing_children() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("populated.db");
    {
        let db = Database::open(&path).await.expect("open");
        let mut conn = db.connection().await.expect("connection");
        populate(&mut conn).await;
    }

    let db = Database::open(&path).await.expect("migrating open");
    let mut conn = db.connection().await.expect("connection");

    // 1. Every endpoint carries the specified hash; the old ids are gone.
    let dns1 = hash("www.example.com", 443);
    let ip1 = hash("198.51.100.9", 8443);
    let dns2 = hash("api.example.com", 443);
    for id in [dns1, ip1, dns2] {
        assert_eq!(
            count(
                &mut conn,
                &format!("SELECT COUNT(*) FROM endpoints WHERE id = {id}")
            )
            .await,
            1,
            "endpoint {id} survives under its specified id"
        );
    }
    for old in [101i64, 102, 103] {
        assert_eq!(
            count(
                &mut conn,
                &format!("SELECT COUNT(*) FROM endpoints WHERE id = {old}")
            )
            .await,
            0,
            "the old id {old} is gone"
        );
    }

    // 2. Children were re-pointed, not dropped or left orphaned: every child
    //    row joins its parent (the join-diff acceptance check).
    for (child, column) in [
        ("profile_stats", "endpoint_id"),
        ("endpoint_ip", "endpoint_id"),
        ("endpoint_groups", "endpoint_id"),
    ] {
        assert_eq!(
            count(
                &mut conn,
                &format!(
                    "SELECT COUNT(*) FROM {child} c LEFT JOIN endpoints e ON e.id = c.{column} \
                     WHERE e.id IS NULL"
                )
            )
            .await,
            0,
            "{child} has no dangling endpoint"
        );
    }
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM profile_stats WHERE endpoint_id = {ip1}")
        )
        .await,
        1,
        "the IP endpoint's link moved with it"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM endpoint_ip WHERE endpoint_id = {ip1}")
        )
        .await,
        1,
        "the IP literal row moved with it"
    );
    assert_eq!(
        count(
            &mut conn,
            "SELECT COUNT(*) FROM endpoint_groups WHERE endpoint_id = 101 OR \
             endpoint_id = 102 OR endpoint_id = 103"
        )
        .await,
        0,
        "membership rows carry no old id"
    );
    let violations = toasty::sql::query("PRAGMA foreign_key_check")
        .exec(&mut conn)
        .await
        .expect("foreign key check");
    assert!(
        violations.is_empty(),
        "PRAGMA foreign_key_check returns no rows"
    );

    // 3. No old-id row survives in a derived cache; the rebuild repopulated
    //    each table to its documented shape.
    for table in [
        "endpoint_rank",
        "endpoint_state",
        "endpoint_rank_scope",
        "link_state",
    ] {
        assert_eq!(
            count(
                &mut conn,
                &format!(
                    "SELECT COUNT(*) FROM {table} t WHERE t.endpoint_id NOT IN \
                     (SELECT id FROM endpoints)"
                )
            )
            .await,
            0,
            "{table} has no orphaned derived row"
        );
    }
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM rank_weight_meta").await,
        1,
        "rank_weight_meta is the one-row singleton"
    );
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_rank").await,
        3,
        "one ALL rank row per endpoint"
    );
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_state").await,
        3,
        "one summary per endpoint"
    );
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM link_state").await,
        3,
        "one state per link"
    );
    assert_eq!(
        count(
            &mut conn,
            "SELECT COUNT(*) FROM (SELECT endpoint_id FROM endpoint_rank_scope \
             GROUP BY endpoint_id HAVING COUNT(*) > 2)"
        )
        .await,
        0,
        "at most one scope rank per domain, so ≤ 2 per endpoint"
    );
    assert_eq!(
        count(
            &mut conn,
            "SELECT COUNT(DISTINCT endpoint_id) FROM endpoint_rank_scope"
        )
        .await,
        3,
        "every live endpoint has a scope row"
    );

    // 4. Second open is a no-op.
    let marker = count(
        &mut conn,
        "SELECT CAST(value AS INTEGER) FROM app_meta WHERE key = 'identity_version'",
    )
    .await;
    assert_eq!(
        marker,
        i64::from(leas_proto::proto_spec::IDENTITY_VERSION),
        "the re-key stamped the running identity version"
    );
    let before = (
        count(&mut conn, "SELECT COUNT(*) FROM endpoints").await,
        count(&mut conn, "SELECT COUNT(*) FROM profile_stats").await,
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_rank").await,
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_rank_scope").await,
        count(&mut conn, "SELECT COUNT(*) FROM link_state").await,
    );
    drop(conn);
    drop(db);

    let db = Database::open(&path).await.expect("second open");
    let mut conn = db.connection().await.expect("connection");
    let after = (
        count(&mut conn, "SELECT COUNT(*) FROM endpoints").await,
        count(&mut conn, "SELECT COUNT(*) FROM profile_stats").await,
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_rank").await,
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_rank_scope").await,
        count(&mut conn, "SELECT COUNT(*) FROM link_state").await,
    );
    assert_eq!(before, after, "a second open changes no count");
    assert_eq!(
        count(
            &mut conn,
            "SELECT COUNT(*) FROM endpoint_rank WHERE endpoint_id NOT IN (SELECT id FROM endpoints)"
        )
        .await,
        0,
        "and still no orphan"
    );
}

/// Issue 043 / reviewer effect 2: two stored spellings of the SAME address used
/// to be two endpoints (the old hash used the spelling verbatim). The specified
/// hash canonicalises them into one identity, so the migration must ABSORB the
/// duplicate instead of aborting the open on a PK collision.
#[tokio::test]
async fn duplicate_spellings_of_one_address_are_absorbed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("duplicate-spellings.db");
    let key = ip_hex("2001:db8::1");
    {
        let db = Database::open(&path).await.expect("open");
        let mut conn = db.connection().await.expect("connection");
        // Two OLD endpoints whose stored ids came from different spellings.
        // The loser is the only carrier of an override and a resolution; the
        // winner already carries its own source label.
        for (id, source, override_id, resolved) in [
            (1001i64, "src-winner", "NULL", "NULL"),
            (1002, "src-loser", "2003", "12345"),
        ] {
            toasty::sql::query(format!(
                "INSERT INTO endpoints (id, domain, sub_domain, port, ports, last_source, \
                 manual_protocol_override, resolved_at, created_at) \
                 VALUES ({id}, '', '', 443, '[]', '{source}', {override_id}, {resolved}, 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("endpoint");
        }
        // BOTH duplicates carry the SAME address key (a PK collision if the
        // absorb naively repointed rows); the loser also has a second address.
        let second = ip_hex("2001:db8::2");
        for id in [1001i64, 1002] {
            toasty::sql::query(format!(
                "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES ({id}, x'{key}')"
            ))
            .exec(&mut conn)
            .await
            .expect("address");
        }
        toasty::sql::query(format!(
            "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES (1002, x'{second}')"
        ))
        .exec(&mut conn)
        .await
        .expect("second address");
        for (id, group) in [
            (1001i64, "shared"),
            (1001, "ga"),
            (1002, "shared"),
            (1002, "gb"),
        ] {
            toasty::sql::query(format!(
                "INSERT INTO endpoint_groups (endpoint_id, group_id, last_seen_at) \
                 VALUES ({id}, '{group}', 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("group");
        }
        // BOTH duplicates carry a link for the SAME protocol uid, with
        // different clocks; each also has a unique protocol link.
        for (protocol, endpoint, seen) in [
            (2001i64, 1001i64, 100i64),
            (2002, 1001, 100),
            (2001, 1002, 200),
            (2003, 1002, 200),
        ] {
            toasty::sql::query(format!(
                "INSERT INTO profile_stats (protocol_id, endpoint_id, last_seen_at, \
                 created_at, updated_at, version, stab_mask, stab_len, traffic_today_up, \
                 traffic_today_down, traffic_total_up, traffic_total_down) \
                 VALUES ({protocol}, {endpoint}, {seen}, 0, 0, 1, 0, 0, 0, 0, 0, 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("link");
        }
        for id in [1001i64, 1002] {
            toasty::sql::query(format!(
                "INSERT INTO endpoint_rank (endpoint_id, rank_bin, rank_stab, rank_proven, \
                 rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, \
                 rank_alive, band) \
                 VALUES ({id}, 0, 0, 0, x'0000000000000000', '', '', x'', 0, 1, 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("rank");
            toasty::sql::query(format!(
                "INSERT INTO endpoint_state (endpoint_id, active_mask, purgatory_mask) \
                 VALUES ({id}, 1, 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("state");
            toasty::sql::query(format!(
                "INSERT INTO endpoint_rank_scope (endpoint_id, domain, band, rank_bin, \
                 rank_stab, rank_weight, rank_domain, rank_sub_domain, rank_addr, \
                 rank_newest_seen, rank_alive, rank_proven) \
                 VALUES ({id}, 0, 0, 0, 0, x'0000000000000000', '', '', x'', 0, 1, 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("scope");
        }
        toasty::sql::query("INSERT OR REPLACE INTO rank_weight_meta (id, weight_version, state_version) VALUES (0, -1, 0)")
            .exec(&mut conn)
            .await
            .expect("meta");
        toasty::sql::query("UPDATE app_meta SET value = '5' WHERE key = 'identity_version'")
            .exec(&mut conn)
            .await
            .expect("stamp v5");
    }

    let db = Database::open(&path).await.expect("migrating open");
    let mut conn = db.connection().await.expect("connection");
    let merged = hash("2001:db8::1", 443);
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoints").await,
        1,
        "the two spellings collapse into one endpoint"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM endpoints WHERE id = {merged}")
        )
        .await,
        1,
        "the surviving endpoint carries the specified id"
    );

    // Children are the union: both groups and both links move; the identical
    // address row is the same PK, so the set stays one row.
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM endpoint_ip WHERE endpoint_id = {merged}")
        )
        .await,
        2,
        "both distinct addresses survive; the shared key does not duplicate"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM endpoint_groups WHERE endpoint_id = {merged}")
        )
        .await,
        3,
        "the union of both memberships (shared group counted once)"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM profile_stats WHERE endpoint_id = {merged}")
        )
        .await,
        3,
        "the shared protocol link collapses to one, the unique ones survive"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!(
                "SELECT last_seen_at FROM profile_stats WHERE protocol_id = 2001 \
                 AND endpoint_id = {merged}"
            )
        )
        .await,
        200,
        "a shared profile_stats key keeps the row with the later last_seen_at"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!(
                "SELECT COUNT(*) FROM profile_stats WHERE protocol_id = 2001 \
                 AND endpoint_id = {merged}"
            )
        )
        .await,
        1,
        "the shared key is one row, not a dropped duplicate"
    );
    let rows = toasty::sql::query(format!(
        "SELECT manual_protocol_override, resolved_at, last_source \
         FROM endpoints WHERE id = {merged}"
    ))
    .exec(&mut conn)
    .await
    .expect("survivor state");
    let Some(Value::Record(record)) = rows.first() else {
        panic!("the survivor row exists");
    };
    assert_eq!(
        record.fields.first(),
        Some(&Value::I64(2003)),
        "the loser's manual protocol override fills the winner's NULL slot"
    );
    assert_eq!(
        record.fields.get(1),
        Some(&Value::I64(12345)),
        "the loser's resolved_at is preserved"
    );
    assert_eq!(
        record.fields.get(2),
        Some(&Value::String("src-winner".to_owned())),
        "the winner's own last_source wins over the loser's"
    );
    let violations = toasty::sql::query("PRAGMA foreign_key_check")
        .exec(&mut conn)
        .await
        .expect("foreign key check");
    assert!(
        violations.is_empty(),
        "the absorb leaves no foreign-key violation"
    );
    for (child, column) in [
        ("profile_stats", "endpoint_id"),
        ("endpoint_ip", "endpoint_id"),
        ("endpoint_groups", "endpoint_id"),
    ] {
        assert_eq!(
            count(
                &mut conn,
                &format!(
                    "SELECT COUNT(*) FROM {child} c LEFT JOIN endpoints e ON e.id = c.{column} \
                     WHERE e.id IS NULL"
                )
            )
            .await,
            0,
            "{child} has no dangling endpoint"
        );
    }
    for old in [1001i64, 1002] {
        assert_eq!(
            count(
                &mut conn,
                &format!("SELECT COUNT(*) FROM endpoints WHERE id = {old}")
            )
            .await,
            0,
            "old id {old} is gone"
        );
    }

    // Derived caches are rebuilt for the survivor only.
    for table in [
        "endpoint_rank",
        "endpoint_state",
        "endpoint_rank_scope",
        "link_state",
    ] {
        assert_eq!(
            count(
                &mut conn,
                &format!(
                    "SELECT COUNT(*) FROM {table} t WHERE t.endpoint_id NOT IN \
                     (SELECT id FROM endpoints)"
                )
            )
            .await,
            0,
            "{table} has no orphaned derived row"
        );
    }
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_rank").await,
        1
    );
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM link_state").await,
        3,
        "one state per surviving link"
    );

    // Second open is a no-op.
    drop(conn);
    drop(db);
    let db = Database::open(&path).await.expect("second open");
    let mut conn = db.connection().await.expect("connection");
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoints").await,
        1,
        "the absorption does not run again"
    );
    assert_eq!(
        count(
            &mut conn,
            "SELECT CAST(value AS INTEGER) FROM app_meta WHERE key = 'identity_version'"
        )
        .await,
        i64::from(leas_proto::proto_spec::IDENTITY_VERSION),
        "the migration stamped the running version"
    );
}

/// Reviewer P3: an ABSORB-ONLY migration (the survivor already carries its
/// specified id) moves rows without moving ids, so the derived caches must
/// still be cleared — otherwise the loser's old-id rank/state rows survive as
/// orphans and the next orphan sweeps can drop live summaries.
#[tokio::test]
async fn an_absorb_only_migration_still_clears_derived_caches() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("absorb-only.db");
    let canonical = hash("2001:db8::1", 443);
    let loser = canonical + 1;
    let key = ip_hex("2001:db8::1");
    let now = 1_700_000_000i64;
    {
        let db = Database::open(&path).await.expect("open");
        let mut conn = db.connection().await.expect("connection");
        for id in [canonical, loser] {
            toasty::sql::query(format!(
                "INSERT INTO endpoints (id, domain, sub_domain, port, ports, created_at) \
                 VALUES ({id}, '', '', 443, '[]', 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("endpoint");
            toasty::sql::query(format!(
                "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES ({id}, x'{key}')"
            ))
            .exec(&mut conn)
            .await
            .expect("address");
        }
        toasty::sql::query(format!(
            "INSERT INTO profile_stats (protocol_id, endpoint_id, last_seen_at, created_at, \
             updated_at, version, stab_mask, stab_len, traffic_today_up, traffic_today_down, \
             traffic_total_up, traffic_total_down) \
             VALUES (3001, {loser}, {now}, 0, 0, 1, 0, 0, 0, 0, 0, 0)"
        ))
        .exec(&mut conn)
        .await
        .expect("link");
        // Stale derived rows for a row that is NOT an endpoint: only the
        // migration's clearing removes them.
        toasty::sql::query(
            "INSERT INTO endpoint_rank (endpoint_id, rank_bin, rank_stab, rank_proven, \
             rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, \
             rank_alive, band) \
             VALUES (777, 0, 0, 0, x'0000000000000000', '', '', x'', 0, 1, 0)",
        )
        .exec(&mut conn)
        .await
        .expect("stale rank");
        toasty::sql::query(
            "INSERT INTO endpoint_state (endpoint_id, active_mask, purgatory_mask) \
             VALUES (777, 1, 0)",
        )
        .exec(&mut conn)
        .await
        .expect("stale state");
        toasty::sql::query(
            "INSERT INTO endpoint_rank_scope (endpoint_id, domain, band, rank_bin, rank_stab, \
             rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, \
             rank_alive, rank_proven) \
             VALUES (777, 0, 0, 0, 0, x'0000000000000000', '', '', x'', 0, 1, 0)",
        )
        .exec(&mut conn)
        .await
        .expect("stale scope");
        toasty::sql::query(
            "INSERT INTO link_state (protocol_id, endpoint_id, state, purged, domain) \
             VALUES (3001, 777, 0, 0, 0)",
        )
        .exec(&mut conn)
        .await
        .expect("stale link state");
        toasty::sql::query(
            "INSERT OR REPLACE INTO rank_weight_meta (id, weight_version, state_version) \
             VALUES (0, -1, 0)",
        )
        .exec(&mut conn)
        .await
        .expect("meta");
        toasty::sql::query("UPDATE app_meta SET value = '5' WHERE key = 'identity_version'")
            .exec(&mut conn)
            .await
            .expect("stamp v5");
    }

    let db = Database::open(&path).await.expect("migrating open");
    let mut conn = db.connection().await.expect("connection");
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoints").await,
        1,
        "the duplicate is absorbed"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM endpoints WHERE id = {canonical}")
        )
        .await,
        1,
        "the survivor already carries its specified id (no move)"
    );
    assert_eq!(
        count(
            &mut conn,
            &format!("SELECT COUNT(*) FROM profile_stats WHERE endpoint_id = {canonical}")
        )
        .await,
        1,
        "the loser's link moved to the survivor"
    );
    for table in [
        "endpoint_rank",
        "endpoint_state",
        "endpoint_rank_scope",
        "link_state",
    ] {
        assert_eq!(
            count(
                &mut conn,
                &format!(
                    "SELECT COUNT(*) FROM {table} t WHERE t.endpoint_id NOT IN \
                     (SELECT id FROM endpoints)"
                )
            )
            .await,
            0,
            "{table} has no orphaned derived row"
        );
    }
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoint_rank").await,
        1,
        "the survivor's rank row was rebuilt"
    );
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM link_state").await,
        1,
        "one state per surviving link"
    );
    drop(conn);
    drop(db);

    let db = Database::open(&path).await.expect("second open");
    let mut conn = db.connection().await.expect("connection");
    assert_eq!(
        count(&mut conn, "SELECT COUNT(*) FROM endpoints").await,
        1,
        "the absorb does not run again"
    );
    assert_eq!(
        count(
            &mut conn,
            "SELECT CAST(value AS INTEGER) FROM app_meta WHERE key = 'identity_version'"
        )
        .await,
        i64::from(leas_proto::proto_spec::IDENTITY_VERSION),
        "the migration stamped the running version"
    );
}
