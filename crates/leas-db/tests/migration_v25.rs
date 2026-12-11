//! Schema 25: the endpoint foreign keys (issues 020 + 068).
//!
//! Two provenances must converge: a FRESH file (`push_schema` emits no
//! `REFERENCES`, so `ensure_foreign_keys` rebuilds after it) and a MIGRATED
//! populated v24 file (the v25 step). Both must end with the constraint on
//! `profile_stats`, `endpoint_ip` and `endpoint_groups`, the indexes and the
//! pair/link-state triggers intact, and the pre-existing orphans swept.

use leas_db::Database;
use toasty::stmt::Value;

fn first_i64(rows: &[Value]) -> Option<i64> {
    rows.first()
        .and_then(|value| match value {
            Value::Record(record) => record.fields.first().cloned(),
            _ => None,
        })
        .and_then(|value| match value {
            Value::I64(n) => Some(n),
            _ => None,
        })
}

async fn count(conn: &mut toasty::Connection, sql: &str) -> i64 {
    let rows = toasty::sql::query(sql)
        .exec(&mut *conn)
        .await
        .expect("count");
    first_i64(&rows).unwrap_or(0)
}

async fn has_endpoint_fk(conn: &mut toasty::Connection, table: &str) -> bool {
    let rows = toasty::sql::query(format!("PRAGMA foreign_key_list({table})"))
        .exec(&mut *conn)
        .await
        .expect("foreign_key_list");
    rows.iter().any(|row| {
        let Value::Record(record) = row else {
            return false;
        };
        matches!(
            (record.fields.get(2), record.fields.get(3)),
            (Some(Value::String(referenced)), Some(Value::String(from)))
                if referenced == "endpoints" && from == "endpoint_id"
        )
    })
}

/// The indexes and triggers the rebuild must leave behind.
async fn assert_schema_objects(conn: &mut toasty::Connection) {
    for name in [
        "endpoint_ip_by_key",
        "index_endpoint_groups_by_group_id",
        "index_profile_stats_by_endpoint_id",
        "index_profile_stats_by_last_seen_at",
        "profile_stats_pair_ins",
        "profile_stats_pair_upd",
        "link_state_profile_delete",
    ] {
        let found = count(
            conn,
            &format!("SELECT COUNT(*) FROM sqlite_master WHERE name = '{name}'"),
        )
        .await;
        assert_eq!(found, 1, "{name} must exist after the v25 rebuild");
    }
}

/// A fresh file: `push_schema` emits no FK, so the guarded rebuild runs right
/// after it (cursor 0 skips the migration steps).
#[tokio::test]
async fn a_fresh_file_gets_the_endpoint_foreign_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(dir.path().join("fresh.db"))
        .await
        .expect("open");
    let mut conn = db.connection().await.expect("conn");

    for table in ["profile_stats", "endpoint_ip", "endpoint_groups"] {
        assert!(
            has_endpoint_fk(&mut conn, table).await,
            "{table} must reference endpoints(id)"
        );
    }
    assert_schema_objects(&mut conn).await;

    // The whole point: a child row for a missing endpoint is refused.
    let err = toasty::sql::statement(
        "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES (999, x'0401020304')",
    )
    .exec(&mut conn)
    .await
    .expect_err("an orphan address must be refused");
    assert!(
        err.to_string().contains("FOREIGN KEY"),
        "the refusal is the FK: {err}"
    );

    let rows = toasty::sql::query("PRAGMA user_version")
        .exec(&mut conn)
        .await
        .expect("version");
    assert_eq!(
        first_i64(&rows),
        Some(25),
        "the fresh file is stamped at v25"
    );
}

/// Recreate one child table in its v24 shape: same columns, no `REFERENCES`.
///
/// Derived from the v25 statement so the fixture cannot drift from the shipped
/// DDL; the FK clause is the only difference.
async fn downgrade_table(conn: &mut toasty::Connection, table: &str, statements: &[&str]) {
    let create = statements[0]
        .replace(
            ", FOREIGN KEY (\"endpoint_id\") REFERENCES endpoints(id) ON DELETE CASCADE",
            "",
        )
        .replace(&format!("{table}_v25"), table);
    for sql in [
        format!("ALTER TABLE {table} RENAME TO {table}_v24old"),
        create,
        format!("INSERT INTO {table} SELECT * FROM {table}_v24old"),
        format!("DROP TABLE {table}_v24old"),
    ] {
        toasty::sql::statement(sql)
            .exec(&mut *conn)
            .await
            .expect("downgrade");
    }
    // The last statements are the index recreations (the old table's went with
    // it).
    for index in &statements[4..] {
        toasty::sql::statement(*index)
            .exec(&mut *conn)
            .await
            .expect("downgraded index");
    }
}

/// A populated v24 file: valid children survive, pre-existing orphans are
/// swept, and the constraint lands on every rebuilt table.
#[tokio::test]
async fn a_populated_v24_file_is_rebuilt_with_its_orphans_swept() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v24.db");
    {
        let db = Database::open(&path).await.expect("fresh open");
        let mut conn = db.connection().await.expect("conn");
        for id in [1i64, 2] {
            toasty::sql::statement(format!(
                "INSERT INTO endpoints (id, domain, sub_domain, port, ports, created_at) \
                 VALUES ({id}, 'h{id}.example', '', 443, '[]', 0)"
            ))
            .exec(&mut conn)
            .await
            .expect("endpoint");
        }
        for &(table, statements) in leas_db::schema::ddl::V25_FK_REBUILDS {
            downgrade_table(&mut conn, table, statements).await;
        }
        // Valid children and orphans, in the v24 shape.
        for sql in [
            "INSERT INTO profile_stats (protocol_id, endpoint_id, last_seen_at, created_at, \
             updated_at, version, stab_mask, stab_len, traffic_today_up, traffic_today_down, \
             traffic_total_up, traffic_total_down) VALUES \
             (1001, 1, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0), \
             (1001, 999, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0)",
            "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES \
             (1, x'0401020304'), (999, x'0405060708')",
            "INSERT INTO endpoint_groups (endpoint_id, group_id, last_seen_at) VALUES \
             (1, 'g1', 0), (999, 'g1', 0)",
            "INSERT INTO link_state (protocol_id, endpoint_id, state, purged, domain) VALUES \
             (1001, 1, 0, 0, 0), (1001, 999, 0, 0, 0)",
            "PRAGMA user_version = 24",
        ] {
            toasty::sql::statement(sql)
                .exec(&mut conn)
                .await
                .expect("v24 fixture");
        }
        assert_eq!(
            count(&mut conn, "SELECT COUNT(*) FROM profile_stats").await,
            2
        );
    }

    let db = Database::open(&path).await.expect("migrating open");
    let mut conn = db.connection().await.expect("conn");

    let rows = toasty::sql::query("PRAGMA user_version")
        .exec(&mut conn)
        .await
        .expect("version");
    assert_eq!(first_i64(&rows), Some(25), "the cursor reaches v25");
    for table in ["profile_stats", "endpoint_ip", "endpoint_groups"] {
        assert!(
            has_endpoint_fk(&mut conn, table).await,
            "{table} must reference endpoints(id) after the migration"
        );
    }
    assert_schema_objects(&mut conn).await;

    for sql in [
        "SELECT COUNT(*) FROM profile_stats WHERE endpoint_id = 1",
        "SELECT COUNT(*) FROM endpoint_ip WHERE endpoint_id = 1",
        "SELECT COUNT(*) FROM endpoint_groups WHERE endpoint_id = 1",
        "SELECT COUNT(*) FROM link_state WHERE endpoint_id = 1",
    ] {
        assert_eq!(
            count(&mut conn, sql).await,
            1,
            "a valid child survives: {sql}"
        );
    }
    for sql in [
        "SELECT COUNT(*) FROM profile_stats WHERE endpoint_id = 999",
        "SELECT COUNT(*) FROM endpoint_ip WHERE endpoint_id = 999",
        "SELECT COUNT(*) FROM endpoint_groups WHERE endpoint_id = 999",
        "SELECT COUNT(*) FROM link_state WHERE endpoint_id = 999",
    ] {
        assert_eq!(count(&mut conn, sql).await, 0, "the orphan is swept: {sql}");
    }

    // And the rebuilt table refuses a new orphan.
    let err = toasty::sql::statement(
        "INSERT INTO endpoint_groups (endpoint_id, group_id, last_seen_at) VALUES (999, 'g2', 0)",
    )
    .exec(&mut conn)
    .await
    .expect_err("an orphan membership must be refused");
    assert!(err.to_string().contains("FOREIGN KEY"), "{err}");
}
