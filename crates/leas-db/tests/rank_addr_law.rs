//! Issue 124 / T7.2: one `rank_addr` law, read back through all three
//! derivations.
//!
//! The three paths that persist the key used to disagree: the incremental
//! refresh stored an UNORDERED `LIMIT 1` address, the open-time heal stored
//! `min(ip_key)` even for a DNS host, and the typed law (which nobody called)
//! returned empty for a DNS host. The law is now one helper: DNS host → empty,
//! IP host → `min(ip_key)`.
//!
//! A DNS endpoint WITH a resolved address is the discriminating fixture: the
//! old incremental path stored its address, the old heal path did the same,
//! and only the typed path was right.

use leas_db::models::{Endpoint, EndpointId, EndpointRow, Latency, ProfileStats, TrafficStats};
use leas_db::profiles_query::{PageRequest, PageSort};
use leas_db::{Database, rank_of_row};
use toasty::Deferred;
use toasty_core::stmt::Value;

fn blob_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

fn ip_hex(ip: &str) -> String {
    blob_hex(&leas_db::endpoint_ip::key_of(ip.parse().expect("ip")))
}

async fn stored_addr(conn: &mut toasty::Connection, endpoint_id: i64) -> Vec<u8> {
    let rows = toasty::sql::query(format!(
        "SELECT rank_addr FROM endpoint_rank WHERE endpoint_id = {endpoint_id}"
    ))
    .exec(conn)
    .await
    .expect("rank addr");
    match rows.first() {
        Some(Value::Record(record)) => match record.fields.first() {
            Some(Value::Bytes(bytes)) => bytes.clone(),
            _ => panic!("rank_addr is a blob"),
        },
        _ => panic!("endpoint {endpoint_id} has a rank row"),
    }
}

async fn insert_endpoint(
    conn: &mut toasty::Connection,
    id: i64,
    domain: &str,
    sub: &str,
    port: u16,
    protocol: i64,
    now: i64,
) {
    toasty::sql::query(format!(
        "INSERT INTO endpoints (id, domain, sub_domain, port, ports, created_at) \
         VALUES ({id}, '{domain}', '{sub}', {port}, '[]', 0)"
    ))
    .exec(conn)
    .await
    .expect("endpoint");
    toasty::sql::query(format!(
        "INSERT INTO profile_stats (protocol_id, endpoint_id, last_seen_at, created_at, \
         updated_at, version, stab_mask, stab_len, traffic_today_up, traffic_today_down, \
         traffic_total_up, traffic_total_down) \
         VALUES ({protocol}, {id}, {now}, 0, 0, 1, 0, 0, 0, 0, 0, 0)"
    ))
    .exec(conn)
    .await
    .expect("link");
}

fn typed_row(id: i64, domain: &str, sub: &str, port: u16, addresses: &[&str]) -> EndpointRow {
    let endpoint_id = EndpointId::new(id);
    EndpointRow {
        endpoint: Endpoint {
            id: endpoint_id,
            domain: domain.to_owned(),
            sub_domain: sub.to_owned(),
            port,
            ports: Vec::new(),
            last_source: None,
            manual_protocol_override: None,
            resolved_at: None,
            created_at: 0,
            links: Deferred::default(),
            group_links: Deferred::default(),
        },
        links: vec![ProfileStats {
            protocol_id: leas_db::models::ProtocolId::new(1001),
            endpoint_id,
            last_used_at: None,
            last_seen_at: 1_700_000_000,
            latency: Latency::default(),
            speed_bps: None,
            error: None,
            purge_reason: None,
            stab_mask: 0,
            stab_len: 0,
            traffic: TrafficStats {
                today_up: 0,
                today_down: 0,
                total_up: 0,
                total_down: 0,
            },
            created_at: 0,
            updated_at: 0,
            version: 1,
            protocol: Deferred::default(),
            endpoint: Deferred::default(),
        }],
        protocols: std::collections::HashMap::new(),
        resolved_ips: addresses.iter().map(|ip| ip.parse().expect("ip")).collect(),
        selected_protocol: 0,
        expanded: false,
    }
}

#[tokio::test]
async fn incremental_heal_and_typed_derivations_agree_on_a_mixed_fixture() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rank-addr.db");
    let now = 1_700_000_000i64;
    {
        let db = Database::open(&path).await.expect("open");
        let mut conn = db.connection().await.expect("connection");
        // 101: a DNS host WITH an address (the disagreement case).
        // 102: an IP host with an address.
        insert_endpoint(&mut conn, 101, "example.com", "www", 443, 1001, now).await;
        insert_endpoint(&mut conn, 102, "", "", 8443, 1001, now).await;
        for (id, ip) in [(101i64, "198.51.100.9"), (102, "198.51.100.9")] {
            toasty::sql::query(format!(
                "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES ({id}, x'{}')",
                ip_hex(ip)
            ))
            .exec(&mut conn)
            .await
            .expect("address");
        }
        // The incremental path.
        db.repair_endpoint_ranks().await.expect("repair");
        assert_eq!(
            stored_addr(&mut conn, 101).await,
            Vec::<u8>::new(),
            "a DNS endpoint's rank_addr is empty even when it has addresses"
        );
        let ip_key = leas_db::endpoint_ip::key_of("198.51.100.9".parse().expect("ip"));
        assert_eq!(
            stored_addr(&mut conn, 102).await,
            ip_key,
            "an IP endpoint stores its address key"
        );
        drop(conn);
        drop(db);
    }

    // The open-time heal: a different code path, same law.
    {
        let db = Database::open(&path).await.expect("reopen heal");
        let mut conn = db.connection().await.expect("connection");
        toasty::sql::query("UPDATE rank_weight_meta SET weight_version = -1")
            .exec(&mut conn)
            .await
            .expect("force heal");
        drop(conn);
        drop(db);
        let db = Database::open(&path).await.expect("healing open");
        let mut conn = db.connection().await.expect("connection");
        assert_eq!(
            stored_addr(&mut conn, 101).await,
            Vec::<u8>::new(),
            "the heal path follows the same law for a DNS host"
        );
        let ip_key = leas_db::endpoint_ip::key_of("198.51.100.9".parse().expect("ip"));
        assert_eq!(
            stored_addr(&mut conn, 102).await,
            ip_key,
            "the heal path follows the same law for an IP host"
        );
    }

    // The typed derivation (the documented law that had no caller).
    let dns = rank_of_row(&typed_row(
        101,
        "example.com",
        "www",
        443,
        &["198.51.100.9"],
    ))
    .expect("typed dns rank");
    assert!(
        dns.rank.addr.is_empty(),
        "the typed law agrees: a DNS host has an empty address key"
    );
    let ip = rank_of_row(&typed_row(102, "", "", 8443, &["198.51.100.9"])).expect("typed ip rank");
    assert_eq!(
        ip.rank.addr,
        leas_db::endpoint_ip::key_of("198.51.100.9".parse().expect("ip")),
        "the typed law agrees: an IP host stores its address key"
    );
}

#[tokio::test]
async fn the_test_tiebreak_and_ip_search_read_the_pinned_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rank-order.db");
    let now = 1_700_000_000i64;
    let db = Database::open(&path).await.expect("open");
    let mut conn = db.connection().await.expect("connection");
    insert_endpoint(&mut conn, 101, "example.com", "www", 443, 1001, now).await;
    insert_endpoint(&mut conn, 102, "", "", 8443, 1001, now).await;
    insert_endpoint(&mut conn, 201, "", "", 9000, 1001, now).await;
    insert_endpoint(&mut conn, 202, "", "", 9000, 1001, now).await;
    for (id, ip) in [
        (101i64, "198.51.100.9"),
        (102, "198.51.100.9"),
        (201, "10.0.0.2"),
        (202, "10.0.0.1"),
    ] {
        toasty::sql::query(format!(
            "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES ({id}, x'{}')",
            ip_hex(ip)
        ))
        .exec(&mut conn)
        .await
        .expect("address");
    }
    db.repair_endpoint_ranks().await.expect("repair");

    let req = |search: Option<&str>| PageRequest {
        state: leas_linkstate::StateMask::ALL,
        domain: leas_db::models::LinkDomain::All,
        active_threshold: 0,
        search: search.map(str::to_owned),
        group_id: None,
        sort: PageSort::Test,
        ascending: true,
        offset: 0,
        limit: 10,
    };

    // The Test sort's `rank_addr` term: 10.0.0.1's endpoint precedes 10.0.0.2's.
    let ids: Vec<i64> = db
        .profiles_page(&req(None))
        .await
        .expect("page")
        .ids
        .iter()
        .map(|id| id.get())
        .collect();
    let first = ids.iter().position(|&id| id == 202).expect("202 listed");
    let second = ids.iter().position(|&id| id == 201).expect("201 listed");
    assert!(
        first < second,
        "the smaller address key sorts first (202 before 201): {ids:?}"
    );

    // The IP/CIDR search reads the same key: the IP endpoint matches its
    // literal; the DNS endpoint does NOT, because its key is empty by law.
    let ids: Vec<i64> = db
        .profiles_page(&req(Some("198.51.100.9")))
        .await
        .expect("ip search")
        .ids
        .iter()
        .map(|id| id.get())
        .collect();
    assert_eq!(
        ids,
        vec![102],
        "only the IP endpoint matches its own literal"
    );
}
