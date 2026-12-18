//! Marker-guarded identity re-key (`IDENTITY_VERSION` 6).
//!
//! Two identities move in one transaction: every stored protocol uid (the core
//! choice/format version left it), and every stored `endpoints.id` (the
//! endpoint hash became a specified FNV-1a, issue 043).
//!
//! This is a DATA step, not a schema step: `SCHEMA_VERSION` and the migration
//! cursor stay put, and `app_meta.identity_version` gates the work.
//!
//! The rebuild is required, not a convenience: a new uid can equal another
//! row's OLD uid (a permutation), so an in-place primary-key update would
//! collide. `protocols` and `profile_stats` are rebuilt into fresh tables and
//! atomically renamed; only provably duplicate identities (same recomputed
//! uid) merge, using the same link-collision evidence law as `merge.rs`.

use toasty_core::driver::operation::{TransactionMode, TypedValue};
use toasty_core::schema::db;
use toasty_core::stmt::Value;

use crate::Result;
use crate::error::DatabaseError;
use crate::models_toasty::{AppMeta, ProtocolId};
use leas_proto::proto_spec::IDENTITY_VERSION;

const MARKER: &str = "identity_version";

/// Marker for the one-time VLESS `encryption` normalisation (spec D15 = A).
const ENCRYPTION_MARKER: &str = "vless_encryption_normalized";

/// Rewrite the stored VLESS `encryption` values the parser would now restore
/// (`auto`, `none` + a glued suffix) to *absent*, then re-key the identities
/// they touch. A marker-guarded DATA step: no DDL, no cursor bump.
///
/// Invalid values (e.g. `aes-128-gcm`) are left in place — `capability`
/// refuses them by name and they are never dialed (spec D9).
pub(super) async fn normalize_encryption_once(conn: &mut toasty::Connection) -> Result<()> {
    if marker_value(conn, ENCRYPTION_MARKER).await? >= 1 {
        return Ok(());
    }
    let mut tx = conn
        .transaction_builder()
        .mode(TransactionMode::Immediate)
        .begin()
        .await?;
    match normalize_encryption_in(&mut tx).await {
        Ok(()) => {
            tx.commit().await?;
            tracing::info!(target: "leas_db",
                "protocols: normalised stored VLESS encryption values");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Stamp a freshly created database (no rows to normalise).
pub(super) async fn stamp_encryption_normalized(conn: &mut toasty::Connection) -> Result<()> {
    if marker_value(conn, ENCRYPTION_MARKER).await? >= 1 {
        return Ok(());
    }
    stamp_marker(conn, ENCRYPTION_MARKER, 1).await
}

async fn normalize_encryption_in(tx: &mut impl toasty::Executor) -> Result<()> {
    let mut changed = false;
    for (id, _kind, config) in read_protocols(tx).await? {
        let leas_proto::proto_spec::ProtocolConfig::Vless(mut vless) = config else {
            continue;
        };
        let Some(value) = vless.encryption.as_deref() else {
            continue;
        };
        let Ok(normalized) = leas_proto::proto_spec::normalize_vless_encryption(value) else {
            // Invalid rows stay: the capability backstop names them and
            // refuses the dial (D9).
            continue;
        };
        if normalized.as_ref().is_some_and(|v| v.as_str() == value) {
            continue;
        }
        vless.encryption = normalized;
        changed = true;
        crate::models_toasty::Protocol::filter_by_id(ProtocolId::new(id))
            .update()
            .config(crate::codec::Bin(
                leas_proto::proto_spec::ProtocolConfig::Vless(vless),
            ))
            .exec(&mut *tx)
            .await?;
    }
    if changed {
        rebuild_identities(tx).await?;
    }
    stamp_marker(tx, ENCRYPTION_MARKER, 1).await
}

/// Marker for the one-time VLESS `flow` normalisation (repeated `-udp443`).
const FLOW_MARKER: &str = "vless_flow_normalized";

/// Rewrite stored VLESS `flow` values the parser now canonicalises — the
/// `vision` prefix with repeated `-udp443` suffixes collapses to the single
/// suffix, and the `none`/empty alias becomes absent — then re-key the
/// identities they touch. A marker-guarded DATA step: no DDL, no cursor bump.
///
/// Runs BEFORE both purge steps (`schema::migrate` is called before
/// `Database::open`'s purges): a doubled suffix must be repaired, not retired,
/// and mihomo serves exactly that shape by truncating it to 16 bytes.
///
/// Values the normaliser does not recognise (`xtls-rprx-direct`, `-visi`) are
/// left in place — `capability` and `is_deprecated_shape` judge them.
pub(super) async fn normalize_flow_once(conn: &mut toasty::Connection) -> Result<()> {
    if marker_value(conn, FLOW_MARKER).await? >= 1 {
        return Ok(());
    }
    let mut tx = conn
        .transaction_builder()
        .mode(TransactionMode::Immediate)
        .begin()
        .await?;
    match normalize_flow_in(&mut tx).await {
        Ok(()) => {
            tx.commit().await?;
            tracing::info!(target: "leas_db",
                "protocols: normalised stored VLESS flow values");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Stamp a freshly created database (no rows to normalise).
pub(super) async fn stamp_flow_normalized(conn: &mut toasty::Connection) -> Result<()> {
    if marker_value(conn, FLOW_MARKER).await? >= 1 {
        return Ok(());
    }
    stamp_marker(conn, FLOW_MARKER, 1).await
}

async fn normalize_flow_in(tx: &mut impl toasty::Executor) -> Result<()> {
    let mut changed = false;
    for (id, _kind, config) in read_protocols(tx).await? {
        let leas_proto::proto_spec::ProtocolConfig::Vless(mut vless) = config else {
            continue;
        };
        let Some(value) = vless.flow.as_deref() else {
            continue;
        };
        // One normaliser for the parser and this step: a rule spelled twice is
        // the defect this whole spec exists to remove.
        let normalized = leas_proto::proto_spec::normalize_vless_flow(value);
        if normalized.as_deref() == Some(value) {
            continue;
        }
        vless.flow = normalized;
        changed = true;
        crate::models_toasty::Protocol::filter_by_id(ProtocolId::new(id))
            .update()
            .config(crate::codec::Bin(
                leas_proto::proto_spec::ProtocolConfig::Vless(vless),
            ))
            .exec(&mut *tx)
            .await?;
    }
    if changed {
        rebuild_identities(tx).await?;
    }
    stamp_marker(tx, FLOW_MARKER, 1).await
}

/// Marker for the Hysteria2 certificate-pin storage change.
const HYSTERIA2_PIN_MARKER: &str = "hysteria2_pin_binary";

/// Rewrite stored Hysteria2 pins into the normalized binary form and remove
/// the old `security.tls.pin_sha256` mirror, then re-key the identities they
/// touch. A marker-guarded DATA step: no DDL, no cursor bump.
///
/// A malformed legacy pin stays as text and keeps `config_invalid`; only a
/// valid 32-byte certificate hash becomes binary. The pin is part of the
/// Hysteria2 identity, so the same pass rebuilds `protocols`/links.
pub(super) async fn normalize_hysteria2_pin_once(conn: &mut toasty::Connection) -> Result<()> {
    if marker_value(conn, HYSTERIA2_PIN_MARKER).await? >= 1 {
        return Ok(());
    }
    let mut tx = conn
        .transaction_builder()
        .mode(TransactionMode::Immediate)
        .begin()
        .await?;
    match normalize_hysteria2_pin_in(&mut tx).await {
        Ok(()) => {
            tx.commit().await?;
            tracing::info!(target: "leas_db",
                "protocols: normalized stored Hysteria2 certificate pins");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Stamp a freshly created database (no rows to normalize).
pub(super) async fn stamp_hysteria2_pin_normalized(conn: &mut toasty::Connection) -> Result<()> {
    if marker_value(conn, HYSTERIA2_PIN_MARKER).await? >= 1 {
        return Ok(());
    }
    stamp_marker(conn, HYSTERIA2_PIN_MARKER, 1).await
}

async fn normalize_hysteria2_pin_in(tx: &mut impl toasty::Executor) -> Result<()> {
    let mut changed = false;
    let mut needs_rekey = false;
    // Only Hysteria2 rows can carry this pin. Scanning all protocols here
    // decoded a 108k-row feed once just to find 22 configs.
    let rows =
        toasty::sql::query("SELECT id, config FROM protocols WHERE proto_kind = 'hysteria2'")
            .exec(tx)
            .await?;
    for row in &rows {
        let toasty_core::stmt::Value::Record(fields) = row else {
            continue;
        };
        let (Some(toasty_core::stmt::Value::I64(id)), Some(config)) =
            (fields.first(), fields.get(1))
        else {
            continue;
        };
        let Ok(leas_proto::proto_spec::ProtocolConfig::Hysteria2(mut hysteria)) =
            crate::codec::decode_value::<leas_proto::proto_spec::ProtocolConfig>(config)
        else {
            continue;
        };
        let legacy = hysteria.pin_sha256.take();
        let mirror = if let Some(leas_proto::proto_spec::TlsConfig::Tls(opts)) =
            hysteria.security.tls.as_mut()
        {
            opts.pin_sha256.take()
        } else {
            None
        };
        // A row may carry only the old security mirror. Move that value too;
        // clearing it without a cert pin would silently unpin the row.
        let source = legacy.or(mirror);
        if let Some(source) = source.as_ref() {
            let cert = leas_proto::proto_spec::canonical::CertSha256Pin::parse(source.as_str());
            // Hex text keeps the old identity tag/value exactly; a legacy
            // 32-byte SPKI (base64) or a non-canonical spelling changes it.
            needs_rekey |= source.as_bytes().is_some() || cert.as_str() != source.as_str();
            hysteria.cert_pin_sha256 = Some(cert);
        }
        let row_changed = source.is_some() || hysteria.cert_pin_sha256.is_some();
        if !row_changed {
            continue;
        }
        changed = true;
        crate::models_toasty::Protocol::filter_by_id(ProtocolId::new(*id))
            .update()
            .config(crate::codec::Bin(
                leas_proto::proto_spec::ProtocolConfig::Hysteria2(hysteria),
            ))
            .exec(&mut *tx)
            .await?;
    }
    if changed && needs_rekey {
        rebuild_identities(tx).await?;
    }
    stamp_marker(tx, HYSTERIA2_PIN_MARKER, 1).await
}

/// Re-key once, stamped in the same transaction. A no-op when the marker
/// already equals [`IDENTITY_VERSION`].
pub(super) async fn rekey_once(conn: &mut toasty::Connection) -> Result<()> {
    if marker(conn).await? >= i64::from(IDENTITY_VERSION) {
        return Ok(());
    }
    let mut tx = conn
        .transaction_builder()
        .mode(TransactionMode::Immediate)
        .begin()
        .await?;
    let result = rekey_in(&mut tx).await;
    match result {
        Ok(()) => {
            tx.commit().await?;
            tracing::info!(target: "leas_db",
                "protocols: re-keyed the identity (IDENTITY_VERSION {IDENTITY_VERSION})");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Stamp a fresh database (no protocols to re-key).
pub(super) async fn stamp(conn: &mut toasty::Connection) -> Result<()> {
    if marker(conn).await? >= i64::from(IDENTITY_VERSION) {
        return Ok(());
    }
    toasty::sql::query(format!(
        "INSERT INTO app_meta (key, value) VALUES ('{MARKER}', '{IDENTITY_VERSION}') \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value"
    ))
    .exec(conn)
    .await?;
    Ok(())
}

async fn marker(conn: &mut impl toasty::Executor) -> Result<i64> {
    marker_value(conn, MARKER).await
}

pub(crate) async fn marker_value(conn: &mut impl toasty::Executor, key: &str) -> Result<i64> {
    let Some(row) = AppMeta::filter_by_key(key.to_owned())
        .first()
        .exec(conn)
        .await?
    else {
        return Ok(0);
    };
    Ok(row.value.parse().unwrap_or(0))
}

async fn rebuild_identities(tx: &mut impl toasty::Executor) -> Result<()> {
    // Stage only the computed mapping on disk; configs are read and re-encoded
    // one bounded page at a time instead of holding all decoded configs and a
    // second encoded copy in memory.
    toasty::sql::query("DROP TABLE IF EXISTS protocol_identity_map")
        .exec(&mut *tx)
        .await?;
    toasty::sql::query(
        "CREATE TABLE protocol_identity_map (old_id INTEGER PRIMARY KEY, \
         new_id INTEGER NOT NULL, sig INTEGER NOT NULL, config BLOB NOT NULL)",
    )
    .exec(&mut *tx)
    .await?;

    let mut last_id = i64::MIN;
    loop {
        let page = read_protocols_page(tx, last_id, 200).await?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        let mut sink = crate::bulk::BulkSink::new(&IDENTITY_MAP_SPEC);
        for (old, kind, config) in &page {
            let parsed = leas_proto::proto_spec::ParsedProto {
                endpoints: Vec::new(),
                protocol: leas_proto::proto_spec::ProtocolEssentials {
                    proto_kind: *kind,
                    config: config.clone(),
                },
            };
            let encoded = crate::codec::encode(config)
                .map_err(|e| DatabaseError::Generic(format!("rekey: config codec: {e}")))?;
            sink.push(
                &mut *tx,
                vec![
                    TypedValue {
                        value: Value::I64(*old),
                        ty: db::Type::Integer(8),
                    },
                    TypedValue {
                        value: Value::I64(parsed.uid()),
                        ty: db::Type::Integer(8),
                    },
                    TypedValue {
                        value: Value::I64(parsed.sig()),
                        ty: db::Type::Integer(8),
                    },
                    TypedValue {
                        value: Value::Bytes(encoded.to_vec()),
                        ty: db::Type::Blob,
                    },
                ],
            )
            .await?;
        }
        sink.finish(&mut *tx).await?;
        last_id = page.last().expect("non-empty page").0;
        if page_len < 200 {
            break;
        }
    }

    // Collision groups: identical recomputed identity, different old rows.
    let rows = toasty::sql::query(
        "SELECT old_id, new_id FROM protocol_identity_map ORDER BY new_id, old_id",
    )
    .exec(&mut *tx)
    .await?;
    let mut losers: Vec<(i64, i64)> = Vec::new();
    let mut current: Option<(i64, i64)> = None;
    for row in &rows {
        let Value::Record(fields) = row else { continue };
        let (Some(Value::I64(old)), Some(Value::I64(new))) = (fields.first(), fields.get(1)) else {
            continue;
        };
        match current {
            Some((group, survivor)) if group == *new => {
                if *old != survivor {
                    losers.push((*old, survivor));
                }
            }
            _ => current = Some((*new, *old)),
        }
    }
    if !losers.is_empty() {
        merge_collisions(tx, &losers).await?;
        for chunk in losers.chunks(400) {
            let list = chunk
                .iter()
                .map(|(loser, _)| loser.to_string())
                .collect::<Vec<_>>()
                .join(",");
            toasty::sql::statement(format!(
                "DELETE FROM protocol_identity_map WHERE old_id IN ({list})"
            ))
            .exec(&mut *tx)
            .await?;
        }
    }

    rebuild_protocols(tx).await?;
    rebuild_profile_stats(tx).await?;

    // `endpoints.manual_protocol_override` points at a protocol id; re-point
    // losers before their rows disappear, then move winners to their new ids.
    for (loser, survivor) in &losers {
        toasty::sql::statement(format!(
            "UPDATE endpoints SET manual_protocol_override = {survivor} \
             WHERE manual_protocol_override = {loser}"
        ))
        .exec(&mut *tx)
        .await?;
    }
    toasty::sql::statement(
        "UPDATE endpoints SET manual_protocol_override = \
         (SELECT m.new_id FROM protocol_identity_map m \
          WHERE m.old_id = endpoints.manual_protocol_override) \
         WHERE manual_protocol_override IN (SELECT old_id FROM protocol_identity_map)",
    )
    .exec(&mut *tx)
    .await?;
    toasty::sql::query("DROP TABLE IF EXISTS protocol_identity_map")
        .exec(&mut *tx)
        .await?;

    // Rank rows and link states cache protocol ids; drop both caches so the
    // post-open rebuild derives them from the re-keyed links. The
    // `profile_stats` table rebuild also dropped its delete trigger.
    for sql in [
        "DELETE FROM endpoint_rank",
        "DELETE FROM endpoint_state",
        "DELETE FROM endpoint_rank_scope",
        "DELETE FROM rank_weight_meta",
        "DELETE FROM link_state",
        "DROP TRIGGER IF EXISTS link_state_profile_delete",
    ] {
        let _ = toasty::sql::query(sql).exec(&mut *tx).await;
    }
    toasty::sql::query(crate::schema::ddl::LINK_STATE_DELETE_TRIGGER)
        .exec(&mut *tx)
        .await?;
    Ok(())
}

async fn rekey_in(tx: &mut impl toasty::Executor) -> Result<()> {
    rekey_endpoints(tx).await?;
    rebuild_identities(tx).await?;
    stamp_marker(tx, MARKER, i64::from(IDENTITY_VERSION)).await
}

/// One-time `endpoints.id` re-key to the specified hash (issue 043).
///
/// The id is derived from `(canonical_name, port)`. The canonical name is the
/// stored `sub_domain.domain` for a DNS host, or the IP literal recovered from
/// `endpoint_ip` for an IP host (`endpoints` has no host column; the address
/// row is the literal's only home). An exotic/undefined host has neither, so
/// its name is the empty string — the same value `Endpoint::derive_name`
/// produces.
///
/// # Shape
///
/// The new id cannot be written in place: it can equal another row's OLD id
/// (the hash change is a permutation), and child rows reference the parent by
/// id with `ON DELETE CASCADE`. Each moved row is therefore inserted under its
/// new id FIRST, its children are re-pointed while BOTH parent ids exist (no
/// foreign-key window), and only then is the old row deleted.
///
/// # Duplicate derived ids
///
/// Two rows whose stored spellings differed (`2001:DB8::1` vs `2001:db8::1`)
/// can now derive ONE identity. They are ABSORBED, not re-keyed into a
/// collision: the lowest old id wins, the loser's children move onto it (PK
/// duplicates collapse), the loser row is deleted, and the normal re-key
/// proceeds from the winner. Aborting would make `Database::open` fail forever
/// on a feed that was merely spelled inconsistently.
///
/// The derived tables are cleared, never re-pointed (mirroring
/// [`rebuild_identities`]): `endpoint_rank`/`endpoint_state`/
/// `endpoint_rank_scope`/`link_state`/`rank_weight_meta` are caches the
/// post-open rebuild derives from the re-keyed rows. Leaving old-id rows behind
/// would make the rank joins go cold and let the orphan sweeps delete live
/// summaries.
async fn rekey_endpoints(tx: &mut impl toasty::Executor) -> Result<()> {
    let rows = toasty::sql::query(
        "SELECT e.id, e.domain, e.sub_domain, e.port, \
         (SELECT min(ip.ip_key) FROM endpoint_ip ip WHERE ip.endpoint_id = e.id) \
         FROM endpoints e",
    )
    .exec(&mut *tx)
    .await?;
    let mut identities: Vec<(i64, i64)> = Vec::new();
    for row in &rows {
        let Value::Record(record) = row else { continue };
        let field = |i: usize| record.fields.get(i);
        let (Some(Value::I64(id)), Some(Value::String(domain))) = (field(0), field(1)) else {
            continue;
        };
        let sub_domain = match field(2) {
            Some(Value::String(value)) => value.as_str(),
            _ => "",
        };
        let Some(Value::I64(port)) = field(3) else {
            continue;
        };
        let port = u16::try_from(*port).map_err(|_| {
            DatabaseError::Generic(format!("endpoint re-key: endpoint {id} has port {port}"))
        })?;
        let min_key = match field(4) {
            Some(Value::Bytes(bytes)) => Some(bytes.as_slice()),
            _ => None,
        };
        let name = if domain.is_empty() {
            min_key
                .and_then(crate::endpoint_ip::ip_of)
                .map_or_else(String::new, |ip| ip.to_string())
        } else if sub_domain.is_empty() {
            domain.clone()
        } else {
            format!("{sub_domain}.{domain}")
        };
        let new_id = crate::hash::stable_hash(&name, port);
        identities.push((*id, new_id));
    }

    // Two stored rows can derive the SAME identity: the old hash used the host
    // spelling verbatim, so `2001:DB8::1` and `2001:db8::1` were distinct
    // endpoints and are now one server. Absorb the duplicates instead of
    // aborting the open (reviewer effect 2). The winner is the lowest old id
    // (the same "older row wins" rule `merge` uses); its children are merged by
    // their own law (`absorb_endpoint_children`): address/group SET union, and
    // a shared profile_stats key keeps the row with the LATER `last_seen_at`
    // (a tie keeps the winner's row). No child PK is ever written twice.
    let mut groups: std::collections::BTreeMap<i64, Vec<i64>> = std::collections::BTreeMap::new();
    for (old, new) in &identities {
        groups.entry(*new).or_default().push(*old);
    }
    let mut moves: Vec<(i64, i64)> = Vec::new();
    let mut absorbed_any = false;
    for (new_id, olds) in &groups {
        let winner = *olds.iter().min().expect("non-empty group");
        // Deterministic absorb order: the lowest old ids first.
        let mut losers: Vec<i64> = olds.iter().copied().filter(|&old| old != winner).collect();
        losers.sort_unstable();
        for loser in losers {
            absorb_endpoint_children(tx, winner, loser).await?;
            toasty::sql::query(format!("DELETE FROM endpoints WHERE id = {loser}"))
                .exec(&mut *tx)
                .await?;
            absorbed_any = true;
            tracing::info!(target: "leas_db",
                loser, winner, "endpoints: absorbed a duplicate identity");
        }
        if winner != *new_id {
            moves.push((winner, *new_id));
        }
    }
    // Clear the derived caches BEFORE deciding there is no work: an ABSORB-ONLY
    // migration (the survivor already carries its specified id) moved endpoint
    // rows without moving ids, yet old-id rank/state/link rows are now orphans.
    // Gated on real work: `rekey_once` is marker-skipped on a normal boot, but
    // clearing unconditionally here would still wipe every rank on the one
    // protocol-only migration pass that has no endpoint work (the protocol
    // rebuild clears them itself in that case).
    if absorbed_any || !moves.is_empty() {
        for sql in [
            "DELETE FROM endpoint_rank",
            "DELETE FROM endpoint_state",
            "DELETE FROM endpoint_rank_scope",
            "DELETE FROM rank_weight_meta",
            "DELETE FROM link_state",
        ] {
            toasty::sql::query(sql).exec(&mut *tx).await?;
        }
    }
    if moves.is_empty() {
        return Ok(());
    }

    toasty::sql::query(
        "CREATE TEMP TABLE IF NOT EXISTS endpoint_identity_map \
         (old_id INTEGER PRIMARY KEY, new_id INTEGER NOT NULL UNIQUE)",
    )
    .exec(&mut *tx)
    .await?;
    toasty::sql::query("DELETE FROM endpoint_identity_map")
        .exec(&mut *tx)
        .await?;
    for chunk in moves.chunks(400) {
        let values = chunk
            .iter()
            .map(|(old, new)| format!("({old},{new})"))
            .collect::<Vec<_>>()
            .join(",");
        toasty::sql::query(format!(
            "INSERT INTO endpoint_identity_map (old_id, new_id) VALUES {values}"
        ))
        .exec(&mut *tx)
        .await?;
    }
    // A new id that is still an EXISTING row's key (a hash collision across
    // identities) cannot be inserted without destroying that row. Refuse the
    // migration loudly instead of merging unrelated servers.
    let rows = toasty::sql::query(
        "SELECT COUNT(*) FROM endpoints e JOIN endpoint_identity_map m ON m.new_id = e.id",
    )
    .exec(&mut *tx)
    .await?;
    let collisions = rows
        .first()
        .and_then(|row| match row {
            Value::Record(record) => record.fields.first().cloned(),
            _ => None,
        })
        .and_then(|value| match value {
            Value::I64(n) => Some(n),
            _ => None,
        })
        .unwrap_or(0);
    if collisions > 0 {
        return Err(DatabaseError::Generic(format!(
            "endpoint re-key: {collisions} recomputed id(s) collide with an existing endpoint"
        )));
    }

    toasty::sql::query(
        "INSERT INTO endpoints \
         (id, domain, sub_domain, port, ports, last_source, \
          manual_protocol_override, resolved_at, created_at) \
         SELECT m.new_id, e.domain, e.sub_domain, e.port, e.ports, e.last_source, \
          e.manual_protocol_override, e.resolved_at, e.created_at \
         FROM endpoints e JOIN endpoint_identity_map m ON m.old_id = e.id",
    )
    .exec(&mut *tx)
    .await?;
    for child in ["endpoint_ip", "endpoint_groups", "profile_stats"] {
        toasty::sql::query(format!(
            "UPDATE {child} SET endpoint_id = \
             (SELECT m.new_id FROM endpoint_identity_map m WHERE m.old_id = {child}.endpoint_id) \
             WHERE endpoint_id IN (SELECT old_id FROM endpoint_identity_map)"
        ))
        .exec(&mut *tx)
        .await?;
    }
    toasty::sql::query(
        "DELETE FROM endpoints WHERE id IN (SELECT old_id FROM endpoint_identity_map)",
    )
    .exec(&mut *tx)
    .await?;
    toasty::sql::query("DROP TABLE endpoint_identity_map")
        .exec(&mut *tx)
        .await?;

    Ok(())
}

/// Merge one duplicate endpoint's children onto the survivor, WITHOUT ever
/// writing a colliding primary key.
///
/// The three endpoint children have composite PKs that both duplicates can
/// share (`(protocol_id, endpoint_id)`, `(endpoint_id, ip_key)`,
/// `(endpoint_id, group_id)`), so a plain "repoint the loser's rows" UPDATE
/// would hit `UNIQUE` and abort the migration — the very failure this
/// absorption exists to prevent. Each child therefore merges by its own law:
///
/// * `endpoint_ip` / `endpoint_groups`: a SET UNION. `INSERT OR IGNORE` keeps
///   the survivor's row when the key collides (a shared address or group is
///   one fact, not two).
/// * `profile_stats`: the row with the LATER `last_seen_at` wins; a tie keeps
///   the survivor endpoint's existing row (its old id is the lower one, so the
///   choice is stable). Both rows describe the same protocol config, so one
///   link is enough evidence; the losing row is dropped only when its clock is
///   not newer.
///
/// The loser's remaining rows are deleted afterwards, so the parent delete that
/// follows cannot cascade into anything still referenced.
async fn absorb_endpoint_children(
    tx: &mut impl toasty::Executor,
    winner: i64,
    loser: i64,
) -> Result<()> {
    // Endpoint-LEVEL state the loser may be the only carrier of. The winner's
    // non-NULL value wins (it is the older row); a NULL slot takes the loser's
    // so an override/resolution/membership stamp is not lost with the row.
    toasty::sql::query(format!(
        "UPDATE endpoints SET \
         manual_protocol_override = COALESCE(manual_protocol_override, \
           (SELECT manual_protocol_override FROM endpoints WHERE id = {loser})), \
         resolved_at = COALESCE(resolved_at, \
           (SELECT resolved_at FROM endpoints WHERE id = {loser})), \
         last_source = COALESCE(last_source, \
           (SELECT last_source FROM endpoints WHERE id = {loser})) \
         WHERE id = {winner}"
    ))
    .exec(&mut *tx)
    .await?;

    let list_of = |columns: &[String], value: &dyn Fn(&str) -> String| {
        columns
            .iter()
            .map(|column| value(column))
            .collect::<Vec<_>>()
            .join(", ")
    };
    for table in ["endpoint_ip", "endpoint_groups"] {
        let columns = columns(tx, table).await?;
        let list = list_of(&columns, &|column| format!("\"{column}\""));
        let select = list_of(&columns, &|column| {
            if column == "endpoint_id" {
                winner.to_string()
            } else {
                format!("\"{column}\"")
            }
        });
        toasty::sql::query(format!(
            "INSERT OR IGNORE INTO {table} ({list}) \
             SELECT {select} FROM {table} WHERE endpoint_id = {loser}"
        ))
        .exec(&mut *tx)
        .await?;
    }

    let columns = columns(tx, "profile_stats").await?;
    let list = list_of(&columns, &|column| format!("\"{column}\""));
    let select = list_of(&columns, &|column| {
        if column == "endpoint_id" {
            winner.to_string()
        } else {
            format!("\"{column}\"")
        }
    });
    // `protocol_id` / `endpoint_id` are the conflict target and stay put; the
    // rest is the deterministic "newer clock wins" replacement.
    let set = columns
        .iter()
        .filter(|column| *column != "protocol_id" && *column != "endpoint_id")
        .map(|column| format!("\"{column}\" = excluded.\"{column}\""))
        .collect::<Vec<_>>()
        .join(", ");
    toasty::sql::query(format!(
        "INSERT INTO profile_stats ({list}) SELECT {select} FROM profile_stats \
         WHERE endpoint_id = {loser} \
         ON CONFLICT(protocol_id, endpoint_id) DO UPDATE SET {set} \
         WHERE excluded.last_seen_at > profile_stats.last_seen_at"
    ))
    .exec(&mut *tx)
    .await?;

    for table in ["endpoint_ip", "endpoint_groups", "profile_stats"] {
        toasty::sql::query(format!("DELETE FROM {table} WHERE endpoint_id = {loser}"))
            .exec(&mut *tx)
            .await?;
    }
    Ok(())
}

/// Stamp an `app_meta` marker in the caller's transaction.
pub(crate) async fn stamp_marker(
    tx: &mut impl toasty::Executor,
    key: &str,
    value: i64,
) -> Result<()> {
    toasty::sql::query(format!(
        "INSERT INTO app_meta (key, value) VALUES ('{key}', '{value}') \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value"
    ))
    .exec(&mut *tx)
    .await?;
    Ok(())
}

/// Read one bounded page of protocol rows in ascending id order.
async fn read_protocols_page(
    tx: &mut impl toasty::Executor,
    after: i64,
    limit: usize,
) -> Result<
    Vec<(
        i64,
        leas_proto::proto_spec::ProtocolKind,
        leas_proto::proto_spec::ProtocolConfig,
    )>,
> {
    let rows = toasty::sql::query(format!(
        "SELECT id, proto_kind, config FROM protocols WHERE id > {after} ORDER BY id LIMIT {limit}"
    ))
    .exec(tx)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(id), Some(kind), Some(config)) =
            (i64_at(&row, 0), text_at(&row, 1), value_at(&row, 2))
        else {
            return Err(DatabaseError::Generic(
                "rekey: a protocols row has a NULL id/kind/config".into(),
            ));
        };
        let kind = serde_json::from_value(serde_json::Value::String(kind.clone()))
            .or_else(|_| serde_json::from_str(&kind))
            .map_err(|e| DatabaseError::Generic(format!("rekey: bad proto_kind: {e}")))?;
        let config: leas_proto::proto_spec::ProtocolConfig = crate::codec::decode_value(config)
            .map_err(|e| DatabaseError::Generic(format!("rekey: bad protocol config: {e}")))?;
        out.push((id, kind, config));
    }
    Ok(out)
}

/// Read `(id, kind, config)` from every protocol row.
async fn read_protocols(
    tx: &mut impl toasty::Executor,
) -> Result<
    Vec<(
        i64,
        leas_proto::proto_spec::ProtocolKind,
        leas_proto::proto_spec::ProtocolConfig,
    )>,
> {
    let rows = toasty::sql::query("SELECT id, proto_kind, config FROM protocols")
        .exec(tx)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(id), Some(kind), Some(config)) =
            (i64_at(&row, 0), text_at(&row, 1), value_at(&row, 2))
        else {
            return Err(DatabaseError::Generic(
                "rekey: a protocols row has a NULL id/kind/config".into(),
            ));
        };
        let kind = serde_json::from_value(serde_json::Value::String(kind.clone()))
            .or_else(|_| serde_json::from_str(&kind))
            .map_err(|e| DatabaseError::Generic(format!("rekey: bad proto_kind: {e}")))?;
        let config: leas_proto::proto_spec::ProtocolConfig = crate::codec::decode_value(config)
            .map_err(|e| DatabaseError::Generic(format!("rekey: bad protocol config: {e}")))?;
        out.push((id, kind, config));
    }
    Ok(out)
}

/// Merge a loser identity's stats into its survivor's, using the merge law:
/// measured beats untested, then the lower `RankLink::key`. The survivor keeps
/// its traffic counters and `purge_reason`.
async fn merge_collisions(tx: &mut impl toasty::Executor, losers: &[(i64, i64)]) -> Result<()> {
    let survivor_ids: Vec<ProtocolId> = losers
        .iter()
        .map(|&(_, survivor)| ProtocolId::new(survivor))
        .collect();
    let weights = crate::endpoint_rank::protocol_weights_for(&mut *tx, &survivor_ids).await?;
    for &(loser, survivor) in losers {
        let loser_links: Vec<crate::models_toasty::ProfileStats> =
            crate::models_toasty::ProfileStats::filter(toasty::stmt::in_list(
                crate::models_toasty::ProfileStats::fields().protocol_id(),
                vec![ProtocolId::new(loser)],
            ))
            .exec(&mut *tx)
            .await?;
        for link in loser_links {
            let survivor_link: Option<crate::models_toasty::ProfileStats> =
                crate::models_toasty::ProfileStats::filter_by_protocol_id_and_endpoint_id(
                    ProtocolId::new(survivor),
                    link.endpoint_id,
                )
                .first()
                .exec(&mut *tx)
                .await?;
            if let Some(kept) = survivor_link {
                let weight = weights
                    .get(&ProtocolId::new(survivor))
                    .copied()
                    .unwrap_or(crate::weight::ZERO_WEIGHT);
                let loser_key = crate::endpoint_rank::RankLink::new(&link, weight).key(false);
                let kept_key = crate::endpoint_rank::RankLink::new(&kept, weight).key(false);
                if loser_key < kept_key {
                    overwrite_measured_fields(&mut *tx, survivor, link.endpoint_id.get(), &link)
                        .await?;
                }
            } else {
                crate::upsert_links_bulk(&mut *tx, std::slice::from_ref(&link)).await?;
                toasty::sql::statement(format!(
                    "UPDATE profile_stats SET protocol_id = {survivor} \
                     WHERE protocol_id = {loser} AND endpoint_id = {}",
                    link.endpoint_id.get()
                ))
                .exec(&mut *tx)
                .await?;
            }
        }
        toasty::sql::statement(format!(
            "DELETE FROM profile_stats WHERE protocol_id = {loser}"
        ))
        .exec(&mut *tx)
        .await?;
        toasty::sql::statement(format!("DELETE FROM protocols WHERE id = {loser}"))
            .exec(&mut *tx)
            .await?;
    }
    Ok(())
}

/// Copy the loser's measured columns onto the survivor's row; traffic and
/// `purge_reason` are deliberately untouched (merge law).
async fn overwrite_measured_fields(
    tx: &mut impl toasty::Executor,
    survivor: i64,
    endpoint: i64,
    loser: &crate::models_toasty::ProfileStats,
) -> Result<()> {
    let latency_real = loser
        .latency
        .real_delay
        .map_or_else(|| "NULL".to_owned(), |v| v.to_string());
    let latency_fast = loser
        .latency
        .fast_delay
        .map_or_else(|| "NULL".to_owned(), |v| v.to_string());
    let speed = loser
        .speed_bps
        .map_or_else(|| "NULL".to_owned(), |v| v.to_string());
    let (error, kind, text) = loser.error.as_ref().map_or_else(
        || ("NULL".to_owned(), "NULL".to_owned(), "NULL".to_owned()),
        |e| {
            (
                "1".to_owned(),
                crate::database::sql_lit(crate::database::error_kind_str(e.kind)),
                crate::database::sql_lit(&e.text),
            )
        },
    );
    toasty::sql::statement(format!(
        "UPDATE profile_stats SET latency_real_delay = {latency_real}, \
         latency_fast_delay = {latency_fast}, speed_bps = {speed}, \
         error = {error}, error_kind = {kind}, error_text = {text}, \
         stab_mask = {}, stab_len = {}, last_seen_at = MAX(last_seen_at, {}) \
         WHERE protocol_id = {survivor} AND endpoint_id = {endpoint}",
        loser.stab_mask, loser.stab_len, loser.last_seen_at,
    ))
    .exec(tx)
    .await?;
    Ok(())
}

/// Prepared mapping table for the one-pass rekey.
const IDENTITY_MAP_SPEC: crate::bulk::BulkSpec = crate::bulk::BulkSpec {
    prefix: "/*leas:prepared*/ INSERT INTO protocol_identity_map (old_id, new_id, sig, config) VALUES ",
    suffix: "",
    cols: 4,
    width: 1000,
};

/// Rebuild `protocols` into a fresh table with the recomputed ids/sigs.
async fn rebuild_protocols(tx: &mut impl toasty::Executor) -> Result<()> {
    let ddl = table_ddl(tx, "protocols", "protocols_identity_new").await?;
    let indexes = index_ddl(tx, "protocols").await?;
    toasty::sql::query("DROP TABLE IF EXISTS protocols_identity_new")
        .exec(&mut *tx)
        .await?;
    toasty::sql::query(ddl).exec(&mut *tx).await?;
    let columns = columns(tx, "protocols").await?;
    let column_list = columns
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let select = columns
        .iter()
        .map(|c| match c.as_str() {
            "id" => "COALESCE(m.new_id, p.id)".to_owned(),
            "sig" => "COALESCE(m.sig, p.sig)".to_owned(),
            "config" => "COALESCE(m.config, p.config)".to_owned(),
            _ => format!("p.\"{c}\""),
        })
        .collect::<Vec<_>>()
        .join(", ");
    toasty::sql::statement(format!(
        "INSERT INTO protocols_identity_new ({column_list}) \
         SELECT {select} FROM protocols p \
         LEFT JOIN protocol_identity_map m ON m.old_id = p.id"
    ))
    .exec(&mut *tx)
    .await?;

    toasty::sql::query("DROP TABLE protocols")
        .exec(&mut *tx)
        .await?;
    toasty::sql::query("ALTER TABLE protocols_identity_new RENAME TO protocols")
        .exec(&mut *tx)
        .await?;
    for sql in indexes {
        toasty::sql::query(sql).exec(&mut *tx).await?;
    }
    Ok(())
}

/// Rebuild `profile_stats` into a fresh table with the recomputed protocol ids.
async fn rebuild_profile_stats(tx: &mut impl toasty::Executor) -> Result<()> {
    let ddl = table_ddl(tx, "profile_stats", "profile_stats_identity_new").await?;
    let indexes = index_ddl(tx, "profile_stats").await?;
    toasty::sql::query("DROP TABLE IF EXISTS profile_stats_identity_new")
        .exec(&mut *tx)
        .await?;
    toasty::sql::query(ddl).exec(&mut *tx).await?;
    let columns = columns(tx, "profile_stats").await?;
    let column_list = columns
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let select = columns
        .iter()
        .map(|c| {
            if c == "protocol_id" {
                "COALESCE(m.new_id, ps.protocol_id)".to_owned()
            } else {
                format!("ps.\"{c}\"")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    toasty::sql::statement(format!(
        "INSERT INTO profile_stats_identity_new ({column_list}) \
         SELECT {select} FROM profile_stats ps \
         LEFT JOIN protocol_identity_map m ON m.old_id = ps.protocol_id"
    ))
    .exec(&mut *tx)
    .await?;
    toasty::sql::query("DROP TABLE profile_stats")
        .exec(&mut *tx)
        .await?;
    toasty::sql::query("ALTER TABLE profile_stats_identity_new RENAME TO profile_stats")
        .exec(&mut *tx)
        .await?;
    for sql in indexes {
        toasty::sql::query(sql).exec(&mut *tx).await?;
    }
    Ok(())
}

async fn table_ddl(tx: &mut impl toasty::Executor, table: &str, new_table: &str) -> Result<String> {
    let rows = toasty::sql::query(format!(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = '{table}'"
    ))
    .exec(tx)
    .await?;
    let Some(sql) = rows.first().and_then(|r| text_at(r, 0)) else {
        return Err(DatabaseError::Generic(format!(
            "rekey: missing table {table}"
        )));
    };
    Ok(sql.replacen(table, new_table, 1))
}

async fn index_ddl(tx: &mut impl toasty::Executor, table: &str) -> Result<Vec<String>> {
    let rows = toasty::sql::query(format!(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = '{table}' \
         AND sql IS NOT NULL"
    ))
    .exec(tx)
    .await?;
    Ok(rows.iter().filter_map(|r| text_at(r, 0)).collect())
}

fn value_at(row: &Value, idx: usize) -> Option<&Value> {
    match row {
        Value::Record(record) => record.fields.get(idx),
        _ => None,
    }
}

fn text_at(row: &Value, idx: usize) -> Option<String> {
    match row {
        Value::Record(record) => match record.fields.get(idx) {
            Some(Value::String(s)) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn i64_at(row: &Value, idx: usize) -> Option<i64> {
    match row {
        Value::Record(record) => match record.fields.get(idx) {
            Some(Value::I64(n)) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

async fn columns(tx: &mut impl toasty::Executor, table: &str) -> Result<Vec<String>> {
    let rows = toasty::sql::query(format!("PRAGMA table_info({table})"))
        .exec(tx)
        .await?;
    Ok(rows.iter().filter_map(|r| text_at(r, 1)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;
    use crate::models_toasty::{
        Endpoint, EndpointId, HostType, Latency, ProfileStats, Protocol, ProtocolId, Security,
        TrafficStats, Transport,
    };
    use leas_proto::proto_spec::{
        ParsedProto, PlaceholderConfig, ProtocolConfig, ProtocolEssentials, ProtocolKind,
        SecurityType, TransportType,
    };
    use toasty::Deferred;

    /// The endpoint fixture's identity under the specified hash (issue 043).
    fn ip_endpoint_id() -> EndpointId {
        EndpointId::new(crate::hash::stable_hash("1.1.1.1", 443))
    }

    fn new_id(config: ProtocolConfig) -> (i64, i64) {
        let parsed = ParsedProto {
            endpoints: Vec::new(),
            protocol: ProtocolEssentials {
                proto_kind: ProtocolKind::Redirect,
                config,
            },
        };
        (parsed.uid(), parsed.sig())
    }

    fn protocol(id: i64, sig: i64, body: &[u8]) -> Protocol {
        Protocol {
            testability: 2,
            reason_code: None,
            id: ProtocolId::new(id),
            sig,
            proto_kind: ProtocolKind::Redirect,
            transport: Transport {
                r#type: TransportType::Tcp,
            },
            security: Security {
                r#type: SecurityType::None,
                sni: None,
                fp: None,
                insecure: None,
            },
            config: Deferred::from(crate::codec::Bin(ProtocolConfig::Redirect(
                PlaceholderConfig::new("redirect".to_string(), body.to_vec()),
            ))),
            created_at: 0,
            links: Deferred::default(),
        }
    }

    fn link(pid: i64, eid: i64, latency: Latency, up: i64) -> ProfileStats {
        ProfileStats {
            protocol_id: ProtocolId::new(pid),
            endpoint_id: EndpointId::new(eid),
            last_used_at: None,
            last_seen_at: 1,
            latency,
            speed_bps: None,
            error: None,
            purge_reason: None,
            stab_mask: 0,
            stab_len: 0,
            traffic: TrafficStats {
                today_up: up,
                today_down: 0,
                total_up: up,
                total_down: 0,
            },
            created_at: 0,
            updated_at: 0,
            version: 1,
            protocol: Deferred::default(),
            endpoint: Deferred::default(),
        }
    }

    #[tokio::test]
    async fn legacy_json_config_is_canonicalized_and_reencoded_by_the_v5_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("legacy-json.db");
        let legacy = serde_json::json!({
            "schema": "Vless",
            "uuid": "B831381D-6324-4D53-AD4F-8CDA48B30811",
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "sni": "example.com",
                "pbk": "cHVibGljLWtleS0zMi1ieXRlcy1iYXNlNjR1cmw",
                "sid": "AB00"
            }
        });
        let legacy = serde_json::to_string(&legacy).expect("json");

        {
            let db = Database::open(&path).await.expect("open");
            let mut conn = db.connection().await.expect("connection");
            toasty::sql::statement(format!(
                "INSERT INTO protocols (id, sig, proto_kind, transport_type, security_type, config, created_at, testability, reason_code) \
                 VALUES (42, 42, {}, {}, 'reality', {}, 0, 2, NULL)",
                crate::database::sql_lit(ProtocolKind::Vless.as_db_label()),
                crate::database::sql_lit(TransportType::Tcp.as_db_label()),
                crate::database::sql_lit(&legacy)
            ))
            .exec(&mut conn)
            .await
            .expect("legacy row");
            toasty::sql::query("UPDATE app_meta SET value = '4' WHERE key = 'identity_version'")
                .exec(&mut conn)
                .await
                .expect("stamp v4");
        }

        let db = Database::open(&path).await.expect("migrating open");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("SELECT typeof(config), config FROM protocols")
            .exec(&mut conn)
            .await
            .expect("read migrated row");
        assert_eq!(rows.len(), 1, "the legacy row survives");
        let row = &rows[0];
        assert_eq!(text_at(row, 0).as_deref(), Some("blob"));
        let config =
            crate::codec::decode_value::<ProtocolConfig>(value_at(row, 1).expect("config"))
                .expect("binary config decodes");
        let ProtocolConfig::Vless(vless) = config else {
            panic!("expected vless");
        };
        assert_eq!(
            vless.security.pbk(),
            Some("cHVibGljLWtleS0zMi1ieXRlcy1iYXNlNjR1cmw")
        );
        assert_eq!(vless.security.sid(), Some("ab"), "sid canonicalized");
        let marker = marker_value(&mut conn, MARKER).await.expect("marker");
        assert_eq!(marker, i64::from(IDENTITY_VERSION));
    }

    #[tokio::test]
    async fn identity_rekey_merges_duplicates_and_handles_a_permutation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rekey.db");

        // Two DISTINCT configs, used to build a permutation: each row is
        // stored under the OTHER's new id.
        let cfg_a =
            ProtocolConfig::Redirect(PlaceholderConfig::new("redirect".into(), b"a".to_vec()));
        let cfg_b =
            ProtocolConfig::Redirect(PlaceholderConfig::new("redirect".into(), b"b".to_vec()));
        let cfg_c =
            ProtocolConfig::Redirect(PlaceholderConfig::new("redirect".into(), b"c".to_vec()));
        let (new_a, sig_a) = new_id(cfg_a.clone());
        let (new_b, sig_b) = new_id(cfg_b.clone());
        let (new_c, sig_c) = new_id(cfg_c.clone());

        {
            let db = Database::open(&path).await.expect("open");
            let mut conn = db.connection().await.expect("connection");
            toasty::create!(Endpoint {
                created_at: 0,
                id: ip_endpoint_id(),
                domain: Endpoint::derive_domain("1.1.1.1", HostType::Ipv4).0,
                sub_domain: Endpoint::derive_domain("1.1.1.1", HostType::Ipv4).1,
                port: 443,
                ports: Vec::<u16>::new(),
                manual_protocol_override: Some(ProtocolId::new(5002)),
                resolved_at: None,
            })
            .exec(&mut conn)
            .await
            .expect("endpoint");
            toasty::sql::query(format!(
                "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES ({}, x'{}')",
                ip_endpoint_id().get(),
                crate::endpoint_ip::key_of("1.1.1.1".parse().expect("ip"))
                    .iter()
                    .fold(String::new(), |mut acc, b| {
                        use std::fmt::Write as _;
                        let _ = write!(acc, "{b:02x}");
                        acc
                    },)
            ))
            .exec(&mut conn)
            .await
            .expect("endpoint literal");

            // Permutation pair: A stored as new_b, B stored as new_a.
            crate::upsert_protocols_bulk(
                &mut conn,
                &[
                    protocol(new_b, sig_b, b"a"),
                    protocol(new_a, sig_a, b"b"),
                    // Duplicate identity group: the same config twice.
                    protocol(5001, sig_c, b"c"),
                    protocol(5002, sig_c, b"c"),
                ],
            )
            .await
            .expect("protocols");

            // Duplicate group stats: survivor (5001) untested traffic 1;
            // loser (5002) measured 42 ms traffic 9.
            crate::upsert_links_bulk(
                &mut conn,
                &[
                    link(5001, ip_endpoint_id().get(), Latency::fast(200), 1),
                    link(5002, ip_endpoint_id().get(), Latency::real(42), 9),
                ],
            )
            .await
            .expect("links");

            toasty::sql::query("DELETE FROM app_meta WHERE key = 'identity_version'")
                .exec(&mut conn)
                .await
                .expect("clear marker");
        }

        let db = Database::open(&path).await.expect("reopen");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("SELECT id FROM protocols ORDER BY id")
            .exec(&mut conn)
            .await
            .expect("ids");
        let mut ids: Vec<i64> = rows.iter().filter_map(|r| i64_at(r, 0)).collect();
        ids.sort_unstable();
        let mut want = vec![new_a, new_b, new_c];
        want.sort_unstable();
        assert_eq!(ids, want, "permutation swap + duplicate collapse");

        let merged = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(new_c),
            ip_endpoint_id(),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("merged link")
        .expect("survivor row");
        assert_eq!(
            merged.latency.real_delay,
            Some(42),
            "measured evidence wins"
        );
        assert_eq!(merged.traffic.total_up, 1, "survivor keeps its counters");

        let endpoint = Endpoint::filter_by_id(ip_endpoint_id())
            .first()
            .exec(&mut conn)
            .await
            .expect("endpoint read")
            .expect("endpoint");
        assert_eq!(
            endpoint.manual_protocol_override,
            Some(ProtocolId::new(new_c)),
            "override re-pointed to the survivor's new id"
        );
        drop(conn);
        drop(db);

        // Re-opening is a marker no-op: the ids do not move again.
        let db = Database::open(&path).await.expect("second reopen");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("SELECT id FROM protocols ORDER BY id")
            .exec(&mut conn)
            .await
            .expect("ids");
        let again: Vec<i64> = rows.iter().filter_map(|r| i64_at(r, 0)).collect();
        assert_eq!(again, ids);
    }

    #[tokio::test]
    async fn identity_rekey_pages_more_than_two_hundred_protocols() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rekey-pages.db");
        let mut expected = Vec::new();
        {
            let db = Database::open(&path).await.expect("open");
            let mut conn = db.connection().await.expect("connection");
            let mut protocols = Vec::new();
            for i in 1..=205i64 {
                let config = ProtocolConfig::Redirect(PlaceholderConfig::new(
                    "redirect".to_string(),
                    i.to_be_bytes().to_vec(),
                ));
                let (new, ..) = new_id(config);
                expected.push(new);
                protocols.push(protocol(i, i, &i.to_be_bytes()));
            }
            let mut tx = conn.transaction().await.expect("tx");
            crate::upsert_protocols_bulk(&mut tx, &protocols)
                .await
                .expect("protocols");
            tx.commit().await.expect("commit");
            toasty::sql::query("DELETE FROM app_meta WHERE key = 'identity_version'")
                .exec(&mut conn)
                .await
                .expect("clear marker");
        }
        let db = Database::open(&path).await.expect("reopen");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("SELECT id FROM protocols ORDER BY id")
            .exec(&mut conn)
            .await
            .expect("ids");
        let mut got: Vec<i64> = rows.iter().filter_map(|r| i64_at(r, 0)).collect();
        got.sort_unstable();
        expected.sort_unstable();
        assert_eq!(got, expected, "all pages re-key exactly once");
    }

    fn vless_config(uuid: &str, encryption: Option<&str>) -> ProtocolConfig {
        let mut value = serde_json::json!({
            "schema": "Vless",
            "uuid": uuid,
            "transport": { "type": "tcp" },
        });
        if let Some(encryption) = encryption {
            value["encryption"] = serde_json::json!(encryption);
        }
        serde_json::from_value(value).expect("vless config")
    }

    fn vless_row(id: i64, sig: i64, config: ProtocolConfig) -> Protocol {
        Protocol {
            testability: 2,
            reason_code: None,
            id: ProtocolId::new(id),
            sig,
            proto_kind: ProtocolKind::Vless,
            transport: Transport {
                r#type: TransportType::Tcp,
            },
            security: Security {
                r#type: SecurityType::None,
                sni: None,
                fp: None,
                insecure: None,
            },
            config: Deferred::from(crate::codec::Bin(config)),
            created_at: 0,
            links: Deferred::default(),
        }
    }

    fn vless_id(config: &ProtocolConfig) -> (i64, i64) {
        let parsed = ParsedProto {
            endpoints: Vec::new(),
            protocol: ProtocolEssentials {
                proto_kind: ProtocolKind::Vless,
                config: config.clone(),
            },
        };
        (parsed.uid(), parsed.sig())
    }

    /// D15 = A: stored `auto`/`none=<junk>` rows are rewritten to absent,
    /// re-keyed, and merged with an already-canonical duplicate; a second open
    /// is a marker no-op.
    #[tokio::test]
    async fn encryption_normalization_rewrites_rekeys_and_merges() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("encryption.db");

        let auto = vless_config("11111111-1111-4111-8111-111111111111", Some("auto"));
        let glued = vless_config(
            "22222222-2222-4222-8222-222222222222",
            Some("none=/@Telegram-|-@x"),
        );
        let canonical = vless_config("33333333-3333-4333-8333-333333333333", None);
        let auto_normalized = vless_config("11111111-1111-4111-8111-111111111111", None);
        let (auto_uid, auto_sig) = vless_id(&auto_normalized);
        let (glued_uid, _) = vless_id(&vless_config("22222222-2222-4222-8222-222222222222", None));
        let (canonical_uid, _) = vless_id(&canonical);

        {
            let db = Database::open(&path).await.expect("open");
            let mut conn = db.connection().await.expect("connection");
            // Force the DATA step on the next open: a fresh database is
            // stamped with nothing to do.
            toasty::sql::query("DELETE FROM app_meta WHERE key = 'vless_encryption_normalized'")
                .exec(&mut conn)
                .await
                .expect("clear marker");
            // v25 foreign key: the links below need endpoint 1 and their
            // protocols.
            toasty::create!(Endpoint {
                created_at: 0,
                id: ip_endpoint_id(),
                domain: Endpoint::derive_domain("1.1.1.1", HostType::Ipv4).0,
                sub_domain: Endpoint::derive_domain("1.1.1.1", HostType::Ipv4).1,
                port: 443,
                ports: Vec::<u16>::new(),
            })
            .exec(&mut conn)
            .await
            .expect("endpoint");
            toasty::sql::query(format!(
                "INSERT INTO endpoint_ip (endpoint_id, ip_key) VALUES ({}, x'{}')",
                ip_endpoint_id().get(),
                crate::endpoint_ip::key_of("1.1.1.1".parse().expect("ip"))
                    .iter()
                    .fold(String::new(), |mut acc, b| {
                        use std::fmt::Write as _;
                        let _ = write!(acc, "{b:02x}");
                        acc
                    },)
            ))
            .exec(&mut conn)
            .await
            .expect("endpoint literal");
            crate::upsert_protocols_bulk(
                &mut conn,
                &[
                    vless_row(100, 1, auto),
                    vless_row(101, 2, glued),
                    vless_row(102, 3, canonical),
                    // Already canonical, at the uid the rewrite produces:
                    // the merge path must collapse it with row 100.
                    vless_row(auto_uid, auto_sig, auto_normalized),
                ],
            )
            .await
            .expect("protocols");
            crate::upsert_links_bulk(
                &mut conn,
                &[
                    link(100, ip_endpoint_id().get(), Latency::fast(200), 1),
                    link(auto_uid, ip_endpoint_id().get(), Latency::real(42), 9),
                ],
            )
            .await
            .expect("links");
        }

        let db = Database::open(&path).await.expect("reopen");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("SELECT id, config FROM protocols")
            .exec(&mut conn)
            .await
            .expect("protocols");
        let mut got: Vec<(i64, ProtocolConfig)> = rows
            .iter()
            .map(|row| {
                (
                    i64_at(row, 0).expect("id"),
                    crate::codec::decode_value(value_at(row, 1).expect("config"))
                        .expect("config codec"),
                )
            })
            .collect();
        got.sort_by_key(|(id, _)| *id);

        let mut want = vec![auto_uid, glued_uid, canonical_uid];
        want.sort_unstable();
        assert_eq!(
            got.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            want,
            "all three rows are re-keyed to their normalised identity"
        );
        for (_, config) in &got {
            let ProtocolConfig::Vless(vless) = config else {
                panic!("expected a vless config");
            };
            assert_eq!(vless.encryption, None, "restored to absent");
        }

        let merged = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(auto_uid),
            ip_endpoint_id(),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("merged link")
        .expect("survivor row");
        assert_eq!(
            merged.latency.real_delay,
            Some(42),
            "measured evidence wins the merge"
        );
        drop(conn);
        drop(db);

        // Marker no-op: a second open changes nothing.
        let db = Database::open(&path).await.expect("second reopen");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("SELECT id FROM protocols")
            .exec(&mut conn)
            .await
            .expect("ids");
        let mut again: Vec<i64> = rows.iter().filter_map(|r| i64_at(r, 0)).collect();
        again.sort_unstable();
        assert_eq!(again, want);
    }

    #[tokio::test]
    async fn legacy_hysteria_pin_moves_to_the_binary_cert_field() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hysteria-pin.db");
        let hex = "bf7bebeecc1878789d73090588553cc51b17fb3b64bcefb1a39f26426ac43281";
        let legacy: ProtocolConfig = serde_json::from_value(serde_json::json!({
            "schema": "Hysteria2",
            "auth": "pw",
            "pin_sha256": hex,
            "security": {
                "type": "tls",
                "sni": "example.com",
                "pin_sha256": hex
            }
        }))
        .expect("legacy config");
        {
            let db = Database::open(&path).await.expect("open");
            let mut conn = db.connection().await.expect("connection");
            toasty::create!(Protocol {
                testability: 2,
                reason_code: None,
                created_at: 0,
                id: ProtocolId::new(9001),
                sig: 9001,
                proto_kind: ProtocolKind::Hysteria2,
                transport: Transport {
                    r#type: TransportType::Quic
                },
                security: Security {
                    r#type: SecurityType::Tls,
                    sni: Some("example.com".to_owned()),
                    fp: None,
                    insecure: None,
                },
                config: Deferred::from(crate::codec::Bin(legacy)),
            })
            .exec(&mut conn)
            .await
            .expect("create protocol");
            let legacy_b64: ProtocolConfig = serde_json::from_value(serde_json::json!({
                "schema": "Hysteria2",
                "auth": "pw2",
                "pin_sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }))
            .expect("legacy base64 config");
            toasty::create!(Protocol {
                testability: 2,
                reason_code: None,
                created_at: 0,
                id: ProtocolId::new(9002),
                sig: 9002,
                proto_kind: ProtocolKind::Hysteria2,
                transport: Transport {
                    r#type: TransportType::Quic
                },
                security: Security {
                    r#type: SecurityType::Tls,
                    sni: Some("example.com".to_owned()),
                    fp: None,
                    insecure: None
                },
                config: Deferred::from(crate::codec::Bin(legacy_b64)),
            })
            .exec(&mut conn)
            .await
            .expect("create legacy base64 protocol");
            let mirror_only: ProtocolConfig = serde_json::from_value(serde_json::json!({
                "schema": "Hysteria2",
                "auth": "pw3",
                "security": {
                    "type": "tls",
                    "sni": "example.com",
                    "pin_sha256": hex
                }
            }))
            .expect("mirror-only config");
            toasty::create!(Protocol {
                testability: 2,
                reason_code: None,
                created_at: 0,
                id: ProtocolId::new(9003),
                sig: 9003,
                proto_kind: ProtocolKind::Hysteria2,
                transport: Transport {
                    r#type: TransportType::Quic
                },
                security: Security {
                    r#type: SecurityType::Tls,
                    sni: Some("example.com".to_owned()),
                    fp: None,
                    insecure: None
                },
                config: Deferred::from(crate::codec::Bin(mirror_only)),
            })
            .exec(&mut conn)
            .await
            .expect("create mirror-only protocol");
            toasty::sql::query("DELETE FROM app_meta WHERE key = 'hysteria2_pin_binary'")
                .exec(&mut conn)
                .await
                .expect("un-stamp pin migration");
        }
        let db = Database::open(&path).await.expect("migrating reopen");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("SELECT config, id FROM protocols")
            .exec(&mut conn)
            .await
            .expect("config");
        let configs: Vec<ProtocolConfig> = rows
            .iter()
            .filter_map(|row| {
                let toasty_core::stmt::Value::Record(f) = row else {
                    return None;
                };
                crate::codec::decode_value::<ProtocolConfig>(f.first()?).ok()
            })
            .collect();
        let mut valid = None;
        let mut invalid = None;
        let mut mirror_only = None;
        for config in configs {
            let ProtocolConfig::Hysteria2(cfg) = config else {
                continue;
            };
            match cfg.auth.exposed() {
                "pw" => valid = Some(cfg),
                "pw2" => invalid = Some(cfg),
                "pw3" => mirror_only = Some(cfg),
                _ => {}
            }
        }
        let cfg = valid.expect("hex legacy config");
        assert!(cfg.pin_sha256.is_none(), "legacy field must be cleared");
        let pin = cfg.cert_pin_sha256.expect("normalized cert pin");
        assert_eq!(pin.as_bytes().expect("valid pin").len(), 32);
        assert!(
            matches!(cfg.security.tls, Some(leas_proto::proto_spec::TlsConfig::Tls(ref o)) if o.pin_sha256.is_none())
        );
        let bad = invalid.expect("base64 legacy config");
        assert!(bad.pin_sha256.is_none());
        assert!(
            bad.cert_pin_sha256
                .as_ref()
                .is_some_and(|p| p.as_bytes().is_none()),
            "legacy SPKI bytes must not become a valid cert pin"
        );
        assert!(leas_proto::proto_spec::is_undialable_shape(
            &ProtocolConfig::Hysteria2(bad)
        ));
        let mirror = mirror_only.expect("mirror-only config");
        assert!(mirror.pin_sha256.is_none());
        assert!(
            mirror
                .cert_pin_sha256
                .as_ref()
                .is_some_and(leas_proto::proto_spec::canonical::CertSha256Pin::is_valid)
        );
        assert!(
            matches!(mirror.security.tls, Some(leas_proto::proto_spec::TlsConfig::Tls(ref o)) if o.pin_sha256.is_none())
        );
    }
}
