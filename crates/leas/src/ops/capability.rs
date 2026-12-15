//! The binary's one native-capability pass.
//!
//! `leas-db` cannot see `leas-native`'s support table, so it stores only the
//! verdict columns. This module is the only writer: after open and after an
//! import, it evaluates every loaded protocol and persists the changed rows.

use leas_db::Database;
use leas_db::models::ProtocolId;

use leas_native::capability;
use leas_proto::proto_spec::{ProtocolConfig, ProtocolKind};

/// The stored `(testability, reason_code)` verdict for one row.
///
/// The verdict is a pure function of `(kind, config)`, so the write seam that
/// builds the row (`state::protocol_from_parsed`) stores the final answer and
/// no post-import pass has to decode every config again (issue 095). The boot
/// pass still uses this exact function for a `SUPPORT_REVISION` sweep.
pub(crate) fn verdict(kind: ProtocolKind, config: &ProtocolConfig) -> (u8, Option<u16>) {
    capability::support_reason(kind, config).map_or((0u8, None), |reason| {
        (1u8, Some(reason_code(kind, reason.as_ref())))
    })
}

/// Marker used in `app_meta` for a completed full capability sweep of a
/// `leas_native::capability::SUPPORT_REVISION`. New imports classify at write
/// time (`state::protocol_from_parsed`), so a bounded number of older rows
/// need only this one revision-gated sweep.
const SWEEP_MARKER: &str = "capability_sweep_revision";

/// True when `db` has not completed a full sweep for `revision`.
pub async fn capability_sweep_needed(
    db: &Database,
    revision: i64,
) -> Result<bool, leas_db::DatabaseError> {
    Ok(db.meta_get(SWEEP_MARKER).await?.as_deref() != Some(&revision.to_string()))
}

/// Run the full capability sweep only when the stored marker is behind
/// `revision`, then stamp it. A failed sweep leaves the marker absent/stale so
/// the next boot retries.
pub async fn refresh_native_testability_if_needed(
    db: &Database,
    revision: i64,
) -> Result<usize, leas_db::DatabaseError> {
    if !capability_sweep_needed(db, revision).await? {
        return Ok(0);
    }
    let changed = refresh_native_testability(db).await?;
    db.meta_set(SWEEP_MARKER, &revision.to_string()).await?;
    Ok(changed)
}

/// Re-evaluate native testability and refresh the affected links' states.
///
/// Returns the number of persisted rows whose verdict changed. A protocol whose
/// config is unloaded is skipped: guessing `Unknown` into a persisted column
/// would erase a real verdict.
pub async fn refresh_native_testability(db: &Database) -> Result<usize, leas_db::DatabaseError> {
    let protocols = db.protocols_for_capability().await?;
    let mut updates: Vec<(ProtocolId, u8, Option<u16>)> = Vec::new();
    for protocol in protocols {
        if protocol.config.is_unloaded() {
            continue;
        }
        let config = &protocol.config.get().0;
        let (kind, reason) = verdict(protocol.proto_kind, config);
        let stored_reason = protocol
            .reason_code
            .and_then(|value| u16::try_from(value).ok());
        if protocol.testability != i64::from(kind) || stored_reason != reason {
            updates.push((protocol.id, kind, reason));
        }
    }
    let changed = updates.len();
    if changed > 0 {
        db.set_protocol_testability(&updates).await?;
    }
    Ok(changed)
}

/// A stable refusal code. Coarse by protocol family on purpose: the code is a
/// persisted append-only id, not the user-facing detail string. Rewording a
/// `support_reason` value must not change it, and T15's removal of the text
/// marker must not lose the class.
fn reason_code(kind: ProtocolKind, reason: &str) -> u16 {
    if reason == capability::KIND_UNSUPPORTED_REASON {
        return 1;
    }
    if reason == "protocol kind and config type do not match" {
        return 2;
    }
    match kind {
        ProtocolKind::Vless => 10,
        ProtocolKind::Vmess => 11,
        ProtocolKind::Trojan => 12,
        ProtocolKind::Hysteria2 => 13,
        ProtocolKind::AnyTls => 14,
        ProtocolKind::Tuic => 15,
        ProtocolKind::WireGuard => 16,
        ProtocolKind::Shadowsocks | ProtocolKind::Shadowsocks2022 => 17,
        _ => 99,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sweep_marker_skips_same_revision_and_reruns_on_bump() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path().join("cap.db")).await.expect("db");
        assert!(
            capability_sweep_needed(&db, 7).await.expect("needed"),
            "a missing marker needs the sweep"
        );
        assert_eq!(
            refresh_native_testability_if_needed(&db, 7)
                .await
                .expect("sweep"),
            0,
            "empty db has nothing to change"
        );
        assert!(
            !capability_sweep_needed(&db, 7).await.expect("needed"),
            "the marker gates the same revision"
        );
        assert!(
            capability_sweep_needed(&db, 8).await.expect("needed"),
            "a revision bump reruns the sweep"
        );
    }
}
