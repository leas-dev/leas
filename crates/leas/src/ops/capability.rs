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
