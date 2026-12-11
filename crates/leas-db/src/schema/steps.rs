//! The migration step list: the crate's FIRST real set of migration steps.
//!
//! Before this module, the cursor had exactly one behaviour per value: "the
//! schema is current" or "the file is not mine — wipe it". ADR 0012 D-C
//! decided the policy that a **supported older version applies the pending
//! steps** and only an **unknown** cursor wipes; this file is where those
//! steps live.
//!
//! # Why the statements are not idempotent
//!
//! `ensure_raw_ddl` re-runs *idempotent* `ADD COLUMN`s on every open and
//! tolerates exactly one error string ("duplicate column"). The steps here
//! include `RENAME COLUMN` and `DROP COLUMN`, which are **not** idempotent:
//! a second application fails with "no such column".
//!
//! That is safe **only because the cursor gates them**: a step is applied when
//! `cursor < step.version`, and the cursor advances **in the same transaction**
//! that applies the step. A database already at the step's version never
//! re-runs it. The steps must therefore NOT be folded into `ensure_raw_ddl` —
//! that path has no version to gate on and would re-run the RENAME on every
//! open.
//!
//! # The step kinds
//!
//! * [`StepKind::Sql`] — statements applied in place, in order. An additive or
//!   reshaping DDL/DML step: the data migrates by copy, so the table is not
//!   rebuilt.
//! * [`StepKind::Rebuild`] — reserved for an **identity re-key**, where the
//!   rows must be copied into a new table (ADR 0012 D-C: a re-key is a DATA
//!   step, not a schema bump). Unused so far; it exists so the first re-key
//!   does not have to invent the mechanism.

/// What a step does.
#[derive(Debug, Clone, Copy)]
pub enum StepKind {
    /// Statements applied in place, in order, inside the step's transaction.
    ///
    /// The statements are NOT idempotent — the cursor gates them.
    Sql(&'static [&'static str]),
    /// The v25 foreign-key rebuilds, applied by
    /// `schema::ensure_foreign_keys` on this step's transaction.
    ///
    /// A named kind rather than a statement list because the same guarded
    /// rebuild must also run on the fresh-`push_schema` path, where cursor 0
    /// skips the steps: one implementation, two gates (`PRAGMA
    /// foreign_key_list` and the cursor). The rebuild is a no-op when the
    /// constraint is already there, so a half-applied open heals.
    ForeignKeys,
    /// A table rebuild: the rows are copied into a new table and swapped in.
    /// Reserved for an identity re-key (ADR 0012 D-C).
    Rebuild,
}

/// One migration step: the version it produces and what it does.
#[derive(Debug, Clone, Copy)]
pub struct Step {
    /// The schema version the step produces. A cursor below it gets the step.
    pub version: i64,
    /// What the step does.
    pub kind: StepKind,
}

/// The migration steps, in version order.
///
/// Each entry's `version` is the version it produces, so the list is the
/// authority for "which versions exist" and the cursor's arm is the only
/// place that decides which of them to apply.
pub const STEPS: &[Step] = &[
    Step {
        version: 19,
        kind: StepKind::Sql(crate::schema::ddl::V19_LATENCY_RESHAPE),
    },
    Step {
        version: 20,
        kind: StepKind::Sql(crate::schema::ddl::V20_ROUTING_RULESET),
    },
    Step {
        version: 21,
        kind: StepKind::Sql(crate::schema::ddl::V21_CREDENTIAL_PURGE),
    },
    Step {
        version: 22,
        kind: StepKind::Sql(crate::schema::ddl::V22_STAGE_CAUSE),
    },
    Step {
        version: 23,
        kind: StepKind::Sql(crate::schema::ddl::V23_DNS_SOURCES),
    },
    Step {
        version: 24,
        kind: StepKind::Sql(crate::schema::ddl::V24_LINK_DOMAIN),
    },
    Step {
        version: 25,
        kind: StepKind::ForeignKeys,
    },
];

/// The steps a cursor at `cursor` must apply, in order.
///
/// `None` when the cursor is at or past the latest step (nothing to apply) or
/// when it names a version BELOW the first step — the pre-migration world
/// (versions 1..18 were unrelated schemas), which is not migratable.
#[must_use]
pub fn steps_after(cursor: i64) -> Option<&'static [Step]> {
    let first = STEPS[0].version;
    if cursor < first - 1 {
        // Below the first step's predecessor: an unknown, pre-migration
        // version. The caller reports it as incompatible.
        return None;
    }
    if cursor >= STEPS[STEPS.len() - 1].version {
        return None;
    }
    let mut i = 0;
    while i < STEPS.len() {
        if STEPS[i].version > cursor {
            break;
        }
        i += 1;
    }
    Some(&STEPS[i..])
}

/// The version a cursor at `cursor` REACHES after the pending steps are
/// applied: the last pending step's version, or `cursor` itself when no step
/// applies.
#[must_use]
pub fn version_after(cursor: i64) -> i64 {
    let mut version = cursor;
    for step in STEPS {
        if step.version > cursor {
            version = step.version;
        }
    }
    version
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_at_the_latest_has_no_steps() {
        assert!(steps_after(crate::schema::LATEST).is_none());
    }

    #[test]
    fn a_cursor_below_the_first_step_gets_it() {
        let steps = steps_after(18).expect("the v19..v25 steps");
        assert_eq!(steps.len(), 7);
        assert_eq!(steps[0].version, 19);
        assert_eq!(steps[1].version, 20);
        assert_eq!(steps[2].version, 21);
        assert_eq!(steps[3].version, 22);
        assert_eq!(steps[4].version, 23);
        assert_eq!(steps[5].version, 24);
        assert_eq!(steps[6].version, 25);
    }

    /// The migration this change depends on: a v20 database gets exactly the
    /// credential-purge rebuild, and nothing else.
    #[test]
    fn a_v20_cursor_gets_the_credential_purge_then_the_pair() {
        let steps = steps_after(20).expect("the v21..v25 steps");
        assert_eq!(steps.len(), 5);
        assert_eq!(steps[0].version, 21);
        assert_eq!(steps[1].version, 22);
        assert!(matches!(
            steps[0].kind,
            StepKind::Sql(statements)
                if statements.iter().any(|s| s.contains("credential_rejected"))
                    && statements.iter().any(|s| s.contains("INSERT INTO profile_stats_v21"))
        ));
    }

    /// A v19 database gets the ruleset ALTER first, then the purge rebuild.
    #[test]
    fn a_v19_cursor_gets_the_ruleset_and_purge_steps() {
        let steps = steps_after(19).expect("the v20..v25 steps");
        assert_eq!(steps.len(), 6);
        assert_eq!(steps[0].version, 20);
        assert_eq!(steps[1].version, 21);
        assert_eq!(steps[2].version, 22);
        assert!(matches!(
            steps[0].kind,
            StepKind::Sql(statements) if statements.iter().any(|s| s.contains("ruleset"))
        ));
    }

    #[test]
    fn a_pre_migration_cursor_is_not_migratable() {
        // 1..17 were unrelated pre-alpha schemas: not migratable, and the
        // cursor's arm reports them as incompatible (the wipe).
        assert!(steps_after(1).is_none());
        assert!(steps_after(17).is_none());
    }

    #[test]
    fn the_version_after_a_step_is_that_step() {
        assert_eq!(version_after(18), 25);
        assert_eq!(version_after(19), 25);
        assert_eq!(version_after(20), 25);
        assert_eq!(version_after(21), 25);
        assert_eq!(version_after(22), 25);
        assert_eq!(version_after(23), 25);
        assert_eq!(version_after(24), 25);
        assert_eq!(version_after(25), 25);
    }

    /// The pair's migration: a v21 database gets exactly the stage/cause
    /// rebuild — two nullable columns, the pair CHECK, and no other table.
    #[test]
    fn a_v21_cursor_gets_only_the_stage_cause_step() {
        let steps = steps_after(21).expect("the v22..v25 steps");
        assert_eq!(steps.len(), 4);
        assert_eq!(steps[0].version, 22);
        assert!(matches!(
            steps[0].kind,
            StepKind::Sql(statements)
                if statements.iter().any(|s| s.contains("\"error_stage\" TEXT"))
                    && statements.iter().any(|s| s.contains("error_stage\" IS NULL"))
                    && statements.iter().any(|s| s.contains("INSERT INTO profile_stats_v22"))
        ));
    }

    /// The DNS step: a v22 database gets exactly the three tables and the two
    /// nullable pool knobs — no rebuild of any existing table.
    #[test]
    fn a_v22_cursor_gets_only_the_dns_step() {
        let steps = steps_after(22).expect("the v23..v25 steps");
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].version, 23);
        assert!(matches!(
            steps[0].kind,
            StepKind::Sql(statements)
                if statements.iter().any(|s| s.contains("CREATE TABLE IF NOT EXISTS dns_sources"))
                    && statements.iter().any(|s| s.contains("CREATE TABLE IF NOT EXISTS dns_resolvers"))
                    && statements.iter().any(|s| s.contains("CREATE TABLE IF NOT EXISTS dns_source_resolvers"))
                    && !statements.iter().any(|s| s.contains("DROP TABLE"))
        ));
    }

    /// The foreign-key step: a v24 database gets exactly the v25 rebuild, and
    /// it is the NAMED kind (one implementation shared with the fresh path).
    #[test]
    fn a_v24_cursor_gets_only_the_foreign_key_step() {
        let steps = steps_after(24).expect("the v25 step");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].version, 25);
        assert!(matches!(steps[0].kind, StepKind::ForeignKeys));
    }
}
