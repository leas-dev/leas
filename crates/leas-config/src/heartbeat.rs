//! Heartbeat configuration: the liveness-check loop and its switch policy.
//!
//! Spec `docs/aegis/specs/2026-12-16-heartbeat-system-design.md` (D1-D19).
//! The section is inert by default: a config with no `heartbeat` key loads
//! `enabled = false`, and every other field takes the decisions' defaults, so
//! an untouched install changes only through the activation gate (which is
//! not configurable and lives in the connect path).

use serde::{Deserialize, Serialize};
use strum::{Display, EnumIter, EnumString};

/// Which exit-identity restriction a switch must satisfy.
///
/// Declaration order is the strength ladder: each level is looser than the one
/// before it. `SameContinent` uses the mmdb's continent code, which is a
/// COARSE level — Russia reports `EU`, so it is never a substitute for
/// `SameCountry`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Display,
    EnumIter,
    EnumString,
)]
#[serde(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum SwitchPolicy {
    /// The candidate's exit ASN must equal the baseline's.
    SameAsn,
    /// The candidate's exit country must equal the baseline's.
    #[default]
    SameCountry,
    /// The candidate's exit continent must equal the baseline's.
    SameContinent,
    /// No restriction.
    Unrestricted,
}

/// The `Select:` cell the Settings form renders, in declaration order.
///
/// It lives beside the enum so a new variant cannot be invisible to the form
/// without a failing test
/// ([`tests::the_select_cell_offers_every_variant`]).
pub const SELECT_CELL: &str = "Select:same-asn,same-country,same-continent,unrestricted";

impl SwitchPolicy {
    /// Whether the policy restricts at all.
    #[must_use]
    pub const fn is_restricted(self) -> bool {
        !matches!(self, Self::Unrestricted)
    }
}

/// The three default check targets: one trace, one empty-204, one ordinary
/// page. HTTPS on purpose (spec D2) — a TLS-intercepting block page surfaces
/// as a handshake error, which is the failure class the loop acts on.
fn default_check_urls() -> Vec<String> {
    vec![
        "https://www.cloudflare.com/cdn-cgi/trace".to_string(),
        "https://www.gstatic.com/generate_204".to_string(),
        "https://example.com/".to_string(),
    ]
}

const fn default_interval_secs() -> u64 {
    60
}

const fn default_check_timeout_secs() -> u64 {
    5
}

const fn default_attempt_cap() -> u32 {
    4
}

const fn default_round_k() -> usize {
    32
}

const fn default_backoff_cap_secs() -> u64 {
    600
}

const fn default_reserved_slots() -> u32 {
    4
}

/// The Heartbeat settings section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatConfig {
    /// Whether the loop runs at all. The activation gate is independent.
    #[serde(default)]
    pub enabled: bool,
    /// HTTPS targets polled through the live tunnel. All must fail before any
    /// action (spec D1, D2).
    #[serde(default = "default_check_urls")]
    pub check_urls: Vec<String>,
    /// Seconds between check rounds.
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Per-target budget for one check request.
    #[serde(default = "default_check_timeout_secs")]
    pub check_timeout_secs: u64,
    /// The exit-identity restriction a switch must satisfy.
    #[serde(default)]
    pub policy: SwitchPolicy,
    /// Candidates tried per switch attempt, one at a time.
    #[serde(default = "default_attempt_cap")]
    pub attempt_cap: u32,
    /// Candidates examined per recuperation round.
    #[serde(default = "default_round_k")]
    pub round_k: usize,
    /// Ceiling of the exponential backoff between recuperation rounds.
    #[serde(default = "default_backoff_cap_secs")]
    pub backoff_cap_secs: u64,
    /// Probe slots reserved for Heartbeat out of the batch's concurrency.
    #[serde(default = "default_reserved_slots")]
    pub reserved_slots: u32,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            check_urls: default_check_urls(),
            interval_secs: default_interval_secs(),
            check_timeout_secs: default_check_timeout_secs(),
            policy: SwitchPolicy::default(),
            attempt_cap: default_attempt_cap(),
            round_k: default_round_k(),
            backoff_cap_secs: default_backoff_cap_secs(),
            reserved_slots: default_reserved_slots(),
        }
    }
}

/// Whether a configured target is a usable check URL: an absolute HTTPS URL
/// with a host.
///
/// Plain HTTP is refused (spec D2): an ISP block page is a complete response,
/// so an HTTP target cannot separate "blocked" from "alive". A hostless
/// `https://` parses but can never be requested, so it is refused too.
#[must_use]
pub fn is_usable_check_url(url: &str) -> bool {
    url::Url::parse(url.trim())
        .is_ok_and(|parsed| parsed.scheme() == "https" && parsed.host_str().is_some())
}

impl HeartbeatConfig {
    /// The configured targets that can actually be requested.
    ///
    /// Invalid entries are skipped rather than aborting the loop: the settings
    /// form is free text, and one typo must not disable liveness checking.
    #[must_use]
    pub fn usable_check_urls(&self) -> Vec<&str> {
        self.check_urls
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|url| is_usable_check_url(url))
            .collect()
    }

    /// Clamp the free-text values to sane bounds; the loop reads this result,
    /// never the raw config.
    ///
    /// A section that lost every usable target falls back to the three
    /// defaults — the loop's "all targets failed" rule is meaningless with no
    /// targets at all.
    #[must_use]
    pub fn clamped(&self) -> Self {
        let mut out = self.clone();
        out.interval_secs = out.interval_secs.clamp(10, 3600);
        out.check_timeout_secs = out.check_timeout_secs.clamp(1, 60);
        out.attempt_cap = out.attempt_cap.clamp(1, 32);
        out.round_k = out.round_k.clamp(1, 256);
        out.backoff_cap_secs = out.backoff_cap_secs.clamp(60, 7200);
        out.reserved_slots = out.reserved_slots.clamp(1, 16);
        if out.usable_check_urls().is_empty() {
            out.check_urls = default_check_urls();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{HeartbeatConfig, SELECT_CELL, SwitchPolicy};
    use strum::IntoEnumIterator;

    /// The defaults are the interview's parameters (spec D19) and the spec
    /// §3.4 target list. A silent change here changes the detection budget,
    /// the network load, or which failure class is observable.
    #[test]
    fn defaults_are_the_interview_parameters() {
        let cfg = HeartbeatConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.interval_secs, 60);
        assert_eq!(cfg.check_timeout_secs, 5);
        assert_eq!(cfg.attempt_cap, 4);
        assert_eq!(cfg.round_k, 32);
        assert_eq!(cfg.backoff_cap_secs, 600);
        assert_eq!(cfg.reserved_slots, 4);
        assert_eq!(cfg.policy, SwitchPolicy::SameCountry);
        assert_eq!(
            cfg.check_urls,
            vec![
                "https://www.cloudflare.com/cdn-cgi/trace".to_string(),
                "https://www.gstatic.com/generate_204".to_string(),
                "https://example.com/".to_string(),
            ]
        );
    }

    /// One name across `Display`, `FromStr`, serde and the Settings cell: a
    /// drift makes a stored policy unreadable or a form value unparseable.
    #[test]
    fn one_policy_name_across_display_serde_and_the_cell() {
        for policy in SwitchPolicy::iter() {
            let name = policy.to_string();
            assert_eq!(
                serde_json::to_value(policy).unwrap().as_str(),
                Some(name.as_str()),
                "{policy:?}: serde and Display disagree"
            );
            assert_eq!(
                serde_json::from_value::<SwitchPolicy>(serde_json::json!(name)).ok(),
                Some(policy),
                "{policy:?}: serde does not parse back"
            );
            assert_eq!(name.parse::<SwitchPolicy>().ok(), Some(policy));
        }
        let cell: Vec<&str> = SELECT_CELL
            .strip_prefix("Select:")
            .expect("the cell must declare its options")
            .split(',')
            .collect();
        let names: Vec<String> = SwitchPolicy::iter().map(|p| p.to_string()).collect();
        assert_eq!(cell, names);
    }

    /// An unknown policy is a config error (fail closed); it must never
    /// silently become `unrestricted`.
    #[test]
    fn an_unknown_policy_is_rejected() {
        assert!("same-something".parse::<SwitchPolicy>().is_err());
        assert!(serde_json::from_value::<SwitchPolicy>(serde_json::json!("whatever")).is_err());
    }

    /// A config with no `heartbeat` key must load inert, with the defaults.
    /// A PARTIAL section must fill only the missing fields — a dropped
    /// `#[serde(default = …)]` on one field breaks exactly this case.
    #[test]
    fn a_partial_section_fills_only_the_missing_defaults() {
        let cfg: crate::AppConfig = serde_json::from_str("{}").expect("empty object");
        assert_eq!(cfg.heartbeat, HeartbeatConfig::default());
        assert!(!cfg.heartbeat.enabled);

        let cfg: crate::AppConfig =
            serde_json::from_str(r#"{"heartbeat":{"enabled":true}}"#).expect("partial section");
        assert!(cfg.heartbeat.enabled);
        assert_eq!(
            cfg.heartbeat.check_urls,
            HeartbeatConfig::default().check_urls
        );
        assert_eq!(cfg.heartbeat.interval_secs, 60);
        assert_eq!(cfg.heartbeat.policy, SwitchPolicy::SameCountry);
        assert_eq!(cfg.heartbeat.reserved_slots, 4);
    }

    /// A non-default section must survive a save/load cycle unchanged.
    #[test]
    fn a_non_default_section_round_trips() {
        let cfg = HeartbeatConfig {
            enabled: true,
            check_urls: vec!["https://check.example/".to_string()],
            interval_secs: 90,
            check_timeout_secs: 3,
            policy: SwitchPolicy::SameAsn,
            attempt_cap: 2,
            round_k: 8,
            backoff_cap_secs: 120,
            reserved_slots: 1,
        };
        let json = serde_json::to_string(&cfg).expect("serialize");
        assert_eq!(
            serde_json::from_str::<HeartbeatConfig>(&json).expect("parse"),
            cfg
        );
    }

    /// Free text in the URLs field: empty, hostless, plain-HTTP and non-HTTP
    /// entries are skipped; whitespace is trimmed. One bad row must not
    /// disable checking.
    #[test]
    fn unusable_check_urls_are_skipped_not_fatal() {
        let cfg = HeartbeatConfig {
            check_urls: vec![
                " https://a.example/ ".into(),
                String::new(),
                "ftp://b.example/".into(),
                "http://c.example/".into(),
                "https://".into(),
                "HTTPS://D.EXAMPLE/".into(),
            ],
            ..HeartbeatConfig::default()
        };
        assert_eq!(
            cfg.usable_check_urls(),
            vec!["https://a.example/", "HTTPS://D.EXAMPLE/"]
        );
    }

    /// A section whose targets are all unusable falls back to the defaults;
    /// otherwise the loop would have nothing to check and could never act.
    #[test]
    fn clamped_restores_targets_when_none_are_usable() {
        for urls in [Vec::new(), vec!["http://blocked.example/".to_string()]] {
            let cfg = HeartbeatConfig {
                check_urls: urls,
                ..HeartbeatConfig::default()
            }
            .clamped();
            assert_eq!(
                cfg.check_urls,
                HeartbeatConfig::default().check_urls,
                "an empty usable set must fall back to the defaults"
            );
        }
    }

    /// The clamp is the loop's only guard against a hand-edited 0-second
    /// interval (a busy loop) or an absurd attempt cap; both bounds matter.
    #[test]
    fn clamped_bounds_are_load_bearing() {
        let low = HeartbeatConfig {
            interval_secs: 0,
            check_timeout_secs: 0,
            attempt_cap: 0,
            round_k: 0,
            backoff_cap_secs: 0,
            reserved_slots: 0,
            ..HeartbeatConfig::default()
        }
        .clamped();
        assert_eq!(low.interval_secs, 10);
        assert_eq!(low.check_timeout_secs, 1);
        assert_eq!(low.attempt_cap, 1);
        assert_eq!(low.round_k, 1);
        assert_eq!(low.backoff_cap_secs, 60);
        assert_eq!(low.reserved_slots, 1);

        let high = HeartbeatConfig {
            interval_secs: u64::MAX,
            check_timeout_secs: u64::MAX,
            attempt_cap: u32::MAX,
            round_k: usize::MAX,
            backoff_cap_secs: u64::MAX,
            reserved_slots: u32::MAX,
            ..HeartbeatConfig::default()
        }
        .clamped();
        assert_eq!(high.interval_secs, 3600);
        assert_eq!(high.check_timeout_secs, 60);
        assert_eq!(high.attempt_cap, 32);
        assert_eq!(high.round_k, 256);
        assert_eq!(high.backoff_cap_secs, 7200);
        assert_eq!(high.reserved_slots, 16);

        // Clamping the defaults must be a no-op.
        assert_eq!(
            HeartbeatConfig::default().clamped(),
            HeartbeatConfig::default()
        );
    }
}
