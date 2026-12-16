pub mod app_config;

/// Re-exported from `leas-proto` (db-rewamp D2/D6): the split is the ONE
/// owner of a DNS name's `domain`/`sub_domain`, and `leas-db` needs it too
/// (the rank keys materialize the split), so it lives in the crate both depend on.
pub use leas_proto::domain;
pub mod base64_util;
pub mod duration_or_secs;
pub mod fast_perc;
pub mod forms;
pub mod geo_dataset;
pub mod geo_ruleset;
pub mod heartbeat;
pub mod import_export;
pub mod ip_provider;
pub mod npvt;
pub mod permissive_json;
pub mod subscription;

pub use app_config::{
    AppConfig, GuiConfig, InboundConfig, LogConfig, MuxConfig, ParsingSettings, PurgatoryConfig,
    SystemProxyConfig, TunConfig,
};
pub use duration_or_secs::{DurationOrSecs, format_duration, parse_duration};
pub use geo_dataset::GeoDataset;
pub use geo_ruleset::{GeoCountry, RulesetMode};
pub use heartbeat::{HeartbeatConfig, SwitchPolicy};
pub use import_export::{ValidationSettings, ValidationSummary, profile_user_id};
pub use ip_provider::IpProvider;
