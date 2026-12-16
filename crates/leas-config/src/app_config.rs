use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Kebab-case opaline slug used when a config carries no `theme_name` key.
pub const DEFAULT_THEME: &str = "dracula";

fn default_theme_name() -> String {
    DEFAULT_THEME.to_string()
}

impl Default for AppConfig {
    /// The derive cannot express "this one field has a non-empty default", and
    /// an empty slug is an error at load — so `Default` is written by hand.
    fn default() -> Self {
        Self {
            theme_name: DEFAULT_THEME.to_string(),
            ..serde_json::from_str("{}").expect("an empty object fills every default")
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub gui: GuiConfig,
    #[serde(default)]
    pub inbound: InboundConfig,
    #[serde(default)]
    pub tun: TunConfig,
    #[serde(default)]
    pub mux: MuxConfig,
    #[serde(default)]
    pub system_proxy: SystemProxyConfig,
    #[serde(default)]
    pub speed_test: SpeedTestConfig,
    #[serde(default)]
    pub logging: LogConfig,
    #[serde(default)]
    pub parsing: ParsingSettings,
    #[serde(default)]
    pub geo: GeoConfig,
    /// Kebab-case opaline slug. `Default` is the fallback for a config with no
    /// key and for tests that build an `AppConfig` directly; an unknown slug in
    /// a *file* is an error, not this.
    #[serde(default = "default_theme_name")]
    pub theme_name: String,
    #[serde(default)]
    pub purgatory: PurgatoryConfig,
    #[serde(default)]
    pub import: ImportConfig,
    #[serde(default)]
    pub filters: FilterConfig,
    /// Heartbeat liveness loop and switch policy. Inert by default.
    #[serde(default)]
    pub heartbeat: crate::HeartbeatConfig,
}

/// Ceilings on ONE subscription feed.
///
/// These were two function-local `const`s in `run_streaming_import`, invisible
/// and unchangeable: on 2026-10-01 a 90,688-profile feed hit the byte budget and
/// was cut off with the reason reachable only from the activity log.
/// `specs/2026-10-02-import-budget-design.md` owns this.
///
/// The DEFAULTS are the values that were hard-coded, so adding the section
/// changes no behaviour at all — that is the compatibility boundary the spec
/// requires. Raising the byte ceiling is a one-line edit below, and once
/// surfaced in Settings it is a runtime change, not a rebuild.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ImportConfig {
    /// Decoded-feed ceiling in bytes; `0` disables it.
    ///
    /// 256 MiB, NOT the 64 MiB that was hard-coded: that value truncated two
    /// real feeds by a few kilobytes (67,112,960 bytes on 2026-10-01, 67,114,816
    /// on 2026-11-16) because it sat just under what a large curated list
    /// decodes to. The ceiling is a wall-clock abuse guard, not a memory one —
    /// the streaming import holds one chunk plus the batcher queue, and the
    /// lab measures the same peak RSS (99 vs 111 MiB) for an 80 MiB and an
    /// 8 MiB feed carrying the same row count — so it is set above any feed
    /// that the link ceiling (200,000) admits at a real link density.
    #[serde(default = "default_max_feed_bytes")]
    pub max_feed_bytes: u64,
    /// Stored-link ceiling; `0` disables it. A runaway guard, not a real limit —
    /// 90,688 links fit comfortably.
    #[serde(default = "default_max_feed_links")]
    pub max_feed_links: usize,
}

const fn default_max_feed_bytes() -> u64 {
    256 * 1024 * 1024
}

const fn default_max_feed_links() -> usize {
    200_000
}

impl Default for ImportConfig {
    fn default() -> Self {
        Self {
            max_feed_bytes: default_max_feed_bytes(),
            max_feed_links: default_max_feed_links(),
        }
    }
}

/// The Purgatory windows: `ttl_days` is the Active/Purgatory bound a reload
/// computes from now, `retention_days` the cutoff the sweep reclaims at.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgatoryConfig {
    #[serde(default = "default_purgatory_ttl_days")]
    pub ttl_days: u64,
    #[serde(default = "default_purgatory_retention_days")]
    pub retention_days: u64,
}

const fn default_purgatory_ttl_days() -> u64 {
    7
}
const fn default_purgatory_retention_days() -> u64 {
    30
}
impl Default for PurgatoryConfig {
    fn default() -> Self {
        Self {
            ttl_days: default_purgatory_ttl_days(),
            retention_days: default_purgatory_retention_days(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiConfig {
    #[serde(default = "default_language")]
    pub language: String,
    pub theme: Option<String>,
    #[serde(default = "default_refresh_interval")]
    pub refresh_interval_secs: crate::DurationOrSecs,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            language: default_language(),
            theme: None,
            refresh_interval_secs: default_refresh_interval(),
        }
    }
}

fn default_language() -> String {
    "en".to_owned()
}

fn default_refresh_interval() -> crate::DurationOrSecs {
    crate::DurationOrSecs::from(std::time::Duration::from_secs(5))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    pub http_port: Option<u16>,
    pub mixed_port: Option<u16>,
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Publish the local listener beyond loopback. The native mixed inbound
    /// authenticates no client, so a non-loopback `listen` without this flag
    /// is refused at start (spec 2026-11-20 D2) instead of warning.
    #[serde(default)]
    pub allow_non_loopback: bool,
    #[serde(default)]
    pub sniffing: bool,
    /// Ceiling on concurrent accepted tunnels for the native session (one
    /// gate shared by the mixed listener's SOCKS and HTTP faces). `None` =
    /// the engine default (1024).
    #[serde(default)]
    pub max_connections: Option<usize>,
}

impl Default for InboundConfig {
    fn default() -> Self {
        Self {
            socks_port: default_socks_port(),
            http_port: None,
            mixed_port: None,
            listen: default_listen(),
            allow_non_loopback: false,
            sniffing: false,
            max_connections: None,
        }
    }
}

impl InboundConfig {
    /// SOCKS-facing local listener port: a configured `mixed_port` supersedes
    /// `socks_port`. `http_port` is NOT a fallback — an HTTP-only listener does
    /// not speak SOCKS5, so readiness probes and SOCKS-based speed/UDP tests
    /// must never target it. The native session (always mixed) listens here too.
    #[must_use]
    pub fn local_port(&self) -> u16 {
        self.mixed_port.unwrap_or(self.socks_port)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunConfig {
    #[serde(default)]
    pub enabled: bool,
    pub interface_name: Option<String>,
    pub mtu: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MuxConfig {
    /// Mux is on by default (spec 2026-11-17 D2); a profile's explicit
    /// `mux=false` still wins.
    #[serde(default = "default_mux_enabled")]
    pub enabled: bool,
    pub concurrency: Option<u8>,
    /// Default wire for rows that do not spell `muxtype`. A row's own wire
    /// always wins; the retired `protocol` key is ignored (it defaulted to
    /// `"smux"`, which would silently point default rows at a wire most
    /// servers do not serve).
    #[serde(default = "default_wire_default")]
    pub wire_default: String,
    pub max_connections: Option<u8>,
    pub max_streams: Option<u16>,
    #[serde(default)]
    pub padding: bool,
    #[serde(default)]
    pub fragment_enabled: bool,
    pub fragment_packets: Option<String>,
    pub fragment_length: Option<String>,
    pub fragment_interval: Option<String>,
}

fn default_wire_default() -> String {
    "muxcool".to_owned()
}

const fn default_mux_enabled() -> bool {
    true
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            enabled: default_mux_enabled(),
            concurrency: None,
            wire_default: default_wire_default(),
            max_connections: None,
            max_streams: None,
            padding: false,
            fragment_enabled: false,
            fragment_packets: None,
            fragment_length: None,
            fragment_interval: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub bypass: Option<String>,
}

const fn default_socks_port() -> u16 {
    10808
}

fn default_listen() -> String {
    "127.0.0.1".to_owned()
}

pub type Result<T, E = ConfigError> = std::result::Result<T, E>;

/// Saved page and batch filters. Raw bit masks, not `bitflags`, so the config
/// file stays a small integer document and the core crate keeps no serde edge.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct FilterConfig {
    /// New-bit migration cursor. `0` means "written before the link-state
    /// filters existed"; the load normalises it to the factory defaults.
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub active_states: u8,
    #[serde(default)]
    pub purgatory_states: u8,
    #[serde(default)]
    pub all_states: u8,
    #[serde(default)]
    pub batch_states: u8,
    /// `0` Active, `1` Purgatory, `2` All.
    #[serde(default)]
    pub batch_domain: u8,
    /// Version-1 load-only key, mapped to `batch_domain` by `normalized`.
    #[serde(default, rename = "batch_purge", skip_serializing)]
    pub legacy_batch_purge: u8,
}

impl FilterConfig {
    const ACTIVE: u8 = 0b0000_1011; // Alive | Degraded | Unverified
    const ALL: u8 = 0b0111_1111;

    /// Normalise a loaded file: version 0 gets defaults; unknown state bits
    /// are dropped; an empty saved mask falls back to its factory default.
    #[must_use]
    pub fn normalized(self) -> Self {
        if self.version == 0 {
            return Self::default();
        }
        let states = |value: u8, fallback: u8| {
            let masked = value & Self::ALL;
            if masked == 0 { fallback } else { masked }
        };
        // v1 had one purge pair; map it to the domain selector. UNPURGED was
        // the old default and is Active; PURGED is Purgatory; both is All.
        let domain = if self.version < 2 {
            match self.legacy_batch_purge & 0b11 {
                0b10 => 1,
                0b11 => 2,
                _ => 0,
            }
        } else if self.batch_domain <= 2 {
            self.batch_domain
        } else {
            0
        };
        Self {
            version: 2,
            active_states: states(self.active_states, Self::ACTIVE),
            purgatory_states: states(self.purgatory_states, Self::ALL),
            all_states: states(self.all_states, Self::ALL),
            batch_states: states(self.batch_states, Self::ALL),
            batch_domain: domain,
            legacy_batch_purge: 0,
        }
    }
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            version: 2,
            active_states: Self::ACTIVE,
            purgatory_states: Self::ALL,
            all_states: Self::ALL,
            batch_states: Self::ALL,
            batch_domain: 0,
            legacy_batch_purge: 0,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

impl AppConfig {
    pub fn load() -> Result<Self> {
        Self::load_from(&default_config_path())
    }

    /// [`Self::load`] with the file injected.
    ///
    /// A file that does not parse is MOVED ASIDE, never deleted, and the caller
    /// starts from defaults: every settings keystroke rewrites this file, so a
    /// crash mid-write must not make the program unstartable with no way back
    /// in. The bad bytes stay at `config.json.bad-<epoch>` as evidence.
    pub fn load_from(path: &Path) -> Result<Self> {
        if path.exists() {
            // Bytes, not `read_to_string`: an invalid UTF-8 tail is corruption
            // too, and must take the same repair path as broken JSON.
            let content = std::fs::read(path)?;
            match serde_json::from_slice::<Self>(&content) {
                Ok(mut config) => {
                    config.filters = config.filters.normalized();
                    Ok(config)
                }
                Err(error) => {
                    let bad = bad_path(path);
                    match std::fs::rename(path, &bad) {
                        Ok(()) => eprintln!(
                            "leas: {} does not parse ({error}); moved to {} and starting from defaults",
                            path.display(),
                            bad.display()
                        ),
                        Err(rename_error) => eprintln!(
                            "leas: {} does not parse ({error}) and could not be moved aside ({rename_error}); starting from defaults",
                            path.display()
                        ),
                    }
                    Ok(Self::default())
                }
            }
        } else {
            let config = Self::default();
            config.save_to(path)?;
            Ok(config)
        }
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&default_config_path())
    }

    /// [`Self::save`] with the file injected.
    ///
    /// Written to `config.json.tmp`, synced, then renamed over the destination:
    /// a reader sees the old file or the complete new one, never the truncation
    /// window of an in-place rewrite.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            // Owner-only: this directory also holds data.db, the profile
            // credential store, so it must not be traversable by other users.
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(self)?;
        let temp = sibling_path(path, ".tmp");
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        Ok(())
    }
}

/// `<path><suffix>`, so `config.json` yields `config.json.tmp` / `.bad-<epoch>`
/// rather than replacing its extension.
fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut sibling = path.as_os_str().to_owned();
    sibling.push(suffix);
    PathBuf::from(sibling)
}

fn bad_path(path: &Path) -> PathBuf {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    sibling_path(path, &format!(".bad-{epoch}"))
}

fn default_config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("leas")
        .join("config.json")
}

/// An EXISTING `config.json` must load unchanged: the `import` section is
/// `#[serde(default)]`, so a file written before this change still parses
/// and still gets the values that were hard-coded. This is the spec's
/// compatibility boundary, and it is the whole reason the section is additive.
#[test]
fn a_config_without_an_import_section_loads_with_the_previous_defaults() {
    let cfg: AppConfig = serde_json::from_str("{}").expect("empty config must load");
    assert_eq!(cfg.import.max_feed_bytes, 256 * 1024 * 1024);
    // Every byte-budget truncation on record (67,112,960 on 2026-10-01,
    // 67,114,816 on 2026-11-16) must sit BELOW the default, or the same feed
    // is cut off again the moment it grows by a few kilobytes.
    assert!(cfg.import.max_feed_bytes > 67_114_816);
    assert_eq!(cfg.import.max_feed_links, 200_000);
}

/// Overrides must survive a round trip, including `0` meaning "unbounded".
#[test]
fn import_budget_overrides_round_trip_and_zero_disables() {
    let cfg: AppConfig =
        serde_json::from_str(r#"{"import":{"max_feed_bytes":0,"max_feed_links":1234}}"#)
            .expect("override must load");
    assert_eq!(cfg.import.max_feed_bytes, 0, "0 must mean unbounded");
    assert_eq!(cfg.import.max_feed_links, 1234);
    let back = serde_json::to_string(&cfg.import).expect("serialize");
    let again: ImportConfig = serde_json::from_str(&back).expect("reparse");
    assert_eq!(again.max_feed_bytes, 0);
    assert_eq!(again.max_feed_links, 1234);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_port_prefers_mixed_then_socks() {
        let mut inbound = InboundConfig::default();
        assert_eq!(inbound.local_port(), 10808, "socks port is the fallback");
        inbound.http_port = Some(10809);
        assert_eq!(
            inbound.local_port(),
            10808,
            "http_port never speaks SOCKS5, so it is not a fallback"
        );
        inbound.mixed_port = Some(10810);
        assert_eq!(inbound.local_port(), 10810, "mixed beats socks");
    }

    /// A config file written before the flag existed must keep the fail-closed
    /// default, not fail to parse or opt in silently.
    #[test]
    fn a_legacy_inbound_config_stays_loopback_only() {
        let inbound: InboundConfig =
            serde_json::from_str(r#"{"socks_port": 10808}"#).expect("legacy inbound parses");
        assert!(!inbound.allow_non_loopback);
    }

    #[test]
    fn default_config_round_trips() {
        let original = AppConfig::default();
        let json = serde_json::to_string_pretty(&original).unwrap();
        let restored: AppConfig = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.gui.language, "en");
        assert_eq!(
            *restored.gui.refresh_interval_secs,
            std::time::Duration::from_secs(5)
        );
        assert_eq!(restored.inbound.socks_port, 10808);
        assert_eq!(restored.inbound.listen, "127.0.0.1");
        assert!(
            !restored.inbound.allow_non_loopback,
            "publishing the listener beyond loopback is opt-in (spec D2)"
        );
        assert!(!restored.inbound.sniffing);
    }

    #[test]
    fn speed_test_error_ttl_defaults_none_and_round_trips() {
        // Default: None — errors survive until the next test overwrites them.
        let original = AppConfig::default();
        assert!(original.speed_test.error_ttl_hours.is_none());
        let json = serde_json::to_string(&original).unwrap();
        let restored: AppConfig = serde_json::from_str(&json).unwrap();
        assert!(restored.speed_test.error_ttl_hours.is_none());

        // Explicit value round-trips through the speed-test section.
        let json = r#"{"core":{},"gui":{},"inbound":{},"speed_test":{"error_ttl_hours":168}}"#;
        let config: AppConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.speed_test.error_ttl_hours, Some(168));
    }

    #[test]
    fn speed_test_queue_and_dns_defer_defaults_and_round_trip() {
        // Defaults: queue limit 3, deferral 15s. The deferral has to outlast
        // one resolution (8s) — the failure stamp is written when the lookup
        // reports, so the old 5s default expired before there was anything to
        // defer.
        let original = AppConfig::default();
        assert_eq!(original.speed_test.task_queue_limit, 3);
        assert_eq!(original.speed_test.dns_failure_defer_secs, 15);
        let json = serde_json::to_string(&original).unwrap();
        let restored: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.speed_test.task_queue_limit, 3);
        assert_eq!(restored.speed_test.dns_failure_defer_secs, 15);

        // Explicit values round-trip through the speed-test section; absent
        // fields fall back to the defaults.
        let json = r#"{"core":{},"gui":{},"inbound":{},"speed_test":{"task_queue_limit":1,"dns_failure_defer_secs":30}}"#;
        let config: AppConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.speed_test.task_queue_limit, 1);
        assert_eq!(config.speed_test.dns_failure_defer_secs, 30);

        // 0 queue limit = no queueing; 0 deferral = no DNS deferral.
        let json = r#"{"core":{},"gui":{},"inbound":{},"speed_test":{"task_queue_limit":0,"dns_failure_defer_secs":0}}"#;
        let config: AppConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.speed_test.task_queue_limit, 0);
        assert_eq!(config.speed_test.dns_failure_defer_secs, 0);
    }

    #[test]
    fn speed_test_download_defaults_and_round_trip() {
        // Defaults: a 50 MB file (v2rayN's list starts there), 4 parallel
        // downloads, 2 retries (v2rayN's MaxTryAgainOnFailure), min 3 s /
        // 1 MiB before an early stop, 15 s hard cap.
        let original = AppConfig::default();
        assert_eq!(
            original.speed_test.speed_test_url,
            "https://cachefly.cachefly.net/50mb.test"
        );
        assert_eq!(original.speed_test.speed_test_concurrency, 4);
        assert_eq!(original.speed_test.speed_test_retries, 2);
        assert_eq!(
            *original.speed_test.speed_test_min_duration,
            std::time::Duration::from_secs(3)
        );
        assert_eq!(original.speed_test.speed_test_min_bytes, 1 << 20);
        assert_eq!(
            *original.speed_test.speed_test_max_duration,
            std::time::Duration::from_secs(15)
        );
        let json = serde_json::to_string(&original).unwrap();
        let restored: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(
            restored.speed_test.speed_test_url,
            original.speed_test.speed_test_url
        );
        assert_eq!(restored.speed_test.speed_test_concurrency, 4);
        assert_eq!(restored.speed_test.speed_test_retries, 2);

        // Explicit values round-trip; absent fields fall back to defaults.
        let json = r#"{"core":{},"gui":{},"inbound":{},"speed_test":{"speed_test_url":"https://example.test/100mb.bin","speed_test_concurrency":2,"speed_test_retries":5,"speed_test_min_duration":"6s","speed_test_min_bytes":2097152,"speed_test_max_duration":"30s"}}"#;
        let config: AppConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            config.speed_test.speed_test_url,
            "https://example.test/100mb.bin"
        );
        assert_eq!(config.speed_test.speed_test_concurrency, 2);
        assert_eq!(config.speed_test.speed_test_retries, 5);
        assert_eq!(
            *config.speed_test.speed_test_min_duration,
            std::time::Duration::from_secs(6)
        );
        assert_eq!(config.speed_test.speed_test_min_bytes, 2 << 20);
        assert_eq!(
            *config.speed_test.speed_test_max_duration,
            std::time::Duration::from_secs(30)
        );
    }

    #[test]
    fn a_v1_purge_pair_maps_to_the_domain_selector() {
        let cases = [(0b01, 0), (0b10, 1), (0b11, 2)];
        for (purge, domain) in cases {
            let raw = serde_json::json!({
                "version": 1,
                "batch_states": 0b0111_1111,
                "batch_purge": purge
            });
            let filter: FilterConfig = serde_json::from_value(raw).expect("v1 config");
            let normalized = filter.normalized();
            assert_eq!(normalized.version, 2);
            assert_eq!(normalized.batch_domain, domain);
            assert_eq!(normalized.batch_states, 0b0111_1111);
        }
    }

    #[test]
    fn a_v2_config_round_trips_without_the_legacy_key() {
        let filter = FilterConfig {
            version: 2,
            batch_domain: 1,
            batch_states: 0b0000_0011,
            ..FilterConfig::default()
        };
        let value = serde_json::to_value(filter).expect("serialize");
        assert_eq!(value["batch_domain"], 1);
        assert!(value.get("batch_purge").is_none());
        let back: FilterConfig = serde_json::from_value(value).expect("deserialize");
        let normalized = back.normalized();
        assert_eq!(normalized.batch_domain, 1);
        assert_eq!(normalized.batch_states, 0b0000_0011);
    }

    #[test]
    fn an_invalid_domain_or_empty_mask_falls_back() {
        let filter = FilterConfig {
            version: 2,
            batch_domain: 9,
            batch_states: 0,
            ..FilterConfig::default()
        };
        let normalized = filter.normalized();
        assert_eq!(normalized.batch_domain, 0);
        assert_eq!(normalized.batch_states, 0b0111_1111);
    }

    /// A settings keystroke that dies mid-write leaves unparsable bytes. The
    /// next start must come up on defaults, keep the bad bytes as evidence, and
    /// the following save must produce a parseable file again.
    #[test]
    fn a_truncated_config_starts_from_defaults_and_preserves_the_bad_bytes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.json");
        let broken = br#"{"gui":"#;
        std::fs::write(&path, broken).expect("write truncated config");

        let config = AppConfig::load_from(&path).expect("a bad file must not stop startup");
        assert_eq!(config.theme_name, DEFAULT_THEME);
        assert!(!path.exists(), "the unparsable file must be moved aside");

        let backups: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .expect("list dir")
            .filter_map(|entry| {
                let name = entry.expect("dir entry").file_name();
                name.to_str()
                    .is_some_and(|name| name.starts_with("config.json.bad-"))
                    .then(|| dir.path().join(name))
            })
            .collect();
        assert_eq!(backups.len(), 1, "{backups:?}");
        assert_eq!(std::fs::read(&backups[0]).expect("bad bytes"), broken);

        config.save_to(&path).expect("save after recovery");
        let reloaded = AppConfig::load_from(&path).expect("the saved file must parse");
        assert_eq!(reloaded.theme_name, DEFAULT_THEME);
        assert!(!dir.path().join("config.json.tmp").exists(), "temp removed");
    }

    /// The write lands in `config.json.tmp` and is renamed, so a save never
    /// leaves a half-written destination behind.
    #[test]
    fn save_replaces_the_destination_through_a_temp_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.json");
        std::fs::write(&path, b"old").expect("seed destination");

        let config = AppConfig::default();
        config.save_to(&path).expect("save");

        let bytes = std::fs::read(&path).expect("read");
        let parsed: AppConfig = serde_json::from_slice(&bytes).expect("destination parses");
        assert_eq!(parsed.theme_name, DEFAULT_THEME);
        assert!(!dir.path().join("config.json.tmp").exists(), "temp removed");
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTestConfig {
    #[serde(default = "default_ping_url")]
    pub ping_url: String,
    /// The SECOND observation's target when the first failed at the
    /// destination (spec `2026-11-19-probe-truth` S3): the Cloudflare trace,
    /// which answers liveness and the exit IP in one request.
    #[serde(default = "default_probe_fallback_url")]
    pub probe_fallback_url: String,
    /// Exit-IP lookup endpoint, fetched through the probe's own tunnel. The
    /// family-agnostic providers are also the automatic fallback order: the
    /// exit IP does not depend on which one answers, so a rate-limited free
    /// tier just hands over to the next.
    #[serde(default)]
    pub ip_provider: crate::IpProvider,
    #[serde(default = "default_tcp_timeout_secs")]
    pub tcp_timeout_secs: crate::DurationOrSecs,
    #[serde(default = "default_real_ping_timeout_secs")]
    pub real_ping_timeout_secs: crate::DurationOrSecs,
    #[serde(default = "default_real_ping_retries")]
    pub real_ping_retries: u32,
    #[serde(default = "default_real_ping_concurrency")]
    pub real_ping_concurrency: usize,
    #[serde(default = "default_real_ping_test_all_protocols")]
    pub real_ping_test_all_protocols: bool,
    /// "Clear error after": persisted failure markers (`ProfileStats.error`)
    /// older than this many hours are swept, anchored on `updated_at`.
    /// `None` (the default) = errors survive until the next test overwrites
    /// them. The TUI sweeps on profile reload and after batch completion;
    /// the settings form edits this.
    #[serde(default)]
    pub error_ttl_hours: Option<i64>,
    /// Max queued tasks per link for the batch scheduler; `0` disables
    /// queueing (busy links are skipped this round). Applied to the runtime
    /// scheduler on config load and settings save.
    #[serde(default = "default_task_queue_limit")]
    pub task_queue_limit: u16,
    /// DNS-failure deferral window in seconds: endpoints whose DNS failed
    /// recently are skipped by the batch scheduler for this long
    /// (`<= 0` disables deferral). Applied to the runtime scheduler on
    /// config load and settings save.
    #[serde(default = "default_dns_failure_defer_secs")]
    pub dns_failure_defer_secs: i64,
    /// The file the batch `Speed Test (Successful)` downloads through each
    /// successful link's own tunnel. Distinct from `ping_url` on purpose: the
    /// ping file is a tiny latency probe, this must be large enough to sustain
    /// a measurable stream (v2rayN's list starts at 50 MB).
    #[serde(default = "default_speed_test_url")]
    pub speed_test_url: String,
    /// Parallel downloads the batch speed test allows. Separate from
    /// `real_ping_concurrency`: a download holds its slot for seconds, not
    /// milliseconds, so the real level's knob is the wrong unit.
    #[serde(default = "default_speed_test_concurrency")]
    pub speed_test_concurrency: usize,
    /// Whole-download retries before a speed test reports failure (v2rayN's
    /// `MaxTryAgainOnFailure = 2`).
    #[serde(default = "default_speed_test_retries")]
    pub speed_test_retries: u32,
    /// The minimum elapsed time before a download may stop early: a window
    /// shorter than this grades slow-start noise.
    #[serde(default = "default_speed_test_min_duration")]
    pub speed_test_min_duration: crate::DurationOrSecs,
    /// The minimum received bytes before a download may stop early: a fast
    /// link that finishes a small file has not shown its steady rate.
    #[serde(default = "default_speed_test_min_bytes")]
    pub speed_test_min_bytes: u64,
    /// The hard cap on one download's duration (the 1-second windows' budget).
    #[serde(default = "default_speed_test_max_duration")]
    pub speed_test_max_duration: crate::DurationOrSecs,
}

fn default_ping_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}

fn default_probe_fallback_url() -> String {
    "https://www.cloudflare.com/cdn-cgi/trace".to_string()
}

fn default_tcp_timeout_secs() -> crate::DurationOrSecs {
    crate::DurationOrSecs::from(std::time::Duration::from_secs(5))
}

fn default_real_ping_timeout_secs() -> crate::DurationOrSecs {
    crate::DurationOrSecs::from(std::time::Duration::from_secs(5))
}

const fn default_real_ping_retries() -> u32 {
    2
}

const fn default_real_ping_concurrency() -> usize {
    100
}

const fn default_real_ping_test_all_protocols() -> bool {
    false
}

const fn default_task_queue_limit() -> u16 {
    3
}

const fn default_dns_failure_defer_secs() -> i64 {
    // Must outlast one resolution — `enrich::DNS_QUEUE_WAIT` (5s) plus
    // `enrich::DNS_LOOKUP_TIMEOUT` (8s) = 13s: the failure stamp is written when
    // the lookup reports, so a shorter window has already expired by the time
    // there is anything to defer. The scheduler clamps to the same floor, so a
    // hand-edited config.json cannot reinstall the inverted pair.
    15
}

fn default_speed_test_url() -> String {
    "https://cachefly.cachefly.net/50mb.test".to_string()
}

const fn default_speed_test_concurrency() -> usize {
    4
}

const fn default_speed_test_retries() -> u32 {
    2
}

fn default_speed_test_min_duration() -> crate::DurationOrSecs {
    crate::DurationOrSecs::from(std::time::Duration::from_secs(3))
}

const fn default_speed_test_min_bytes() -> u64 {
    // 1 MiB: a window that delivered less has not left slow start behind.
    1 << 20
}

fn default_speed_test_max_duration() -> crate::DurationOrSecs {
    crate::DurationOrSecs::from(std::time::Duration::from_secs(15))
}

impl Default for SpeedTestConfig {
    fn default() -> Self {
        Self {
            ping_url: default_ping_url(),
            probe_fallback_url: default_probe_fallback_url(),
            ip_provider: crate::IpProvider::default(),
            tcp_timeout_secs: default_tcp_timeout_secs(),
            real_ping_timeout_secs: default_real_ping_timeout_secs(),
            real_ping_retries: default_real_ping_retries(),
            real_ping_concurrency: default_real_ping_concurrency(),
            real_ping_test_all_protocols: default_real_ping_test_all_protocols(),
            error_ttl_hours: None,
            task_queue_limit: default_task_queue_limit(),
            dns_failure_defer_secs: default_dns_failure_defer_secs(),
            speed_test_url: default_speed_test_url(),
            speed_test_concurrency: default_speed_test_concurrency(),
            speed_test_retries: default_speed_test_retries(),
            speed_test_min_duration: default_speed_test_min_duration(),
            speed_test_min_bytes: default_speed_test_min_bytes(),
            speed_test_max_duration: default_speed_test_max_duration(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsingSettings {
    #[serde(default)]
    pub allow_private_ips: bool,
    #[serde(default)]
    pub reject_insecure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default = "default_log_ttl_secs")]
    pub ttl_secs: crate::DurationOrSecs,
    #[serde(default)]
    pub log_to_file: bool,
    #[serde(default = "default_log_file_path")]
    pub log_file_path: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            ttl_secs: default_log_ttl_secs(),
            log_to_file: false,
            log_file_path: default_log_file_path(),
        }
    }
}

fn default_log_ttl_secs() -> crate::DurationOrSecs {
    crate::DurationOrSecs::from(std::time::Duration::from_hours(72))
}

fn default_log_file_path() -> String {
    "leas.log".into()
}

/// Which dataset answers `geoip:<cc>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoIpMode {
    /// `geoip.dat` CIDR lists (xray/mihomo geodata).
    #[default]
    Dat,
    /// `GeoLite2` `MaxMind` database country lookup.
    Mmdb,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoConfig {
    /// Which release artifacts answer `geosite:` / `geoip:` references. Each
    /// variant carries both URLs; a code the selected dataset cannot serve
    /// disables its row (skipped at build), never failing the engine.
    #[serde(default)]
    pub dataset: crate::GeoDataset,
    /// Which country ruleset is active.
    #[serde(default)]
    pub country: crate::GeoCountry,
    /// `None` = never chosen: `custom` when the database already holds rows,
    /// otherwise `default`. An explicit value is the user's choice.
    #[serde(default)]
    pub ruleset: Option<crate::RulesetMode>,
    #[serde(default)]
    pub auto_update: bool,
    #[serde(default = "default_geo_update_interval")]
    pub update_interval_hours: u64,
    /// Source of `geoip:<cc>` matching.
    #[serde(default)]
    pub geoip_mode: GeoIpMode,
}

impl Default for GeoConfig {
    fn default() -> Self {
        Self {
            dataset: crate::GeoDataset::default(),
            country: crate::GeoCountry::default(),
            ruleset: None,
            auto_update: false,
            update_interval_hours: 24,
            geoip_mode: GeoIpMode::Dat,
        }
    }
}

const fn default_geo_update_interval() -> u64 {
    24
}
