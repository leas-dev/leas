//! Compiles DB `RoutingRule` rows (Settings → Routing) into native routing IR.
//!
//! Pure mapping: no DB access, no sorting (the caller orders rows by
//! `sort_order`), no [`leas_route::engine::Engine`] construction.

use leas_db::models_toasty::RoutingRule;
use leas_route::RouteError;
use leas_route::addr::{Cidr, PortRange};
use leas_route::ir::{Action, Cond, MatchItem, NetworkMask, Rule, SniffedProtocol};
use leas_route::matchers::{CompiledDomain, DomainRulesSpec};

/// Compiles one [`RoutingRule`] row into a native IR [`Rule`].
///
/// Mapping (fixed item order `Domain`, `IpCidr`, `Ports`, `SourcePorts`,
/// `Network`, `Protocol`, `InboundTag`; only non-empty fields produce items):
/// - `domains`: plain entries + `domain_matcher` ⇒ `Domain.exact`/`.suffix`;
///   `full:` is exact-only, `domain:` keeps the suffix meaning, a bare token
///   stays a suffix and is merged into both sets so the apex host matches;
///   `keyword:<text>` ⇒ `Domain.keywords`, `regexp:<pattern>` ⇒
///   `Domain.regexes`, `geosite:<code>` ⇒ `Domain.geosite` (resolved by the
///   engine); `ext:` is a parse error (no external-matcher seam).
/// - `ips`: CIDR entries ⇒ `IpCidr.cidrs`; `geoip:private` ⇒ `private`;
///   `!geoip:private` (or `geoip:!private`) ⇒ `Not(IpCidr { private })`;
///   `geoip:<cc>` / `!geoip:<cc>` ⇒ `geo_country` (leading `!` = reverse);
///   unparseable entries are reported by [`warnings_from_row`], and an
///   `ips` field with no usable entry is an error (issue 017).
/// - `ports`/`source_ports` ⇒ `Ports`/`SourcePorts` (one `PortRange` per
///   port); `network` comma-able `"tcp,udp"` ⇒ one `NetworkMask` item;
///   IANA `http`/`tls`/`dns`/`quic` protocols ⇒ AND-ed `Protocol` items;
///   `inbound_tags` ⇒ `InboundTag`; `rule_set_file`/`rule_set_url` ⇒
///   `RuleSet` (OR'ed sources).
/// - `outbound_tag` is normalized to the native vocabulary: `proxy`,
///   `direct`/`bypass`, `block`/`reject`; anything else is a parse error.
///
/// # Errors
/// - [`RouteError::Unsupported`] when `balancer_tag` is set (balancers
///   deferred — see routing spec §1); checked first so balancer rows never
///   fall into the empty-row rejection.
/// - [`RouteError::Parse`] on `field: "row"` when the row yields no match
///   conditions — including the bare catch-all (only `outbound_tag`), which
///   xray-core 26+ likewise rejects; on `field: "outbound_tag"` when the row
///   has conditions but nothing to route to, or names an unknown outbound.
pub fn rule_from_row(row: &RoutingRule, index: usize) -> Result<Rule, RouteError> {
    if row.balancer_tag.is_some() {
        return Err(RouteError::Unsupported(
            "balancers deferred — see routing spec §1",
        ));
    }
    let items = match_items(row, index)?;
    if items.is_empty() {
        return Err(RouteError::Parse {
            rule_index: index,
            field: "row",
            message: "rule has no match conditions (bare catch-all rejected)".to_owned(),
        });
    }
    let Some(raw_tag) = row.outbound_tag.as_deref() else {
        return Err(RouteError::Parse {
            rule_index: index,
            field: "outbound_tag",
            message: "rule has match conditions but no outbound_tag".to_owned(),
        });
    };
    let tag = match raw_tag.to_ascii_lowercase().as_str() {
        "proxy" => leas_route::ir::PROXY_TAG.to_owned(),
        "direct" | "bypass" => leas_route::ir::DIRECT_TAG.to_owned(),
        "block" | "reject" => leas_route::ir::BLOCK_TAG.to_owned(),
        _ => {
            return Err(RouteError::Parse {
                rule_index: index,
                field: "outbound_tag",
                message: format!(
                    "unknown outbound tag `{raw_tag}`; native routing supports proxy/direct/block"
                ),
            });
        }
    };
    let cond = match split_protocol_alternation(items) {
        Ok(any) => any,
        Err(items) => Cond::All(items),
    };
    Ok(Rule {
        name: Some(row.id.clone()),
        cond,
        action: Action::Route {
            tag,
            override_addr: None,
        },
    })
}

/// Splits AND-ed `Protocol` leaves into a genuine `Cond::Any` over
/// per-protocol `Cond::All` arms (the engine evaluates Any since T11): a
/// multi-protocol whitelist is an OR, and AND-ing the leaves would make the
/// rule unsatisfiable. [`Err`] hands the items back untouched when there is
/// nothing to split (fewer than two `Protocol` items). Other items are shared
/// into every arm.
fn split_protocol_alternation(items: Vec<MatchItem>) -> Result<Cond, Vec<MatchItem>> {
    let mut protocols: Vec<SniffedProtocol> = items
        .iter()
        .filter_map(|it| match it {
            MatchItem::Protocol(p) => Some(*p),
            _ => None,
        })
        .collect();
    if protocols.len() < 2 {
        return Err(items);
    }
    protocols.dedup();
    let shared: Vec<MatchItem> = items
        .into_iter()
        .filter(|it| !matches!(it, MatchItem::Protocol(_)))
        .collect();
    Ok(Cond::Any(
        protocols
            .into_iter()
            .map(|p| {
                let mut arm = shared.clone();
                arm.push(MatchItem::Protocol(p));
                Cond::All(arm)
            })
            .collect(),
    ))
}

/// Caller-visible warnings for one row (never silently dropped):
/// - unparseable `ips` entries that are neither CIDRs nor `geoip:` prefixes;
/// - `protocols` names outside IANA `http`/`tls`/`dns`/`quic`;
/// - `domains` entries with an empty `geosite:` code, an unsupported `ext:`
///   token, or an unrecognised prefix;
/// - `network` tokens outside `tcp`/`udp`;
/// - legacy per-row `domain_strategy` (xray noise; ignored).
#[must_use]
pub fn warnings_from_row(row: &RoutingRule) -> Vec<String> {
    let mut out = Vec::new();
    for ip in &row.ips {
        let (reverse, rest) = strip_reverse(ip);
        if rest.starts_with("geoip:") {
            if rest.trim_start_matches("geoip:").is_empty() {
                out.push(format!("geoip entry `{ip}` has an empty code"));
            }
        } else if reverse || Cidr::parse(rest).is_err() {
            out.push(format!("ips entry `{ip}` is not a CIDR or geoip: prefix"));
        }
    }
    for p in &row.protocols {
        if sniffed(p).is_none() {
            out.push(format!("protocol `{p}` is not http/tls/dns/quic"));
        }
    }
    for domain in &row.domains {
        if let Some(code) = domain.strip_prefix("geosite:") {
            if code.is_empty() {
                out.push(format!("geosite entry `{domain}` has an empty code"));
            }
            continue;
        }
        if domain.starts_with("keyword:")
            || domain.starts_with("regexp:")
            || domain.starts_with("full:")
            || domain.starts_with("domain:")
        {
            continue;
        }
        if domain.starts_with("ext:") {
            out.push(format!(
                "domain entry `{domain}` uses unsupported `ext:` — the rule is disabled"
            ));
            continue;
        }
        if let Some((prefix, _)) = domain.split_once(':') {
            out.push(format!(
                "domain entry `{domain}` has unrecognised prefix `{prefix}:`"
            ));
        }
    }
    for tok in row
        .network
        .as_deref()
        .into_iter()
        .flat_map(|n| n.split(',').map(str::trim))
        .filter(|t| !t.is_empty())
    {
        if !matches!(tok, "tcp" | "udp") {
            out.push(format!("network token `{tok}` is not tcp/udp"));
        }
    }
    if let Some(ds) = &row.domain_strategy {
        out.push(format!(
            "per-row domain_strategy `{ds}` is xray legacy noise; ignored"
        ));
    }
    out
}

/// Builds match items in the fixed contract order; only non-empty fields
/// produce items.
///
/// An UNREPRESENTABLE token is a verdict, not a warning (issue 017): when a
/// field's tokens would all vanish, the condition silently disappears and the
/// rule then matches MORE traffic than the user wrote — a leak, not a
/// degradation. Unknown `network`/`protocols` tokens and an `ips` field with
/// no usable entry are `Err`, which the caller turns into a skipped row that
/// names the rule.
fn match_items(row: &RoutingRule, rule_index: usize) -> Result<Vec<MatchItem>, RouteError> {
    let mut items = Vec::new();

    if !row.domains.is_empty() {
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        let mut keywords = Vec::new();
        let mut regexes = Vec::new();
        let mut geosite = Vec::new();
        let exact_only = row.domain_matcher.as_deref() == Some("exact");
        for domain in &row.domains {
            if let Some(code) = domain.strip_prefix("geosite:") {
                geosite.push(code.to_owned());
                continue;
            }
            // xray's payload-derived tokens map onto the engine's automaton
            // and regex set; leaving them as hostnames silently killed them
            // (issue 120).
            if let Some(pattern) = domain.strip_prefix("keyword:") {
                keywords.push(pattern.to_owned());
                continue;
            }
            if let Some(pattern) = domain.strip_prefix("regexp:") {
                // Compile the one pattern here so an invalid row is disabled
                // and named (017 law) instead of failing the whole engine
                // build later with an unattributed error.
                let spec = DomainRulesSpec {
                    regexes: vec![pattern.into()],
                    ..DomainRulesSpec::default()
                };
                if let Err(error) = CompiledDomain::build(&spec) {
                    return Err(RouteError::Parse {
                        rule_index,
                        field: "domain",
                        message: format!("domain entry `{domain}` is not a valid regex: {error}"),
                    });
                }
                regexes.push(pattern.to_owned());
                continue;
            }
            if domain.starts_with("ext:") {
                // `ext:` needs an external matcher this build has no seam
                // for. A named parse error disables the row (issue 017
                // policy) instead of keeping the token as a dead hostname.
                return Err(RouteError::Parse {
                    rule_index,
                    field: "domain",
                    message: format!(
                        "domain entry `{domain}` uses unsupported `ext:` — the rule \
                         would silently stop matching that entry"
                    ),
                });
            }
            // Xray's token spellings: `full:` is exact-only, `domain:` keeps
            // the suffix meaning (bare host + subdomains). A bare token also
            // stays a suffix — the sane default, unlike xray's substring.
            if exact_only {
                let host = domain
                    .strip_prefix("full:")
                    .or_else(|| domain.strip_prefix("domain:"))
                    .unwrap_or(domain);
                exact.push(host.to_owned());
                continue;
            }
            if let Some(host) = domain.strip_prefix("full:") {
                exact.push(host.to_owned());
            } else {
                let host = domain.strip_prefix("domain:").unwrap_or(domain);
                // A suffix entry is merged into both sets so the apex host
                // matches from either lookup (design 2026-11-09:121,254).
                exact.push(host.to_owned());
                suffix.push(host.to_owned());
            }
        }
        items.push(MatchItem::Domain {
            exact,
            suffix,
            keywords,
            regexes,
            geosite,
        });
    }

    let mut cidrs = Vec::new();
    let mut geo_country = Vec::new();
    let mut private = false;
    let mut private_reverse = false;
    for ip in &row.ips {
        let (reverse, rest) = strip_reverse(ip);
        if let Some(cc) = rest.strip_prefix("geoip:") {
            let (inner_reverse, code) = strip_reverse(cc);
            let reverse = reverse ^ inner_reverse;
            if code.eq_ignore_ascii_case("private") {
                if reverse {
                    private_reverse = true;
                } else {
                    private = true;
                }
            } else if code.is_empty() {
                // Reported by warnings_from_row; the empty code never matches.
            } else {
                let bang = if reverse { "!" } else { "" };
                geo_country.push(format!("{bang}{code}"));
            }
        } else if !reverse && let Ok(c) = Cidr::parse(ip) {
            cidrs.push(c);
        }
    }
    if private_reverse && (private || !cidrs.is_empty() || !geo_country.is_empty()) {
        // The ip field is OR-valued; `not private` OR another entry has no
        // item-level encoding here, and AND-ing it would narrow the rule.
        return Err(RouteError::Unsupported(
            "reversed geoip:private cannot be combined with other ip entries",
        ));
    }
    if !row.ips.is_empty()
        && cidrs.is_empty()
        && !private
        && !private_reverse
        && geo_country.is_empty()
    {
        return Err(RouteError::Parse {
            rule_index,
            field: "ips",
            message: format!(
                "none of {} ip entries is a CIDR, geoip:<cc> or geoip:private — \
                 the field would vanish and the rule would match more traffic",
                row.ips.len()
            ),
        });
    }
    if private_reverse {
        items.push(MatchItem::Not(Box::new(MatchItem::IpCidr {
            cidrs: Vec::new(),
            private: true,
            geo_country: Vec::new(),
        })));
    }
    if !cidrs.is_empty() || private || !geo_country.is_empty() {
        items.push(MatchItem::IpCidr {
            cidrs,
            private,
            geo_country,
        });
    }

    let ports: Vec<PortRange> = row
        .ports
        .iter()
        .map(|&p| PortRange { start: p, end: p })
        .collect();
    if !ports.is_empty() {
        items.push(MatchItem::Ports(ports));
    }

    let source_ports: Vec<PortRange> = row
        .source_ports
        .iter()
        .map(|&p| PortRange { start: p, end: p })
        .collect();
    if !source_ports.is_empty() {
        items.push(MatchItem::SourcePorts(source_ports));
    }

    if let Some(n) = &row.network {
        let mut mask = NetworkMask {
            tcp: false,
            udp: false,
        };
        for tok in n.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            match tok {
                "tcp" => mask.tcp = true,
                "udp" => mask.udp = true,
                other => {
                    return Err(RouteError::Parse {
                        rule_index,
                        field: "network",
                        message: format!(
                            "unknown network token `{other}` — rejecting beats matching both"
                        ),
                    });
                }
            }
        }
        if !mask.tcp && !mask.udp {
            return Err(RouteError::Parse {
                rule_index,
                field: "network",
                message: "network field has no tcp/udp token — rejecting beats matching both"
                    .to_owned(),
            });
        }
        items.push(MatchItem::Network(mask));
    }

    for p in &row.protocols {
        let Some(sp) = sniffed(p) else {
            return Err(RouteError::Parse {
                rule_index,
                field: "protocols",
                message: format!(
                    "unknown protocol token `{p}` — the field would vanish and the rule \
                     would match every protocol"
                ),
            });
        };
        items.push(MatchItem::Protocol(sp));
    }

    if !row.inbound_tags.is_empty() {
        items.push(MatchItem::InboundTag {
            tags: row.inbound_tags.clone(),
        });
    }

    if row.rule_set_file.is_some() || row.rule_set_url.is_some() {
        items.push(MatchItem::RuleSet {
            files: row.rule_set_file.clone().into_iter().collect(),
            urls: row.rule_set_url.clone().into_iter().collect(),
        });
    }

    Ok(items)
}

/// Strips every leading `!`, flipping the reverse flag for each.
fn strip_reverse(raw: &str) -> (bool, &str) {
    let mut reverse = false;
    let mut rest = raw;
    while let Some(stripped) = rest.strip_prefix('!') {
        reverse = !reverse;
        rest = stripped;
    }
    (reverse, rest)
}

/// IANA protocol name → sniffable whitelisted protocol.
fn sniffed(p: &str) -> Option<SniffedProtocol> {
    match p {
        "http" => Some(SniffedProtocol::Http),
        "tls" => Some(SniffedProtocol::Tls),
        "dns" => Some(SniffedProtocol::Dns),
        "quic" => Some(SniffedProtocol::Quic),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leas_route::addr::PortRange;
    use leas_route::ir::MatchItem as MI;

    /// Minimal valid row: one domain condition, one outbound tag.
    fn row() -> RoutingRule {
        RoutingRule {
            id: "r1".to_string(),
            group_id: None,
            ruleset: None,
            r#type: 0,
            domain_matcher: None,
            domains: vec!["example.com".to_string()],
            ips: Vec::new(),
            inbound_tags: Vec::new(),
            ports: Vec::new(),
            source_ports: Vec::new(),
            network: None,
            protocols: Vec::new(),
            domain_strategy: None,
            outbound_tag: Some("direct".to_string()),
            balancer_tag: None,
            rule_set_file: None,
            rule_set_url: None,
            sort_order: None,
        }
    }

    /// Row with every column set to a non-default value.
    fn full_row() -> RoutingRule {
        RoutingRule {
            id: "full".to_string(),
            group_id: Some("g1".to_string()),
            ruleset: None,
            r#type: 7,
            domain_matcher: Some("exact".to_string()),
            domains: vec!["a.com".to_string()],
            ips: vec![
                "10.0.0.0/8".to_string(),
                "geoip:private".to_string(),
                "geoip:cn".to_string(),
                "nope".to_string(),
            ],
            inbound_tags: vec!["socks-in".to_string()],
            ports: vec![80, 443],
            source_ports: vec![1000],
            network: Some("tcp,udp".to_string()),
            protocols: vec![
                "http".to_string(),
                "tls".to_string(),
                "dns".to_string(),
                "quic".to_string(),
            ],
            domain_strategy: Some("AsIs".to_string()),
            outbound_tag: Some("proxy".to_string()),
            balancer_tag: None,
            rule_set_file: Some("/etc/geosite.dat".to_string()),
            rule_set_url: Some("https://example.com/rs.json".to_string()),
            sort_order: Some(3),
        }
    }

    fn items_of(rule: &Rule) -> &Vec<MatchItem> {
        let Cond::All(items) = &rule.cond else {
            panic!("expected Cond::All, got {:?}", rule.cond);
        };
        items
    }

    /// Shared non-Protocol items of a multi-protocol row's per-protocol arms.
    fn shared_items_of(rule: &Rule) -> Vec<MatchItem> {
        let Cond::Any(arms) = &rule.cond else {
            panic!("expected Cond::Any, got {:?}", rule.cond);
        };
        let Cond::All(items) = &arms[0] else {
            panic!("each arm must be Cond::All");
        };
        items
            .iter()
            .filter(|it| !matches!(it, MatchItem::Protocol(_)))
            .cloned()
            .collect()
    }

    fn arm_protocols(rule: &Rule) -> Vec<SniffedProtocol> {
        let Cond::Any(arms) = &rule.cond else {
            panic!("expected Cond::Any, got {:?}", rule.cond);
        };
        arms.iter()
            .filter_map(|arm| match arm {
                Cond::All(items) => items.iter().find_map(|it| match it {
                    MatchItem::Protocol(p) => Some(*p),
                    _ => None,
                }),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn full_row_maps_every_column() {
        let r = full_row();
        let rule = rule_from_row(&r, 0).expect("full row compiles");
        assert_eq!(rule.name.as_deref(), Some("full"));
        assert_eq!(
            rule.action,
            Action::Route {
                tag: "proxy".to_string(),
                override_addr: None
            }
        );
        // Multi-protocol row: genuine Cond::Any over per-protocol arms
        // sharing every other item (ANDing the leaves would be
        // unsatisfiable).
        assert_eq!(
            arm_protocols(&rule),
            vec![
                SniffedProtocol::Http,
                SniffedProtocol::Tls,
                SniffedProtocol::Dns,
                SniffedProtocol::Quic,
            ]
        );
        assert_eq!(
            shared_items_of(&rule),
            vec![
                MatchItem::Domain {
                    exact: vec!["a.com".to_string()],
                    suffix: vec![],
                    keywords: vec![],
                    regexes: vec![],
                    geosite: Vec::new(),
                },
                MatchItem::IpCidr {
                    cidrs: vec![Cidr::parse("10.0.0.0/8").unwrap()],
                    private: true,
                    geo_country: vec!["cn".to_string()],
                },
                MatchItem::Ports(vec![
                    PortRange { start: 80, end: 80 },
                    PortRange {
                        start: 443,
                        end: 443
                    },
                ]),
                MatchItem::SourcePorts(vec![PortRange {
                    start: 1000,
                    end: 1000
                }]),
                MatchItem::Network(NetworkMask {
                    tcp: true,
                    udp: true
                }),
                MatchItem::InboundTag {
                    tags: vec!["socks-in".to_string()],
                },
                MatchItem::RuleSet {
                    files: vec!["/etc/geosite.dat".to_string()],
                    urls: vec!["https://example.com/rs.json".to_string()],
                },
            ]
        );
        // Warnings: "nope" ip and the legacy domain_strategy. "quic" is a
        // valid sniffed protocol; rule-set refs are now supported.
        let ws = warnings_from_row(&r);
        assert_eq!(ws.len(), 2, "warnings: {ws:?}");
        assert!(ws.iter().any(|w| w.contains("nope")));
        assert!(ws.iter().any(|w| w.contains("AsIs")));
    }

    #[test]
    fn geosite_tokens_and_reverse_geoip_map_to_ir() {
        let mut r = row();
        r.domains = vec!["geosite:cn".into(), "plain.test".into()];
        r.ips = vec![
            "!geoip:ir".into(),
            "geoip:!de".into(),
            "geoip:private".into(),
        ];
        let rule = rule_from_row(&r, 0).unwrap();
        assert_eq!(
            items_of(&rule),
            &vec![
                MI::Domain {
                    exact: vec!["plain.test".to_string()],
                    suffix: vec!["plain.test".to_string()],
                    keywords: Vec::new(),
                    regexes: Vec::new(),
                    geosite: vec!["cn".to_string()],
                },
                MI::IpCidr {
                    cidrs: Vec::new(),
                    private: true,
                    geo_country: vec!["!ir".to_string(), "!de".to_string()],
                },
            ]
        );
    }

    #[test]
    fn outbound_tags_normalize_and_unknown_is_an_error() {
        for (raw, expected) in [
            ("Direct", leas_route::ir::DIRECT_TAG),
            ("bypass", leas_route::ir::DIRECT_TAG),
            ("Block", leas_route::ir::BLOCK_TAG),
            ("reject", leas_route::ir::BLOCK_TAG),
            ("PROXY", leas_route::ir::PROXY_TAG),
        ] {
            let mut r = row();
            r.outbound_tag = Some(raw.to_string());
            let rule = rule_from_row(&r, 0).unwrap();
            assert!(
                matches!(&rule.action, Action::Route { tag, .. } if tag == expected),
                "{raw} -> {expected}"
            );
        }
        let mut r = row();
        r.outbound_tag = Some("out-1".to_string());
        assert!(matches!(
            rule_from_row(&r, 0),
            Err(RouteError::Parse {
                field: "outbound_tag",
                ..
            })
        ));
    }

    #[test]
    fn domain_matcher_selects_exact_vs_suffix() {
        let mut r = row();
        let rule = rule_from_row(&r, 0).unwrap();
        assert_eq!(
            items_of(&rule)[0],
            MI::Domain {
                exact: vec!["example.com".to_string()],
                suffix: vec!["example.com".to_string()],
                keywords: vec![],
                regexes: vec![],
                geosite: Vec::new(),
            }
        );

        r.domain_matcher = Some("domain".to_string());
        let rule = rule_from_row(&r, 0).unwrap();
        assert_eq!(
            items_of(&rule)[0],
            MI::Domain {
                exact: vec!["example.com".to_string()],
                suffix: vec!["example.com".to_string()],
                keywords: vec![],
                regexes: vec![],
                geosite: Vec::new(),
            }
        );

        r.domain_matcher = Some("exact".to_string());
        let rule = rule_from_row(&r, 0).unwrap();
        assert_eq!(
            items_of(&rule)[0],
            MI::Domain {
                exact: vec!["example.com".to_string()],
                suffix: vec![],
                keywords: vec![],
                regexes: vec![],
                geosite: Vec::new(),
            }
        );
    }

    #[test]
    fn domain_token_prefixes_select_their_matcher() {
        // Issue 065: a stored row may carry xray's `domain:`/`full:` tokens.
        // `domain:` keeps the suffix meaning (bare host + subdomains), `full:`
        // is exact-only, and a bare token stays the sane suffix default.
        let mut r = row();
        r.domains = vec![
            "full:exact.test".to_string(),
            "domain:suffix.test".to_string(),
            "bare.test".to_string(),
        ];
        let rule = rule_from_row(&r, 0).unwrap();
        assert_eq!(
            items_of(&rule)[0],
            MI::Domain {
                exact: vec![
                    "exact.test".to_string(),
                    "suffix.test".to_string(),
                    "bare.test".to_string(),
                ],
                suffix: vec!["suffix.test".to_string(), "bare.test".to_string()],
                keywords: vec![],
                regexes: vec![],
                geosite: Vec::new(),
            }
        );
    }

    #[test]
    fn keyword_and_regexp_domain_tokens_compile_and_fire() {
        // Issue 120: xray's payload-derived spellings must fill the engine's
        // automaton/regex set, not become dead literal hostnames.
        let mut r = row();
        r.domains = vec![
            "keyword:doubleclick".to_string(),
            r"regexp:^ads?[0-9]*\.".to_string(),
        ];
        r.outbound_tag = Some("block".to_string());
        let rule = rule_from_row(&r, 0).unwrap();
        assert_eq!(
            items_of(&rule),
            &vec![MI::Domain {
                exact: Vec::new(),
                suffix: Vec::new(),
                keywords: vec!["doubleclick".to_string()],
                regexes: vec![r"^ads?[0-9]*\.".to_string()],
                geosite: Vec::new(),
            }]
        );
        let engine = leas_route::Engine::build(leas_route::ir::RuleSet {
            rules: vec![rule],
            default: leas_route::ir::DefaultRoute::Route {
                tag: leas_route::ir::DIRECT_TAG.to_owned(),
            },
            resolve_strategy: leas_route::ir::ResolveStrategy::AsIs,
            probes: Vec::new(),
        })
        .unwrap();
        let hits = |host: &str| {
            let meta = leas_route::ConnMeta {
                target: leas_route::NetAddr {
                    host: leas_route::NetHost::new(host),
                    port: 443,
                },
                network: NetworkMask::TCP,
                inbound_tag: None,
                source: None,
                source_resolved_ips: Vec::new(),
                payload_prefix: None,
                sniffed: None,
                sni_host: None,
                resolved_host_ips: Vec::new(),
            };
            matches!(
                engine.decide(&meta),
                leas_route::Decision::Route { tag, .. } if &*tag == leas_route::ir::BLOCK_TAG
            )
        };
        assert!(hits("ads7.example.com"));
        assert!(hits("cdn.doubleclick.net"));
        assert!(!hits("other.example.com"));
    }

    #[test]
    fn invalid_regexp_disables_only_its_row() {
        // An invalid pattern must disable and name its row, not fail the whole
        // engine build later without attribution (017 law).
        let mut bad = row();
        bad.domains = vec![r"regexp:(unclosed".to_string()];
        let err = rule_from_row(&bad, 0).unwrap_err();
        assert!(
            matches!(
                err,
                RouteError::Parse {
                    field: "domain",
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("regexp:(unclosed"), "{err}");

        // The named-group form the old pattern fold corrupted now compiles.
        let mut good = row();
        good.domains = vec![r"regexp:(?P<year>\d{4})".to_string()];
        let rule = rule_from_row(&good, 0).unwrap();
        assert!(
            matches!(
                &items_of(&rule)[0],
                MI::Domain { regexes, .. } if regexes == &[r"(?P<year>\d{4})".to_string()]
            ),
            "{:?}",
            items_of(&rule)
        );
        // A valid row still builds an engine beside the disabled one.
        let engine = leas_route::Engine::build(leas_route::ir::RuleSet {
            rules: vec![rule],
            default: leas_route::ir::DefaultRoute::Route {
                tag: leas_route::ir::DIRECT_TAG.to_owned(),
            },
            resolve_strategy: leas_route::ir::ResolveStrategy::AsIs,
            probes: Vec::new(),
        })
        .unwrap();
        let meta = leas_route::ConnMeta {
            target: leas_route::NetAddr {
                host: leas_route::NetHost::new("2024.example.com"),
                port: 443,
            },
            network: NetworkMask::TCP,
            inbound_tag: None,
            source: None,
            source_resolved_ips: Vec::new(),
            payload_prefix: None,
            sniffed: None,
            sni_host: None,
            resolved_host_ips: Vec::new(),
        };
        assert!(matches!(
            engine.decide(&meta),
            leas_route::Decision::Route { tag, .. } if &*tag == leas_route::ir::DIRECT_TAG
        ));
    }

    #[test]
    fn ext_domain_token_disables_the_row_and_names_it() {
        // Issue 120 + 017 policy: a token with no representation must fail
        // the row instead of narrowing it silently.
        let mut r = row();
        r.domains = vec!["ext:geosite.dat:cn".to_string()];
        let err = rule_from_row(&r, 0).unwrap_err();
        assert!(
            matches!(
                err,
                RouteError::Parse {
                    field: "domain",
                    ..
                }
            ),
            "{err:?}"
        );
        let ws = warnings_from_row(&r);
        assert!(ws.iter().any(|w| w.contains("ext:")), "{ws:?}");
        // An unknown prefix is named too, so the pane and the log agree.
        r.domains = vec!["bogus:value".to_string()];
        let ws = warnings_from_row(&r);
        assert!(
            ws.iter().any(|w| w.contains("unrecognised prefix")),
            "{ws:?}"
        );
    }

    #[test]
    fn reversed_private_is_an_inverted_leaf_never_positive() {
        // Issue 040: both documented spellings mean "not in the private set".
        for entry in ["!geoip:private", "geoip:!private"] {
            let mut r = row();
            r.domains = Vec::new();
            r.ips = vec![entry.to_string()];
            let rule = rule_from_row(&r, 0).unwrap();
            assert_eq!(
                items_of(&rule),
                &vec![MI::Not(Box::new(MI::IpCidr {
                    cidrs: Vec::new(),
                    private: true,
                    geo_country: Vec::new(),
                }))],
                "{entry}"
            );
        }
        // Mixing the reversal with another ip entry has no OR encoding in
        // the IR; refuse instead of silently keeping one sense.
        let mut mixed = row();
        mixed.ips = vec!["!geoip:private".to_string(), "geoip:cn".to_string()];
        assert!(rule_from_row(&mixed, 0).is_err());
    }

    #[test]
    fn balancer_tag_is_unsupported() {
        let mut r = row();
        r.balancer_tag = Some("bal".to_string());
        assert!(matches!(
            rule_from_row(&r, 3),
            Err(RouteError::Unsupported(msg)) if msg.contains("balancers deferred")
        ));
        // Balancer is checked before the empty-row rejection.
        let mut bare = row();
        bare.domains = Vec::new();
        bare.outbound_tag = None;
        bare.balancer_tag = Some("bal".to_string());
        assert!(matches!(
            rule_from_row(&bare, 0),
            Err(RouteError::Unsupported(_))
        ));
    }

    #[test]
    fn empty_and_catch_all_rows_rejected() {
        // Only an outbound tag, no conditions: bare catch-all (xray-core 26+
        // rejects conditionless rules).
        let mut r = row();
        r.domains = Vec::new();
        assert!(matches!(
            rule_from_row(&r, 2),
            Err(RouteError::Parse {
                rule_index: 2,
                field: "row",
                ..
            })
        ));
        // Fully empty row.
        let bare = RoutingRule {
            id: "bare".to_string(),
            group_id: None,
            ruleset: None,
            r#type: 0,
            domain_matcher: None,
            domains: Vec::new(),
            ips: Vec::new(),
            inbound_tags: Vec::new(),
            ports: Vec::new(),
            source_ports: Vec::new(),
            network: None,
            protocols: Vec::new(),
            domain_strategy: None,
            outbound_tag: None,
            balancer_tag: None,
            rule_set_file: None,
            rule_set_url: None,
            sort_order: None,
        };
        assert!(matches!(
            rule_from_row(&bare, 5),
            Err(RouteError::Parse {
                rule_index: 5,
                field: "row",
                ..
            })
        ));
        // Conditions without an outbound tag: nothing to route to.
        let mut r = row();
        r.outbound_tag = None;
        assert!(matches!(
            rule_from_row(&r, 1),
            Err(RouteError::Parse {
                rule_index: 1,
                field: "outbound_tag",
                ..
            })
        ));
    }

    #[test]
    fn a_field_with_no_usable_ip_entry_is_refused() {
        // Fail-closed (issue 017): a vanished `ips` condition would make the
        // rule match MORE traffic than the user wrote.
        let mut r = row();
        r.ips = vec!["not-a-cidr".to_string()];
        let err = rule_from_row(&r, 0).expect_err("no usable ip entry");
        assert!(err.to_string().contains("ips"), "{err}");
        let ws = warnings_from_row(&r);
        assert_eq!(ws.len(), 1);
        assert!(ws[0].contains("not-a-cidr"), "warning: {}", ws[0]);
    }

    #[test]
    fn warnings_report_legacy_fields() {
        let mut r = row();
        assert!(
            warnings_from_row(&r).is_empty(),
            "clean row has no warnings"
        );

        r.rule_set_file = Some("geosite.dat".to_string());
        r.rule_set_url = Some("https://example.com/rs.json".to_string());
        r.domain_strategy = Some("IPIfNonMatch".to_string());
        r.protocols = vec!["http".to_string(), "snmp".to_string()];
        r.ips = vec!["999.1.2.3/8".to_string()];
        r.network = Some("tcp,banana".to_string());

        let ws = warnings_from_row(&r);
        assert_eq!(ws.len(), 4, "ip+protocol+network+domain_strategy: {ws:?}");
        assert!(ws.iter().any(|w| w.contains("IPIfNonMatch")));
        assert!(ws.iter().any(|w| w.contains("snmp")));
        assert!(ws.iter().any(|w| w.contains("999.1.2.3/8")));
        assert!(ws.iter().any(|w| w.contains("banana")));
        // Such a row is REFUSED, not silently narrowed (issue 017)…
        assert!(
            rule_from_row(&r, 0).is_err(),
            "unknown tokens must fail the rule closed"
        );
        // …while a clean `tcp` network field still compiles.
        let mut clean = row();
        clean.network = Some("tcp".to_string());
        let rule = rule_from_row(&clean, 0).unwrap();
        assert!(items_of(&rule).contains(&MI::Network(NetworkMask {
            tcp: true,
            udp: false
        })));
    }
}
