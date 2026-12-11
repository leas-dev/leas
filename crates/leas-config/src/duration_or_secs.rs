use std::ops::Deref;
use std::time::Duration;

use serde::Serialize;
use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::ser::Serializer;

/// A `Duration` that deserializes from either an integer (seconds) or a
/// human duration string (`"5s"`, `"1h"`, etc.). Always serializes as a
/// human duration string for forward-compatibility.
///
/// This provides backward compatibility for config files that still use raw
/// integers (the previous schema).
#[derive(Debug, Clone)]
pub struct DurationOrSecs(pub Duration);

impl Deref for DurationOrSecs {
    type Target = Duration;

    fn deref(&self) -> &Duration {
        &self.0
    }
}

impl std::ops::DerefMut for DurationOrSecs {
    fn deref_mut(&mut self) -> &mut Duration {
        &mut self.0
    }
}

impl From<Duration> for DurationOrSecs {
    fn from(d: Duration) -> Self {
        Self(d)
    }
}

/// Parse a human duration string (`"5s"`, `"1h 30m"`, `"3days"`).
///
/// The accepted grammar is jiff's ISO 8601 / friendly duration format.
/// Calendar units (months, years) are refused: config durations are uniform
/// timeouts, and converting them would need an arbitrary reference date.
pub fn parse_duration(text: &str) -> Result<Duration, jiff::Error> {
    let span: jiff::Span = text.trim().parse()?;
    let signed = span.to_duration(jiff::SpanRelativeTo::days_are_24_hours())?;
    Duration::try_from(signed)
}

/// Render a `Duration` in jiff's friendly form (`"5s"`, `"1h 30m"`, `"72h"`).
#[must_use]
pub fn format_duration(duration: Duration) -> String {
    jiff::SignedDuration::try_from(duration).map_or_else(
        |_| format!("{}s", duration.as_secs()),
        |signed| format!("{signed:#}"),
    )
}

impl Serialize for DurationOrSecs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format_duration(self.0))
    }
}

impl<'de> Deserialize<'de> for DurationOrSecs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DurationOrSecsVisitor;

        impl Visitor<'_> for DurationOrSecsVisitor {
            type Value = DurationOrSecs;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(
                    "a duration as integer seconds or human duration string (e.g. \"5s\", \"1h\")",
                )
            }

            fn visit_u64<E: de::Error>(self, secs: u64) -> Result<DurationOrSecs, E> {
                Ok(DurationOrSecs(Duration::from_secs(secs)))
            }

            fn visit_i64<E: de::Error>(self, secs: i64) -> Result<DurationOrSecs, E> {
                let secs = u64::try_from(secs)
                    .map_err(|_| de::Error::custom("negative duration not supported"))?;
                Ok(DurationOrSecs(Duration::from_secs(secs)))
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<DurationOrSecs, E> {
                let d = parse_duration(s)
                    .map_err(|e| de::Error::custom(format!("invalid duration string: {e}")))?;
                Ok(DurationOrSecs(d))
            }
        }

        deserializer.deserialize_any(DurationOrSecsVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_integer_seconds() {
        let result: DurationOrSecs = serde_json::from_str("5").unwrap();
        assert_eq!(result.0, Duration::from_secs(5));
    }

    #[test]
    fn deserialize_human_duration_string() {
        let result: DurationOrSecs = serde_json::from_str(r#""5s""#).unwrap();
        assert_eq!(result.0, Duration::from_secs(5));

        let result: DurationOrSecs = serde_json::from_str(r#""1h""#).unwrap();
        assert_eq!(result.0, Duration::from_hours(1));
    }

    #[test]
    fn serialize_as_string() {
        let d = DurationOrSecs(Duration::from_secs(5));
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(json, r#""5s""#);
    }

    #[test]
    fn legacy_humantime_strings_still_parse() {
        // "3days" is what humantime wrote for the 72 h log-TTL default, so a
        // config saved by the previous writer must keep loading.
        for (text, secs) in [
            ("3days", 259_200),
            ("72h", 259_200),
            ("1h 30m", 5_400),
            ("2m 0s", 120),
        ] {
            let parsed: DurationOrSecs = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(parsed.0, Duration::from_secs(secs), "{text}");
        }
    }

    #[test]
    fn serialization_uses_jiff_friendly_form() {
        let d = DurationOrSecs(Duration::from_hours(72));
        assert_eq!(serde_json::to_string(&d).unwrap(), r#""72h""#);
        assert_eq!(format_duration(Duration::from_secs(90)), "1m 30s");
    }

    #[test]
    fn calendar_units_are_refused() {
        for text in ["1M", "1month", "1y", "1year"] {
            assert!(
                serde_json::from_str::<DurationOrSecs>(&format!("\"{text}\"")).is_err(),
                "{text} must not load as a config duration"
            );
        }
    }
}
