//! The persisted endpoint identity: a SPECIFIED hash, not a std one.
//!
//! `Endpoint.id` is stored, and it is the key every child row is written
//! against. `std::hash::DefaultHasher` is documented as unspecified across
//! releases, so a toolchain change could re-derive a different id for the same
//! host and silently duplicate a feed row (issue 043). This module therefore
//! owns a frozen, specified function: FNV-1a (64-bit) over the canonical name,
//! a `0xFF` separator and the little-endian `u16` port.
//!
//! # A change here is a RE-KEY, not an identity tweak
//!
//! [`endpoint_identity_is_pinned`] fails if the output for a known input
//! changes. When that happens, do not re-pin the value: bump
//! `schema::rekey`'s trigger (`IDENTITY_VERSION`) so the stored endpoint ids
//! are migrated in the same change, or every new ingest inserts a SECOND row
//! for a server the feed already holds (issue 043).

/// FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Separator between the name and the port. `0xFF` never occurs in UTF-8, so
/// the encoding is unambiguous.
const SEPARATOR: u8 = 0xFF;

/// The specified identity hash of a canonical endpoint name + port.
///
/// Inputs: the DERIVED canonical name (`Endpoint::derive_name` — the DNS name,
/// the IP literal, or empty for an exotic host) and the primary port. FNV-1a
/// is written out here on purpose: its output is part of the wire format this
/// crate persists, so it must not depend on a std or dependency version.
///
/// # Examples
///
/// Known host:port → `stable_hash(host, port)`
/// Exotic config  → `stable_hash("undefined", port)`
#[must_use]
pub fn stable_hash(name: &str, port: u16) -> i64 {
    fnv_parts(&[name.as_bytes()], port)
}

/// The same identity over `sub_domain`/`domain` without allocating the
/// reconstructed `sub_domain.domain` name. Must stay byte-identical to
/// `stable_hash` over that name (pinned below).
#[must_use]
pub fn stable_hash_dns(domain: &str, sub_domain: &str, port: u16) -> i64 {
    if sub_domain.is_empty() {
        stable_hash(domain, port)
    } else {
        fnv_parts(&[sub_domain.as_bytes(), b".", domain.as_bytes()], port)
    }
}

fn fnv_parts(parts: &[&[u8]], port: u16) -> i64 {
    let mut hash = FNV_OFFSET_BASIS;
    let mut feed = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    };
    for part in parts {
        for &byte in *part {
            feed(byte);
        }
    }
    feed(SEPARATOR);
    for byte in port.to_le_bytes() {
        feed(byte);
    }
    hash.cast_signed()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The GOLDEN identity: these values are stored in `endpoints.id`, so a
    /// different output is a migration, never a new hash (issue 043).
    #[test]
    fn endpoint_identity_is_pinned() {
        assert_eq!(
            stable_hash("example.com", 443),
            -3_456_495_722_642_871_021,
            "endpoint id derivation changed — this is a re-key decision"
        );
        assert_eq!(
            stable_hash("198.51.100.9", 443),
            8_849_384_011_069_637_932,
            "endpoint id derivation changed — this is a re-key decision"
        );
    }

    #[test]
    fn dns_parts_identity_matches_name_identity() {
        assert_eq!(
            stable_hash_dns("example.com", "", 443),
            stable_hash("example.com", 443)
        );
        assert_eq!(
            stable_hash_dns("example.com", "www", 443),
            stable_hash("www.example.com", 443)
        );
    }

    /// The separator + port encoding is part of the pin: two names that would
    /// concatenate to the same bytes must not collide.
    #[test]
    fn name_and_port_are_framed() {
        assert_ne!(stable_hash("a", 1), stable_hash("a\x01", 0));
        assert_ne!(stable_hash("", 0), stable_hash("", 1));
    }
}
