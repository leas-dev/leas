//! Legacy (pre-AEAD) `VMess`: the `alterId > 0` wire that Xray-core dropped
//! but v2ray-core 4.x and sing-box still speak.
//!
//! Authority: `thirdparty/v2ray-core-legacy/proxy/vmess/encoding/client.go`
//! (`EncodeRequestHeader` / `DecodeResponseHeader`), `common/protocol/id.go`.
//!
//! The delta against the AEAD wire is small and entirely in the two headers:
//!
//! * the request header is `idHash` (16 bytes, PLAINTEXT) followed by the same
//!   49+-byte body, encrypted with **AES-128-CFB** under `cmdKey` with the IV
//!   `md5(timestamp_be8 × 4)`. `idHash` is `HMAC-MD5` keyed by an ALTERNATE
//!   ID derived from the UUID (Go `NewAlterIDs`), over the timestamp — never
//!   a plain md5 of the primary UUID;
//! * the response header is **4 plaintext bytes** carried under the response
//!   body's own AES-128-CFB stream (`responseBodyKey`/`responseBodyIV`, both
//!   `md5`-derived here): `[echo][option][0][0]`. The CFB layer covers ONLY
//!   those four bytes — the records after them are the raw AEAD stream
//!   (Go `DecodeResponseHeader` wraps `reader`, `DecodeResponseBody` gets the
//!   unwrapped `reader`).
//!
//! Body records are unchanged AEAD chunks. The option byte carries
//! [`OPTION_LEGACY`] (`chunk | masking | padding`, `0x0d`): the reference
//! legacy client sets the masking and padding bits for every security this
//! client admits (`outbound.go:104-110`, `shouldEnablePadding`), so its size
//! field is `ShakeSizeParser`-masked and every record is padded — the same
//! framing the AEAD path already implements.

use md5::Md5;
use md5::digest::Digest as _;

pub(crate) use crate::crypto::legacy_stream::Aes128Cfb as Cfb;

/// `RequestOptionChunkStream` — `[DEPRECATED 2023-06]` on the AEAD wire, but
/// still set by the reference legacy client (`outbound.go:100`).
pub const OPTION_CHUNK_STREAM: u8 = 0x01;

/// The legacy request's option byte: `chunk | masking | padding`.
///
/// `RequestOptionChunkMasking` (`0x04`) and `RequestOptionGlobalPadding`
/// (`0x08`) are set for AES-128-GCM / ChaCha20-Poly1305 regardless of the
/// AEAD-vs-legacy decision (`outbound.go:104-118`), and those are the only
/// payload securities this client admits — so the byte is constant.
pub const OPTION_LEGACY: u8 = OPTION_CHUNK_STREAM | 0x04 | 0x08;

/// Go `nextID`'s SALTS (`common/protocol/id.go`): the alter-ID chain is
/// `md5(prev ‖ ALTER_SUFFIX)`, re-hashed with the retry suffix appended only
/// in the impossible case the digest reproduces its input.
const ALTER_SUFFIX: &[u8] = b"16167dc8-16b6-4e6d-b8bb-65dd68113a81";
const ALTER_RETRY_SUFFIX: &[u8] = b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2";

/// Go `hashTimestamp(h, t)`: the timestamp is written into the hash FOUR
/// times, then the digest is taken (`encoding/client.go:29-35`). This is the
/// CFB IV, not a MAC.
#[must_use]
pub fn hash_timestamp(ts: i64) -> [u8; 16] {
    let mut h = Md5::new();
    for _ in 0..4 {
        h.update(ts.to_be_bytes());
    }
    h.finalize().into()
}

/// Go `nextID` (`common/protocol/id.go`): `md5(prev ‖ ALTER_SUFFIX)`, and if
/// that digest IS `prev` the hasher absorbs [`ALTER_RETRY_SUFFIX`] and is
/// re-summed — the pathological fixed-point escape, not a second round.
fn next_id(prev: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(prev);
    h.update(ALTER_SUFFIX);
    loop {
        let id: [u8; 16] = h.clone().finalize().into();
        if id != *prev {
            return id;
        }
        h.update(ALTER_RETRY_SUFFIX);
    }
}

/// The FIRST alternate ID of `uuid` (index 1 of Go `NewAlterIDs`) — `0` (the
/// AEAD wire) yields the primary UUID unchanged.
///
/// The legacy wire authenticates with an ALTERNATE ID, never the primary UUID.
/// The reference picks one at random (`AnyValidID`, `account.go:22-27`), and
/// every legacy server with `alterId > 0` accepts indices `1..=its own
/// alterId`: index 1 therefore reaches EVERY such server, while a deeper
/// index misses whenever the client's `alterId` exceeds the server's.
///
/// Deriving a single link also keeps the untrusted config value inert: a
/// `u32::MAX` `alterId` costs exactly one md5, where a chain walk would pin
/// the worker (Go/sing-box truncate to `uint16`).
#[must_use]
pub fn derived_id(uuid: &[u8; 16], alter_id: u32) -> [u8; 16] {
    if alter_id == 0 { *uuid } else { next_id(uuid) }
}

/// The 16-byte plaintext prefix that precedes the CFB-encrypted header.
///
/// `HMAC-MD5(key = id bytes, msg = timestamp_be8)` — Go `DefaultIDHash`
/// (`hmac.New(md5.New, key)`) fed by `serial.WriteUint64(idHash, ts)` and
/// closed with `idHash.Sum(nil)` (`encoding/client.go:80-82`).
///
/// `id` is the [`derived_id`] alternate, NOT the primary UUID.
#[must_use]
pub fn id_hash(id: &[u8; 16], ts: i64) -> [u8; 16] {
    crate::protocol::vmess::keys::hmac_md5(id, &ts.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go reference vectors: `nextID` (`crypto/md5`) and `DefaultIDHash`
    /// (`hmac.New(md5.New, id)` over `ts_be8`), uuid all-zero, alterId 4,
    /// ts 42 — printed by a Go program, not a round trip through this module.
    /// The chain is walked here to pin `next_id` link by link; the client
    /// itself only ever takes the first link.
    #[test]
    fn alter_ids_and_id_hash_match_go() {
        let expect_ids = [
            "74ac967400fd0bcf89862cffff98bd99",
            "3a84e1d4dc898b056fe4dfa31ba24155",
            "d5baea6d9edc0643ad07d766b44625ff",
            "83e3671577143ecb4201deb7ff52e8dc",
        ];
        let expect_hashes = [
            "b106aa88b5617537815b1410c00f7d5c",
            "2703b20cf5fc89f198f8c54f22f41164",
            "cb2ec0c0d93249ce505ff9d4e5947d3b",
            "27ae2a3bfb89642727668ef91bb0677b",
        ];
        let mut id = [0u8; 16];
        for (expect_id, expect_hash) in expect_ids.into_iter().zip(expect_hashes) {
            id = next_id(&id);
            assert_eq!(hex(&id), expect_id, "alter-ID chain");
            assert_eq!(hex(&id_hash(&id, 42)), expect_hash, "HMAC-MD5 idHash");
        }
    }

    /// Index 1 is the pick (it reaches every legacy server) and the untrusted
    /// `alterId` never drives a chain walk — `u32::MAX` is ONE md5, so it
    /// returns immediately and equals the single-link derivation.
    #[test]
    fn derived_id_takes_the_first_link_and_u32_max_costs_one_step() {
        let uuid = [0x42u8; 16];
        let first = next_id(&uuid);
        assert_eq!(derived_id(&uuid, 1), first);
        assert_eq!(derived_id(&uuid, 4), first);
        assert_eq!(derived_id(&uuid, u32::MAX), first, "no unbounded loop");
        assert_eq!(derived_id(&uuid, 0), uuid, "0 = AEAD, primary UUID");
    }

    /// The CFB IV is `md5(ts_be8 × 4)` — unrelated to the idHash.
    #[test]
    fn hash_timestamp_matches_go_helper() {
        assert_eq!(
            hex(&hash_timestamp(0x6000_0000_0000_0000)),
            "9ae35f9fa5bca3fa101e510a5d4402e9"
        );
    }

    fn hex(b: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::with_capacity(b.len() * 2);
        for x in b {
            let _ = write!(out, "{x:02x}");
        }
        out
    }
}
