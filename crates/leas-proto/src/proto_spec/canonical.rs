//! Canonical binary forms for wire-sensitive protocol fields.
//!
//! Each wrapper keeps the canonical string for human-readable formats and the
//! exact bytes for binary formats and identity hashing. A malformed legacy
//! value is kept as `Invalid` so one bad row cannot abort a rekey; ingestion
//! rejects it through `is_valid`.

use std::fmt;
use std::ops::Deref;

use base64::Engine as _;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::urlx::TinyText;
use zeroize::Zeroize;

fn decode_b64(raw: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::prelude::BASE64_URL_SAFE_NO_PAD
        .decode(raw)
        .or_else(|_| base64::prelude::BASE64_STANDARD_NO_PAD.decode(raw))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(raw))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(raw))
        .ok()
}

fn encode_std(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn encode_url_nopad(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

enum TextOrBytes {
    Text(TinyText),
    Bytes(Vec<u8>),
}

fn deserialize_string_or_bytes<'de, D>(deserializer: D) -> Result<TextOrBytes, D::Error>
where
    D: Deserializer<'de>,
{
    struct TextVisitor;
    impl Visitor<'_> for TextVisitor {
        type Value = TextOrBytes;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a canonical string or its raw bytes")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(TextOrBytes::Text(TinyText::from(v)))
        }
        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(TextOrBytes::Text(TinyText::from(v)))
        }
        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            Ok(TextOrBytes::Bytes(v.to_vec()))
        }
    }
    deserializer.deserialize_any(TextVisitor)
}

/// A fixed-length public key with a canonical string spelling.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CanonicalKey<const N: usize> {
    text: SecretString,
    bytes: Option<[u8; N]>,
    url_safe: bool,
}

impl<const N: usize> CanonicalKey<N> {
    #[must_use]
    pub fn parse(raw: &str, url_safe: bool) -> Self {
        let decoded = decode_b64(raw);
        let bytes = decoded.as_deref().and_then(|b| <[u8; N]>::try_from(b).ok());
        let text = bytes.as_ref().map_or_else(
            || raw.to_owned(),
            |b| {
                if url_safe {
                    encode_url_nopad(b)
                } else {
                    encode_std(b)
                }
            },
        );
        Self {
            text: SecretString::new(text),
            bytes,
            url_safe,
        }
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; N], url_safe: bool) -> Self {
        let text = if url_safe {
            encode_url_nopad(&bytes)
        } else {
            encode_std(&bytes)
        };
        Self {
            text: SecretString::new(text),
            bytes: Some(bytes),
            url_safe,
        }
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.bytes.is_some()
    }

    #[must_use]
    pub const fn as_bytes(&self) -> Option<&[u8; N]> {
        self.bytes.as_ref()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.text.exposed()
    }
}

impl<const N: usize> Drop for CanonicalKey<N> {
    fn drop(&mut self) {
        if let Some(bytes) = &mut self.bytes {
            bytes.zeroize();
        }
    }
}

impl<const N: usize> Deref for CanonicalKey<N> {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        self.text.exposed()
    }
}

impl<const N: usize> fmt::Display for CanonicalKey<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text.exposed())
    }
}

impl<const N: usize> fmt::Debug for CanonicalKey<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CanonicalKey").field(&self.text).finish()
    }
}

impl<const N: usize> PartialEq<str> for CanonicalKey<N> {
    fn eq(&self, other: &str) -> bool {
        self.text.exposed() == other
    }
}

impl<const N: usize> PartialEq<&str> for CanonicalKey<N> {
    fn eq(&self, other: &&str) -> bool {
        self.text.exposed() == *other
    }
}

impl<const N: usize> PartialEq<String> for CanonicalKey<N> {
    fn eq(&self, other: &String) -> bool {
        self.text.exposed() == other
    }
}

impl<const N: usize> From<String> for CanonicalKey<N> {
    fn from(raw: String) -> Self {
        Self::parse(&raw, false)
    }
}

impl<const N: usize> From<&str> for CanonicalKey<N> {
    fn from(raw: &str) -> Self {
        Self::parse(raw, false)
    }
}

impl<const N: usize> Serialize for CanonicalKey<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.text.exposed())
        } else if let Some(bytes) = self.bytes {
            serializer.serialize_bytes(&bytes)
        } else {
            serializer.serialize_str(self.text.exposed())
        }
    }
}

impl<'de, const N: usize> Deserialize<'de> for CanonicalKey<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(deserializer)? {
            TextOrBytes::Text(raw) => Ok(Self::parse(&raw, false)),
            TextOrBytes::Bytes(bytes) => {
                let bytes = <[u8; N]>::try_from(bytes)
                    .map_err(|_| de::Error::custom("wrong fixed-key byte length"))?;
                Ok(Self {
                    text: SecretString::new(encode_std(&bytes)),
                    bytes: Some(bytes),
                    url_safe: false,
                })
            }
        }
    }
}

/// Hysteria2 `pinSHA256`: 32 bytes of certificate-DER SHA-256, normalized.
///
/// The URI dialect carries this as hex, optionally with `:`/`-` separators;
/// the reference lowercases and strips the separators before comparing it to
/// the end-entity certificate hash. This type stores the 32 bytes (binary in
/// the `MessagePack` config) and keeps the canonical lowercase hex spelling for
/// human-readable serialization/reconstruction. A malformed legacy value is
/// retained as text with `bytes = None` so the stored row can be judged
/// `config_invalid` instead of failing the DB open.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CertSha256Pin {
    bytes: Option<[u8; 32]>,
    text: SecretString,
}

impl CertSha256Pin {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let mut out = [0_u8; 32];
        let mut len = 0_usize;
        for byte in raw.bytes() {
            if byte == b':' || byte == b'-' {
                continue;
            }
            let nibble = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => {
                    return Self {
                        bytes: None,
                        text: SecretString::new(raw.to_owned()),
                    };
                }
            };
            if len == 64 {
                return Self {
                    bytes: None,
                    text: SecretString::new(raw.to_owned()),
                };
            }
            if len.is_multiple_of(2) {
                out[len / 2] = nibble << 4;
            } else {
                out[len / 2] |= nibble;
            }
            len += 1;
        }
        if len != 64 {
            return Self {
                bytes: None,
                text: SecretString::new(raw.to_owned()),
            };
        }
        let mut text = String::with_capacity(64);
        for byte in out {
            use std::fmt::Write as _;
            write!(text, "{byte:02x}").expect("write! to String cannot fail");
        }
        Self {
            bytes: Some(out),
            text: SecretString::new(text),
        }
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.bytes.is_some()
    }

    #[must_use]
    pub const fn as_bytes(&self) -> Option<&[u8; 32]> {
        self.bytes.as_ref()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.text.exposed()
    }
}

impl Deref for CertSha256Pin {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        self.text.exposed()
    }
}

impl fmt::Display for CertSha256Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text.exposed())
    }
}

impl fmt::Debug for CertSha256Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CertSha256Pin").field(&self.text).finish()
    }
}

impl From<String> for CertSha256Pin {
    fn from(raw: String) -> Self {
        Self::parse(&raw)
    }
}

impl From<&str> for CertSha256Pin {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl Serialize for CertSha256Pin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.text.exposed())
        } else if let Some(bytes) = self.bytes {
            serializer.serialize_bytes(&bytes)
        } else {
            serializer.serialize_str(self.text.exposed())
        }
    }
}

impl<'de> Deserialize<'de> for CertSha256Pin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(deserializer)? {
            TextOrBytes::Text(raw) => Ok(Self::parse(&raw)),
            TextOrBytes::Bytes(bytes) => {
                let bytes = <[u8; 32]>::try_from(bytes)
                    .map_err(|_| de::Error::custom("wrong certificate-pin byte length"))?;
                let mut text = String::with_capacity(64);
                for byte in bytes {
                    use std::fmt::Write as _;
                    write!(text, "{byte:02x}").expect("write! to String cannot fail");
                }
                Ok(Self {
                    bytes: Some(bytes),
                    text: SecretString::new(text),
                })
            }
        }
    }
}

/// REALITY public key: 32 bytes, canonical base64url without padding.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RealityPbk(CanonicalKey<32>);

impl RealityPbk {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        Self(CanonicalKey::parse(raw, true))
    }
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
    #[must_use]
    pub const fn as_bytes(&self) -> Option<&[u8; 32]> {
        self.0.as_bytes()
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Deref for RealityPbk {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for RealityPbk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for RealityPbk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RealityPbk").field(&self.0).finish()
    }
}

impl From<String> for RealityPbk {
    fn from(raw: String) -> Self {
        Self::parse(&raw)
    }
}

impl From<&str> for RealityPbk {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl Serialize for RealityPbk {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> Deserialize<'de> for RealityPbk {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(d)? {
            TextOrBytes::Text(raw) => Ok(Self::parse(&raw)),
            TextOrBytes::Bytes(bytes) => {
                let bytes = <[u8; 32]>::try_from(bytes)
                    .map_err(|_| de::Error::custom("reality key must be 32 bytes"))?;
                Ok(Self(CanonicalKey::from_bytes(bytes, true)))
            }
        }
    }
}

/// TLS SPKI pin: 32-byte SHA-256 digest, canonical standard base64.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SpkiPin(CanonicalKey<32>);

impl SpkiPin {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        Self(CanonicalKey::parse(raw, false))
    }
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
    #[must_use]
    pub const fn as_bytes(&self) -> Option<&[u8; 32]> {
        self.0.as_bytes()
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Deref for SpkiPin {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for SpkiPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for SpkiPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SpkiPin").field(&self.0).finish()
    }
}

impl From<String> for SpkiPin {
    fn from(raw: String) -> Self {
        Self::parse(&raw)
    }
}

impl From<&str> for SpkiPin {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl Serialize for SpkiPin {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> Deserialize<'de> for SpkiPin {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(CanonicalKey::deserialize(d)?))
    }
}

/// REALITY short id: eight bytes, hex, right-padded with zeros.
///
/// The zero id is the empty string; export trims trailing zero bytes, matching
/// mainstream servers' fixed-buffer decode.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ShortId {
    text: TinyText,
    bytes: [u8; 8],
}

impl ShortId {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let decoded = (raw.len() <= 16 && raw.len().is_multiple_of(2))
            .then(|| hex::decode(raw).ok())
            .flatten();
        let Some(decoded) = decoded else {
            return Self {
                text: TinyText::from(raw),
                bytes: [0; 8],
            };
        };
        let mut bytes = [0u8; 8];
        bytes[..decoded.len()].copy_from_slice(&decoded);
        Self {
            text: TinyText::from(minimal_hex(bytes)),
            bytes,
        }
    }

    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.text.len() <= 16
            && self.text.len().is_multiple_of(2)
            && hex::decode(&*self.text).is_ok()
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.bytes == [0; 8]
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.bytes
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

fn minimal_hex(bytes: [u8; 8]) -> String {
    let end = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    let mut out = String::with_capacity(end * 2);
    for b in &bytes[..end] {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

impl Deref for ShortId {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.text
    }
}

impl fmt::Display for ShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text.as_str())
    }
}

impl fmt::Debug for ShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ShortId").field(&self.text).finish()
    }
}

impl From<String> for ShortId {
    fn from(raw: String) -> Self {
        Self::parse(&raw)
    }
}

impl From<&str> for ShortId {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl Serialize for ShortId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.text.as_str())
        } else {
            serializer.serialize_bytes(&self.bytes)
        }
    }
}

impl<'de> Deserialize<'de> for ShortId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(d)? {
            TextOrBytes::Text(raw) => Ok(Self::parse(&raw)),
            TextOrBytes::Bytes(bytes) => {
                let bytes = <[u8; 8]>::try_from(bytes)
                    .map_err(|_| de::Error::custom("short id must be 8 bytes"))?;
                Ok(Self {
                    text: TinyText::from(minimal_hex(bytes)),
                    bytes,
                })
            }
        }
    }
}

/// REALITY ML-DSA-65 verification key: 1952 bytes, canonical base64url.
#[derive(Clone, PartialEq, Eq)]
pub struct Mldsa65Verify {
    text: TinyText,
    bytes: Option<Box<[u8; 1952]>>,
}

impl Mldsa65Verify {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let bytes =
            decode_b64(raw).and_then(|v| <Box<[u8; 1952]>>::try_from(v.into_boxed_slice()).ok());
        let text = bytes
            .as_deref()
            .map_or_else(|| raw.to_owned(), |b| encode_url_nopad(b));
        Self {
            text: TinyText::from(text),
            bytes,
        }
    }
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.bytes.is_some()
    }
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8; 1952]> {
        self.bytes.as_deref()
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl Deref for Mldsa65Verify {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.text
    }
}

impl fmt::Display for Mldsa65Verify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text.as_str())
    }
}

impl fmt::Debug for Mldsa65Verify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Mldsa65Verify").field(&self.text).finish()
    }
}

impl From<String> for Mldsa65Verify {
    fn from(raw: String) -> Self {
        Self::parse(&raw)
    }
}

impl From<&str> for Mldsa65Verify {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl Serialize for Mldsa65Verify {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.text.as_str())
        } else if let Some(bytes) = &self.bytes {
            serializer.serialize_bytes(bytes.as_slice())
        } else {
            serializer.serialize_str(self.text.as_str())
        }
    }
}

impl<'de> Deserialize<'de> for Mldsa65Verify {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(d)? {
            TextOrBytes::Text(raw) => Ok(Self::parse(&raw)),
            TextOrBytes::Bytes(bytes) => {
                let bytes = <Box<[u8; 1952]>>::try_from(bytes.into_boxed_slice())
                    .map_err(|_| de::Error::custom("mldsa65 key must be 1952 bytes"))?;
                Ok(Self {
                    text: TinyText::from(encode_url_nopad(bytes.as_slice())),
                    bytes: Some(bytes),
                })
            }
        }
    }
}

/// A credential string that wipes its allocation on drop.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly expose the credential; callers must not log it.
    #[must_use]
    pub fn exposed(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clear(&mut self) {
        self.0.zeroize();
        self.0.clear();
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.0)
        } else {
            serializer.serialize_bytes(self.0.as_bytes())
        }
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(d)? {
            TextOrBytes::Text(text) => Ok(Self(text.to_string())),
            TextOrBytes::Bytes(bytes) => String::from_utf8(bytes)
                .map(Self)
                .map_err(|_| de::Error::custom("secret string bytes are not UTF-8")),
        }
    }
}

/// A credential byte buffer that wipes its allocation on drop.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    #[must_use]
    pub const fn new(value: Vec<u8>) -> Self {
        Self(value)
    }

    /// Explicitly expose the credential; callers must not log it.
    #[must_use]
    pub fn exposed(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(value: &[u8]) -> Self {
        Self(value.to_vec())
    }
}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&encode_std(&self.0))
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(d)? {
            TextOrBytes::Text(text) => decode_b64(&text)
                .map(Self)
                .ok_or_else(|| de::Error::custom("secret bytes are not base64")),
            TextOrBytes::Bytes(bytes) => Ok(Self(bytes)),
        }
    }
}

/// `WireGuard` key: 32 bytes, canonical standard base64.
///
/// Xray accepts a 64-hex dialect as well; both spellings canonicalize to the
/// same standard-base64 key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WireguardKey(CanonicalKey<32>);

impl WireguardKey {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if raw.len() == 64
            && let Ok(bytes) = hex::decode(raw)
            && let Ok(bytes) = <[u8; 32]>::try_from(bytes)
        {
            return Self(CanonicalKey::from_bytes(bytes, false));
        }
        Self(CanonicalKey::parse(raw, false))
    }
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
    #[must_use]
    pub const fn as_bytes(&self) -> Option<&[u8; 32]> {
        self.0.as_bytes()
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Deref for WireguardKey {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for WireguardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for WireguardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("WireguardKey").field(&self.0).finish()
    }
}

impl PartialEq<str> for WireguardKey {
    fn eq(&self, other: &str) -> bool {
        self.0.as_str() == other
    }
}

impl PartialEq<&str> for WireguardKey {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_str() == *other
    }
}

impl From<String> for WireguardKey {
    fn from(raw: String) -> Self {
        Self::parse(&raw)
    }
}

impl From<&str> for WireguardKey {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl Serialize for WireguardKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> Deserialize<'de> for WireguardKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(d)? {
            TextOrBytes::Text(raw) => Ok(Self::parse(&raw)),
            TextOrBytes::Bytes(bytes) => {
                let bytes = <[u8; 32]>::try_from(bytes)
                    .map_err(|_| de::Error::custom("wireguard key must be 32 bytes"))?;
                Ok(Self(CanonicalKey::from_bytes(bytes, false)))
            }
        }
    }
}

/// A UUID credential that keeps malformed legacy spellings.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UuidText {
    text: TinyText,
    uuid: Option<Uuid>,
}

impl UuidText {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        Uuid::parse_str(raw).map_or_else(
            |_| Self {
                text: TinyText::from(raw),
                uuid: None,
            },
            |uuid| Self {
                text: TinyText::from(uuid.to_string()),
                uuid: Some(uuid),
            },
        )
    }

    #[must_use]
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self {
            text: TinyText::from(uuid.to_string()),
            uuid: Some(uuid),
        }
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.uuid.is_some()
    }

    #[must_use]
    pub const fn as_uuid(&self) -> Option<Uuid> {
        self.uuid
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn clear(&mut self) {
        self.text = TinyText::from("");
        self.uuid = None;
    }
}

impl Drop for UuidText {
    fn drop(&mut self) {
        self.text = TinyText::from("");
        self.uuid = None;
    }
}

impl Deref for UuidText {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.text
    }
}

impl fmt::Display for UuidText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text.as_str())
    }
}

impl fmt::Debug for UuidText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UuidText").field(&self.text).finish()
    }
}

impl From<String> for UuidText {
    fn from(raw: String) -> Self {
        Self::parse(&raw)
    }
}

impl From<&str> for UuidText {
    fn from(raw: &str) -> Self {
        Self::parse(raw)
    }
}

impl PartialEq<str> for UuidText {
    fn eq(&self, other: &str) -> bool {
        self.text.as_str() == other
    }
}

impl PartialEq<&str> for UuidText {
    fn eq(&self, other: &&str) -> bool {
        self.text.as_str() == *other
    }
}

impl PartialEq<String> for UuidText {
    fn eq(&self, other: &String) -> bool {
        self.text.as_str() == other
    }
}

impl From<Uuid> for UuidText {
    fn from(uuid: Uuid) -> Self {
        Self::from_uuid(uuid)
    }
}

impl Serialize for UuidText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.text.as_str())
        } else if let Some(uuid) = self.uuid {
            serializer.serialize_bytes(uuid.as_bytes())
        } else {
            serializer.serialize_str(self.text.as_str())
        }
    }
}

impl<'de> Deserialize<'de> for UuidText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match deserialize_string_or_bytes(d)? {
            TextOrBytes::Text(raw) => Ok(Self::parse(&raw)),
            TextOrBytes::Bytes(bytes) => {
                let uuid = Uuid::from_slice(&bytes)
                    .map_err(|_| de::Error::custom("uuid must be 16 bytes"))?;
                Ok(Self::from_uuid(uuid))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pbk_hex() -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, v) in b.iter_mut().enumerate() {
            *v = u8::try_from(i).expect("fits");
        }
        b
    }

    #[test]
    fn pbk_accepts_padded_and_unpadded_spellings() {
        let raw = pbk_hex();
        let padded = base64::engine::general_purpose::URL_SAFE.encode(raw);
        let bare = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(
            RealityPbk::parse(&padded).as_bytes(),
            RealityPbk::parse(&bare).as_bytes()
        );
        assert_eq!(RealityPbk::parse(&padded).as_str(), bare);
    }

    #[test]
    fn short_id_collapses_trailing_zeroes() {
        assert_eq!(ShortId::parse("01"), ShortId::parse("0100"));
        assert_eq!(ShortId::parse("AB"), ShortId::parse("ab"));
        assert_eq!(ShortId::parse("ab").as_str(), "ab");
        assert!(ShortId::parse("").is_zero());
    }

    #[test]
    fn short_id_rejects_odd_and_oversized() {
        assert!(!ShortId::parse("abc").is_valid());
        assert!(!ShortId::parse("001122334455667788").is_valid());
        assert!(!ShortId::parse("zz").is_valid());
    }

    #[test]
    fn pin_accepts_standard_and_urlsafe() {
        let raw = [0xABu8; 32];
        let std = base64::engine::general_purpose::STANDARD.encode(raw);
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(
            SpkiPin::parse(&std).as_bytes(),
            SpkiPin::parse(&url).as_bytes()
        );
    }

    #[test]
    fn uuid_is_lowercase_and_keeps_invalid_text() {
        assert_eq!(
            UuidText::parse("B831381D-6324-4D53-AD4F-8CDA48B30811").as_str(),
            "b831381d-6324-4d53-ad4f-8cda48b30811"
        );
        assert!(!UuidText::parse("not-a-uuid").is_valid());
        assert_eq!(UuidText::parse("not-a-uuid").as_str(), "not-a-uuid");
    }

    #[test]
    fn json_round_trip_and_invalid_arms() {
        let json = serde_json::to_string(&RealityPbk::parse("!!not-base64!!")).expect("json");
        assert_eq!(
            serde_json::from_str::<RealityPbk>(&json)
                .expect("invalid survives")
                .as_str(),
            "!!not-base64!!"
        );
        assert!(!RealityPbk::parse("Zm9v").is_valid());
        assert!(!SpkiPin::parse("Zm9v").is_valid());
        assert!(!Mldsa65Verify::parse("Zm9v").is_valid());
        assert!(!Mldsa65Verify::parse(&"A".repeat(2600)).is_valid());
    }

    #[test]
    fn wireguard_accepts_64_hex_and_base64() {
        let raw = [0x11u8; 32];
        let hex = hex::encode(raw);
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(
            WireguardKey::parse(&hex).as_bytes(),
            WireguardKey::parse(&b64).as_bytes()
        );
        assert_eq!(WireguardKey::parse(&hex).as_str(), b64);
        assert_eq!(
            serde_json::from_str::<WireguardKey>(&format!("\"{hex}\"")).expect("json hex"),
            WireguardKey::parse(&hex)
        );
    }

    #[test]
    fn secret_wrappers_redact_clear_and_round_trip() {
        let mut secret = SecretString::new("hunter2");
        assert_eq!(format!("{secret:?}"), "SecretString(<redacted>)");
        assert_eq!(secret.exposed(), "hunter2");
        let json = serde_json::to_string(&secret).expect("json");
        assert_eq!(
            serde_json::from_str::<SecretString>(&json)
                .expect("decode")
                .exposed(),
            "hunter2"
        );
        secret.clear();
        assert!(secret.is_empty());

        let bytes = SecretBytes::new(vec![1, 2, 3]);
        assert_eq!(format!("{bytes:?}"), "SecretBytes(<redacted>)");
        assert_eq!(bytes.exposed(), &[1, 2, 3]);
        let encoded = rmp_serde::to_vec_named(&bytes).expect("rmp");
        assert_eq!(
            rmp_serde::from_slice::<SecretBytes>(&encoded)
                .expect("decode")
                .exposed(),
            &[1, 2, 3]
        );
    }

    #[test]
    fn binary_round_trip_uses_raw_bytes() {
        let pbk =
            RealityPbk::parse(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pbk_hex()));
        let bytes = rmp_serde::to_vec_named(&pbk).expect("encode");
        assert_eq!(bytes.len(), 34, "rmp bin8 header + 32 raw key bytes");
        assert_eq!(
            rmp_serde::from_slice::<RealityPbk>(&bytes).expect("decode"),
            pbk
        );
    }
}
