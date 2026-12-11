//! Versioned binary codec and the toasty field adapter for `ProtocolConfig`.
//!
//! The blob is one format byte followed by `rmp-serde`'s named (map) form. A
//! legacy JSON string is accepted only while migrating; the blob writer is the
//! only new writer.

use serde::Serialize;
use serde::de::DeserializeOwned;
use toasty::codegen_support::storage::{CompatibleWith, tag};
use toasty::schema::app::{FieldPrimitive, FieldTy};
use toasty::schema::{Field, Load};
use toasty::stmt::{Assign, Assignment, Expr, IntoExpr, List, Path, Value as StmtValue};

const FORMAT: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("unsupported config codec version {0}")]
    Version(u8),
    #[error("empty config blob")]
    Empty,
    #[error("msgpack: {0}")]
    Msgpack(#[from] rmp_serde::encode::Error),
    #[error("msgpack decode: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
    #[error("legacy config JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("codec expected bytes, got {0:?}")]
    NotBytes(StmtValue),
}

/// Encode a config as `FORMAT || rmp(to_vec_named)`.
///
/// Returns the ONE allocation the codec makes, wrapped in
/// [`zeroize::Zeroizing`], so the buffer holding a Trojan/Shadowsocks
/// password, a VLESS UUID or a REALITY key is wiped when it drops.
///
/// # The boundary (issue 044)
///
/// The old form built this buffer, wiped it on drop, and returned a SECOND,
/// unwipeable `Vec` — the wipe covered a copy nobody used. The returned buffer
/// is now the one that carries the secret. A caller that must hand a plain
/// `Vec` to the driver (toasty's `Value::Bytes`, the bulk binder) copies at
/// that call site; the copy's lifetime belongs to the driver, which is the
/// only owner that can wipe it. Do not wrap a `to_vec()` in `Zeroizing` and
/// call it covered — that is the theatre this replaced.
pub fn encode<T: Serialize>(value: &T) -> Result<zeroize::Zeroizing<Vec<u8>>, CodecError> {
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(256));
    buf.push(FORMAT);
    rmp_serde::encode::write_named(&mut *buf, value)?;
    Ok(buf)
}

/// Decode a versioned blob.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    let Some((&format, body)) = bytes.split_first() else {
        return Err(CodecError::Empty);
    };
    if format != FORMAT {
        return Err(CodecError::Version(format));
    }
    rmp_serde::from_slice(body).map_err(CodecError::from)
}

/// Decode the two stored forms: versioned bytes or a legacy JSON string.
pub fn decode_value<T: DeserializeOwned>(value: &StmtValue) -> Result<T, CodecError> {
    match value {
        StmtValue::Bytes(bytes) => decode(bytes),
        StmtValue::String(text) => serde_json::from_str(text).map_err(CodecError::from),
        other => Err(CodecError::NotBytes(other.clone())),
    }
}

/// A toasty field holding a versioned binary codec blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bin<T>(pub T);

fn expr_of<T: Serialize>(value: &T) -> Expr<Bin<T>> {
    // The driver's `Value::Bytes` owns the bytes from here on; this copy is
    // the boundary the codec cannot reach past (see `encode`'s docs).
    let encoded = encode(value).expect("config codec encode");
    Expr::from_untyped(StmtValue::Bytes(encoded.to_vec()))
}

impl<T> Load for Bin<T>
where
    T: Serialize + DeserializeOwned,
{
    type Output = Self;

    fn ty() -> toasty::stmt::Type {
        toasty::stmt::Type::Bytes
    }

    fn load(value: StmtValue) -> Result<Self, toasty::Error> {
        decode_value(&value)
            .map(Bin)
            .map_err(|e| toasty::Error::from_args(format_args!("config codec: {e}")))
    }

    fn reload(target: &mut Self, value: StmtValue) -> Result<(), toasty::Error> {
        *target = Self::load(value)?;
        Ok(())
    }
}

impl<T: Serialize> IntoExpr<Self> for Bin<T> {
    fn into_expr(self) -> Expr<Self> {
        expr_of(&self.0)
    }

    fn by_ref(&self) -> Expr<Self> {
        expr_of(&self.0)
    }
}

impl<T: Serialize> Assign<Self> for Bin<T> {
    fn into_assignment(self) -> Assignment<Self> {
        toasty::stmt::set(self.into_expr())
    }
}

impl<T> Field for Bin<T>
where
    T: Serialize + DeserializeOwned,
{
    type ExprTarget = Self;
    type Path<Origin> = Path<Origin, Self>;
    type ListPath<Origin> = Path<Origin, List<Self::ExprTarget>>;
    type Update<'a> = ();
    type Inner = Self;

    fn new_path<Origin>(p: Path<Origin, Self>) -> Self::Path<Origin> {
        p
    }

    fn new_list_path<Origin>(p: Path<Origin, List<Self::ExprTarget>>) -> Self::ListPath<Origin> {
        p
    }

    fn new_update(
        _: &mut toasty_core::stmt::Assignments,
        _: toasty_core::stmt::Projection,
    ) -> Self::Update<'_> {
    }

    fn field_ty(storage_ty: Option<toasty::schema::db::Type>) -> FieldTy {
        FieldTy::Primitive(FieldPrimitive {
            ty: toasty::stmt::Type::Bytes,
            storage_ty,
            serialize: None,
        })
    }

    fn key_constraint<Origin>(&self, _: Path<Origin, Self::Inner>) -> Expr<bool> {
        unreachable!("binary fields cannot be foreign keys")
    }
}

impl<T> CompatibleWith<tag::Blob> for Bin<T> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Data {
        a: u32,
        b: Option<String>,
    }

    /// Issue 044: the codec hands back the buffer it made — a `Zeroizing`
    /// allocation — instead of a second, unwipeable copy. A plain `Vec` return
    /// is the defect this pins.
    #[test]
    fn encode_returns_the_zeroizing_buffer_it_made() {
        fn takes_zeroizing(_: &zeroize::Zeroizing<Vec<u8>>) {}
        let encoded = encode(&Data { a: 1, b: None }).expect("encode");
        takes_zeroizing(&encoded);
        assert_eq!(decode::<Data>(&encoded).expect("decode").a, 1);
    }

    #[test]
    fn round_trip_and_legacy_json() {
        let data = Data {
            a: 7,
            b: Some("x".into()),
        };
        let bytes = encode(&data).expect("encode");
        assert_eq!(bytes[0], FORMAT);
        assert_eq!(decode::<Data>(&bytes).expect("decode"), data);
        assert_eq!(
            decode_value::<Data>(&StmtValue::String(r#"{"a":7,"b":"x"}"#.into())).expect("json"),
            data
        );
        assert!(matches!(
            decode::<Data>(&[99]),
            Err(CodecError::Version(99))
        ));
    }
}
