//! Borrowed input views, output spans, byte ranges, and credits.

use core::fmt;

/// Error returned by checked buffer and credit operations.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BufferError {
    /// A range or arithmetic operation overflowed.
    RangeOverflow,
    /// The requested bytes do not fit in the target buffer.
    TooSmall,
    /// The input slice is shorter than the range.
    OutOfBounds,
    /// A credit balance would exceed its storage or is insufficient.
    CreditInsufficient,
    /// Adding credits would overflow the counter.
    CreditOverflow,
}

impl fmt::Debug for BufferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RangeOverflow => "RangeOverflow",
            Self::TooSmall => "TooSmall",
            Self::OutOfBounds => "OutOfBounds",
            Self::CreditInsufficient => "CreditInsufficient",
            Self::CreditOverflow => "CreditOverflow",
        })
    }
}

/// A validated half-open byte range.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ByteRange {
    start: usize,
    len: usize,
}

impl ByteRange {
    /// Create a range, refusing arithmetic overflow.
    #[must_use]
    pub const fn new(start: usize, len: usize) -> Option<Self> {
        match start.checked_add(len) {
            Some(_) => Some(Self { start, len }),
            None => None,
        }
    }

    /// Start offset.
    #[must_use]
    pub const fn start(self) -> usize {
        self.start
    }

    /// Length in bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Exclusive end offset.
    #[must_use]
    pub const fn end(self) -> usize {
        self.start + self.len
    }

    /// Whether the range is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Return the slice this range denotes, if it fits.
    #[must_use]
    pub fn slice(self, bytes: &[u8]) -> Option<&[u8]> {
        bytes.get(self.start..self.end())
    }

    /// Split this range after `prefix_len` bytes.
    #[must_use]
    pub const fn split_prefix(self, prefix_len: usize) -> Option<(Self, Self)> {
        if prefix_len > self.len {
            return None;
        }
        let suffix_len = self.len - prefix_len;
        match self.start.checked_add(prefix_len) {
            Some(suffix_start) => Some((
                Self {
                    start: self.start,
                    len: prefix_len,
                },
                Self {
                    start: suffix_start,
                    len: suffix_len,
                },
            )),
            None => None,
        }
    }
}

/// Immutable borrowed input view.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BufferView<'a> {
    data: &'a [u8],
}

impl<'a> BufferView<'a> {
    /// Wrap a byte slice.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Borrow the underlying slice.
    #[must_use]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.data
    }

    /// Number of bytes in the view.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether the view is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Return a sub-view for a validated range.
    #[must_use]
    pub fn subrange(&self, range: ByteRange) -> Option<Self> {
        range.slice(self.data).map(Self::new)
    }

    /// Split the view at a byte offset.
    #[must_use]
    pub const fn split_at(&self, mid: usize) -> Option<(Self, Self)> {
        if mid > self.data.len() {
            return None;
        }
        let (left, right) = self.data.split_at(mid);
        Some((Self::new(left), Self::new(right)))
    }

    /// Return the first `n` bytes, if present.
    #[must_use]
    pub fn prefix(&self, n: usize) -> Option<Self> {
        self.data.get(..n).map(Self::new)
    }
}

impl fmt::Debug for BufferView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BufferView").field(&self.data.len()).finish()
    }
}

/// Mutable output span that tracks how many bytes were written.
#[derive(Debug)]
pub struct OutputSpan<'a> {
    buf: &'a mut [u8],
    written: usize,
}

impl<'a> OutputSpan<'a> {
    /// Wrap an output buffer with zero bytes written.
    #[must_use]
    pub const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, written: 0 }
    }

    /// Total capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Bytes written so far.
    #[must_use]
    pub const fn written(&self) -> usize {
        self.written
    }

    /// Remaining writable bytes.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.written
    }

    /// Written bytes as a slice.
    #[must_use]
    pub fn as_written(&self) -> &[u8] {
        &self.buf[..self.written]
    }

    /// All-or-nothing append. Returns [`BufferError::TooSmall`] without writing.
    pub fn try_write(&mut self, bytes: &[u8]) -> Result<usize, BufferError> {
        if bytes.len() > self.remaining() {
            return Err(BufferError::TooSmall);
        }
        let end = self.written + bytes.len();
        self.buf[self.written..end].copy_from_slice(bytes);
        self.written = end;
        Ok(bytes.len())
    }

    /// Append as much as fits and return the count written.
    pub fn write_prefix(&mut self, bytes: &[u8]) -> usize {
        let count = bytes.len().min(self.remaining());
        let end = self.written + count;
        self.buf[self.written..end].copy_from_slice(&bytes[..count]);
        self.written = end;
        count
    }

    /// Reserve `len` bytes, advance the written mark, and return the slice to fill.
    pub fn reserve(&mut self, len: usize) -> Result<&mut [u8], BufferError> {
        if len > self.remaining() {
            return Err(BufferError::TooSmall);
        }
        let start = self.written;
        let end = start + len;
        self.written = end;
        Ok(&mut self.buf[start..end])
    }
}

/// Non-negative byte/credit balance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Credits(u32);

impl Credits {
    /// Create a balance.
    #[must_use]
    pub const fn new(available: u32) -> Self {
        Self(available)
    }

    /// Current balance.
    #[must_use]
    pub const fn available(self) -> u32 {
        self.0
    }

    /// Whether the balance is zero.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Consume credits, returning how many were consumed or failing without change.
    pub const fn try_consume(&mut self, amount: u32) -> Result<u32, BufferError> {
        if amount > self.0 {
            return Err(BufferError::CreditInsufficient);
        }
        self.0 -= amount;
        Ok(amount)
    }

    /// Add credits, refusing overflow.
    pub const fn add(&mut self, amount: u32) -> Result<(), BufferError> {
        match self.0.checked_add(amount) {
            Some(next) => {
                self.0 = next;
                Ok(())
            }
            None => Err(BufferError::CreditOverflow),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BufferError, BufferView, ByteRange, Credits, OutputSpan};

    #[test]
    fn byte_range_and_view_bounds_are_checked() {
        assert!(ByteRange::new(usize::MAX, 1).is_none());
        let range = ByteRange::new(2, 3).expect("range");
        assert_eq!(range.end(), 5);
        assert_eq!(range.slice(b"0123456"), Some(&b"234"[..]));
        assert_eq!(range.slice(b"01"), None);
        assert_eq!(
            range
                .split_prefix(1)
                .map(|(left, right)| (left.len(), right.start())),
            Some((1, 3))
        );
        assert!(range.split_prefix(4).is_none());

        let view = BufferView::new(b"abcdef");
        assert_eq!(view.len(), 6);
        let sub = ByteRange::new(1, 2).expect("range");
        assert_eq!(
            view.subrange(sub).map(|sub_view| sub_view.as_slice()),
            Some(&b"bc"[..])
        );
        assert!(
            view.subrange(ByteRange::new(5, 2).expect("range"))
                .is_none()
        );
        assert!(view.split_at(7).is_none());
        let (left, right) = view.split_at(3).expect("split");
        assert_eq!(
            (left.as_slice(), right.as_slice()),
            (&b"abc"[..], &b"def"[..])
        );
        assert_eq!(view.prefix(0).map(|prefix| prefix.len()), Some(0));
        assert_eq!(view.prefix(9), None);
    }

    #[test]
    fn output_span_preserves_all_or_nothing_and_prefix_limits() {
        let mut storage = [0_u8; 4];
        let mut out = OutputSpan::new(&mut storage);
        assert_eq!(out.capacity(), 4);
        assert_eq!(out.try_write(b"abc"), Ok(3));
        assert_eq!(out.try_write(b"de"), Err(BufferError::TooSmall));
        assert_eq!(out.written(), 3);
        assert_eq!(out.write_prefix(b"xyz"), 1);
        assert_eq!(out.as_written(), b"abcx");
        assert_eq!(out.remaining(), 0);
        assert_eq!(out.try_write(b""), Ok(0));

        let mut reserve_storage = [0_u8; 3];
        let mut reserve_out = OutputSpan::new(&mut reserve_storage);
        let slot = reserve_out.reserve(2).expect("space");
        slot.copy_from_slice(b"hi");
        assert_eq!(reserve_out.as_written(), b"hi");
        assert!(reserve_out.reserve(2).is_err());
    }

    #[test]
    fn credits_refuse_insufficient_and_overflow() {
        let mut credits = Credits::new(3);
        assert_eq!(credits.try_consume(4), Err(BufferError::CreditInsufficient));
        assert_eq!(credits.available(), 3);
        assert_eq!(credits.try_consume(2), Ok(2));
        assert_eq!(credits.available(), 1);
        assert!(!credits.is_empty());
        credits.add(5).expect("fits");
        assert_eq!(credits.available(), 6);
        assert_eq!(credits.add(u32::MAX), Err(BufferError::CreditOverflow));
        assert_eq!(credits.available(), 6);
        let mut empty = Credits::new(0);
        assert!(empty.is_empty());
        assert_eq!(empty.try_consume(1), Err(BufferError::CreditInsufficient));
    }
}
