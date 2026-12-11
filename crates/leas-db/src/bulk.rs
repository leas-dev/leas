//! Bounded prepared bulk inserts: one full-width template and one exact tail.

use toasty_core::driver::operation::TypedValue;

use crate::Result;
use crate::error::DatabaseError;

pub const PROTOCOL_WIDTH: usize = 100;
pub const ENDPOINT_WIDTH: usize = 100;

/// A family's fixed statement text and arity. The prefix carries the marker.
pub struct BulkSpec<'a> {
    pub prefix: &'a str,
    pub suffix: &'a str,
    pub cols: usize,
    pub width: usize,
}

/// Buffers one family's bound values and flushes full chunks + the exact tail.
pub struct BulkSink<'a> {
    spec: &'a BulkSpec<'a>,
    values: Vec<TypedValue>,
}

impl<'a> BulkSink<'a> {
    pub fn new(spec: &'a BulkSpec<'a>) -> Self {
        Self {
            spec,
            values: Vec::with_capacity(spec.cols * spec.width),
        }
    }

    pub async fn push(
        &mut self,
        tx: &mut impl toasty::Executor,
        mut row: Vec<TypedValue>,
    ) -> Result<()> {
        if row.len() != self.spec.cols {
            return Err(DatabaseError::Generic(format!(
                "bulk row has {} columns, expected {}",
                row.len(),
                self.spec.cols
            )));
        }
        self.values.append(&mut row);
        if self.values.len() >= self.spec.cols * self.spec.width {
            self.flush(tx).await?;
        }
        Ok(())
    }

    pub async fn finish(&mut self, tx: &mut impl toasty::Executor) -> Result<()> {
        if !self.values.is_empty() {
            self.flush(tx).await?;
        }
        Ok(())
    }

    async fn flush(&mut self, tx: &mut impl toasty::Executor) -> Result<()> {
        let rows = self.values.len() / self.spec.cols;
        let sql = flush_sql(self.spec, rows);
        let mut stmt = toasty::sql::statement(sql);
        for value in self.values.drain(..) {
            stmt = stmt.bind_typed(value.value, value.ty);
        }
        stmt.exec(&mut *tx).await?;
        Ok(())
    }
}

fn flush_sql(spec: &BulkSpec<'_>, rows: usize) -> String {
    let mut sql =
        String::with_capacity(spec.prefix.len() + spec.suffix.len() + rows * spec.cols * 3);
    sql.push_str(spec.prefix);
    for r in 0..rows {
        if r > 0 {
            sql.push(',');
        }
        sql.push('(');
        for c in 0..spec.cols {
            if c > 0 {
                sql.push(',');
            }
            sql.push('?');
        }
        sql.push(')');
    }
    sql.push_str(spec.suffix);
    sql
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_tail_placeholder_count_covers_boundaries() {
        let spec = BulkSpec {
            prefix: "/*leas:prepared*/ INSERT INTO t (a, b) VALUES ",
            suffix: " ON CONFLICT(a) DO NOTHING",
            cols: 2,
            width: 100,
        };
        for rows in [0, 1, 99, 100, 101, 199] {
            let sql = flush_sql(&spec, rows);
            assert_eq!(sql.matches('?').count(), rows * 2, "rows={rows}");
            assert!(sql.contains("/*leas:prepared*/"));
            assert!(sql.ends_with("DO NOTHING"));
        }
    }
}
