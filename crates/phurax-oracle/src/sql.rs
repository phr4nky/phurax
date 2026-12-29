//! SQL text for the repository. Only identifiers from `#[derive(Entity)]`
//! (validated at compile time) and numbered placeholders are put into
//! statements; values are always bound.
//!
//! Oracle binds positional parameters by their order in the statement, not
//! by the number in their name, so placeholders are numbered in the order
//! they appear.

/// Quotes an identifier in upper case: unquoted DDL (`CREATE TABLE users`)
/// creates `USERS`, and quoting keeps reserved words usable. `.` separates
/// schema and name. Oracle identifiers cannot contain `"`, so it is dropped
/// rather than escaped.
pub(crate) fn quote(ident: &str) -> String {
    ident
        .split('.')
        .map(|p| {
            let clean: String = p
                .chars()
                .filter(|c| *c != '"' && *c != '\0')
                .collect::<String>()
                .to_uppercase();
            format!("\"{clean}\"")
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// `:from, :from+1, …` (`n` placeholders).
pub(crate) fn placeholders(from: usize, n: usize) -> String {
    (from..from + n)
        .map(|i| format!(":{i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// How often a scoped statement binds the tenant (Oracle binds every
/// placeholder of a SQL statement separately, also a repeated one).
pub(crate) const TENANT_BINDS: usize = 2;

/// The statements of one entity type.
pub(crate) struct Table<'a> {
    pub table: &'a str,
    pub id: &'a str,
    pub columns: &'a [&'a str],
    /// `Some(column)` when the statement is scoped to a tenant.
    pub tenant: Option<&'a str>,
}

impl Table<'_> {
    fn column_list(&self) -> String {
        self.columns
            .iter()
            .map(|c| quote(c))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn select(&self) -> String {
        format!("SELECT {} FROM {}", self.column_list(), quote(self.table))
    }

    /// ` AND <exact match>` / ` WHERE <exact match>`, if scoped; binds the
    /// tenant [`TENANT_BINDS`] times from `:param` on.
    ///
    /// `=` alone is not exact on Oracle: with `NLS_COMP=LINGUISTIC` and a
    /// `_CI`/`_AI` `NLS_SORT` it ignores case or accents. The first
    /// comparison keeps an index on the column usable; the second compares
    /// the bytes (`NLSSORT` with `BINARY` is a `RAW`), whatever the session's
    /// NLS settings.
    fn tenant_filter(&self, param: usize, first: bool) -> String {
        match self.tenant {
            None => String::new(),
            Some(col) => {
                let kw = if first { "WHERE" } else { "AND" };
                let col = quote(col);
                format!(
                    " {kw} ({col} = :{param} AND NLSSORT({col}, 'NLS_SORT=BINARY') = \
                     NLSSORT(:{}, 'NLS_SORT=BINARY'))",
                    param + 1
                )
            }
        }
    }

    fn tenant_binds(&self) -> usize {
        if self.tenant.is_some() {
            TENANT_BINDS
        } else {
            0
        }
    }

    /// Parameters: id, [tenant, tenant].
    pub fn find_by_id(&self) -> String {
        format!(
            "{} WHERE {} = :1{}",
            self.select(),
            quote(self.id),
            self.tenant_filter(2, false)
        )
    }

    /// [`Table::find_by_id`] with the rows locked until the transaction
    /// ends. Parameters: id, [tenant, tenant].
    pub fn find_by_id_for_update(&self) -> String {
        format!("{} FOR UPDATE", self.find_by_id())
    }

    /// Parameters: [tenant, tenant].
    pub fn list_all(&self) -> String {
        format!(
            "{}{} ORDER BY {}",
            self.select(),
            self.tenant_filter(1, true),
            quote(self.id)
        )
    }

    /// Parameters: [tenant, tenant], offset, size.
    pub fn page(&self) -> String {
        let p = 1 + self.tenant_binds();
        format!(
            "{}{} ORDER BY {} OFFSET :{p} ROWS FETCH NEXT :{} ROWS ONLY",
            self.select(),
            self.tenant_filter(1, true),
            quote(self.id),
            p + 1
        )
    }

    /// Parameters: [tenant, tenant]. Scoped, it returns the stored tenant
    /// value with its count (one group: the filter compares the bytes), so
    /// the repository counts only exact matches; a lossy character set can
    /// make the filter match another tenant's id.
    pub fn count(&self) -> String {
        match self.tenant {
            None => format!("SELECT COUNT(*) FROM {}", quote(self.table)),
            Some(col) => format!(
                "SELECT {col}, COUNT(*) FROM {}{} GROUP BY {col}",
                quote(self.table),
                self.tenant_filter(1, true),
                col = quote(col)
            ),
        }
    }

    /// Parameters: all columns in order.
    pub fn insert(&self) -> String {
        format!(
            "INSERT INTO {} ({}) VALUES ({})",
            quote(self.table),
            self.column_list(),
            placeholders(1, self.columns.len())
        )
    }

    /// The columns an update sets: all but the key and the tenant column
    /// (indexes into `columns`).
    pub fn update_columns(&self, tenant_column: Option<&str>) -> Vec<usize> {
        self.columns
            .iter()
            .enumerate()
            .filter(|(_, c)| **c != self.id && Some(**c) != tenant_column)
            .map(|(i, _)| i)
            .collect()
    }

    /// Parameters: the [`Table::update_columns`] values, id, [tenant, tenant].
    /// `None` if there is nothing to set.
    pub fn update(&self, tenant_column: Option<&str>) -> Option<String> {
        let set = self.update_columns(tenant_column);
        if set.is_empty() {
            return None;
        }
        let sets = set
            .iter()
            .enumerate()
            .map(|(n, i)| format!("{} = :{}", quote(self.columns[*i]), n + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let id_param = set.len() + 1;
        Some(format!(
            "UPDATE {} SET {sets} WHERE {} = :{id_param}{}",
            quote(self.table),
            quote(self.id),
            self.tenant_filter(id_param + 1, false)
        ))
    }

    /// Parameters: id, [tenant, tenant].
    pub fn delete(&self) -> String {
        format!(
            "DELETE FROM {} WHERE {} = :1{}",
            quote(self.table),
            quote(self.id),
            self.tenant_filter(2, false)
        )
    }

    /// Parameters: the clause's `bound` values, then [tenant, tenant]. The clause is
    /// parenthesised so that `OR` in it cannot widen the tenant filter.
    pub fn find(&self, clause: &str, bound: usize, order: Option<&str>) -> String {
        let mut sql = format!("{} WHERE ({clause})", self.select());
        sql.push_str(&self.tenant_filter(bound + 1, false));
        if let Some(order) = order {
            sql.push_str(" ORDER BY ");
            sql.push_str(order);
        }
        sql
    }
}

/// Strips a trailing `;` from a plain SQL statement of a migration (Oracle
/// refuses it); PL/SQL blocks and stored code keep theirs.
pub(crate) fn migration_statement(statement: &str) -> &str {
    let s = statement.trim();
    let upper: String = s
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .take(6)
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    let plsql = upper.starts_with("BEGIN")
        || upper.starts_with("DECLARE")
        || ["FUNCTION", "PROCEDURE", "PACKAGE", "TRIGGER", "TYPE"]
            .iter()
            .any(|k| {
                upper.starts_with(&format!("CREATE {k}"))
                    || upper.starts_with(&format!("CREATE OR REPLACE {k}"))
                    || upper.starts_with(&format!("CREATE OR REPLACE EDITIONABLE {k}"))
                    || upper.starts_with(&format!("CREATE OR REPLACE NONEDITIONABLE {k}"))
            });
    if plsql {
        s
    } else {
        s.trim_end_matches(';').trim_end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COLS: &[&str] = &["id", "tenant", "title", "order"];

    fn table(tenant: Option<&'static str>) -> Table<'static> {
        Table {
            table: "app.docs",
            id: "id",
            columns: COLS,
            tenant,
        }
    }

    #[test]
    fn quotes_in_upper_case() {
        assert_eq!(quote("users"), "\"USERS\"");
        assert_eq!(quote("app.users"), "\"APP\".\"USERS\"");
        assert_eq!(quote("we\"ird"), "\"WEIRD\"");
        assert_eq!(quote("größe"), "\"GRÖSSE\"");
    }

    #[test]
    fn unscoped_statements() {
        let t = table(None);
        assert_eq!(
            t.select(),
            r#"SELECT "ID", "TENANT", "TITLE", "ORDER" FROM "APP"."DOCS""#
        );
        assert!(t.find_by_id().ends_with(r#"WHERE "ID" = :1"#));
        assert!(t.list_all().ends_with(r#"FROM "APP"."DOCS" ORDER BY "ID""#));
        assert!(
            t.page()
                .ends_with(r#"ORDER BY "ID" OFFSET :1 ROWS FETCH NEXT :2 ROWS ONLY"#)
        );
        assert_eq!(t.count(), r#"SELECT COUNT(*) FROM "APP"."DOCS""#);
        assert_eq!(
            t.insert(),
            r#"INSERT INTO "APP"."DOCS" ("ID", "TENANT", "TITLE", "ORDER") VALUES (:1, :2, :3, :4)"#
        );
        assert_eq!(
            t.update(None).unwrap(),
            r#"UPDATE "APP"."DOCS" SET "TENANT" = :1, "TITLE" = :2, "ORDER" = :3 WHERE "ID" = :4"#
        );
        assert_eq!(t.delete(), r#"DELETE FROM "APP"."DOCS" WHERE "ID" = :1"#);
    }

    /// The exact tenant filter on `:n` and `:n+1`.
    fn exact(n: usize) -> String {
        format!(
            r#"("TENANT" = :{n} AND NLSSORT("TENANT", 'NLS_SORT=BINARY') = NLSSORT(:{}, 'NLS_SORT=BINARY'))"#,
            n + 1
        )
    }

    #[test]
    fn tenant_filter_on_every_statement() {
        let t = table(Some("tenant"));
        assert!(
            t.find_by_id()
                .ends_with(&format!(r#"WHERE "ID" = :1 AND {}"#, exact(2)))
        );
        assert!(
            t.list_all()
                .ends_with(&format!(r#"WHERE {} ORDER BY "ID""#, exact(1)))
        );
        assert!(t.page().ends_with(&format!(
            r#"WHERE {} ORDER BY "ID" OFFSET :3 ROWS FETCH NEXT :4 ROWS ONLY"#,
            exact(1)
        )));
        // Scoped: the stored tenant value comes back with its count, so the
        // repository counts only exact matches (as it filters rows).
        assert_eq!(
            t.count(),
            format!(
                r#"SELECT "TENANT", COUNT(*) FROM "APP"."DOCS" WHERE {} GROUP BY "TENANT""#,
                exact(1)
            )
        );
        // The tenant column keeps its value.
        assert_eq!(t.update_columns(Some("tenant")), vec![2, 3]);
        assert_eq!(
            t.update(Some("tenant")).unwrap(),
            format!(
                r#"UPDATE "APP"."DOCS" SET "TITLE" = :1, "ORDER" = :2 WHERE "ID" = :3 AND {}"#,
                exact(4)
            )
        );
        assert!(
            t.delete()
                .ends_with(&format!(r#"WHERE "ID" = :1 AND {}"#, exact(2)))
        );
    }

    #[test]
    fn scoped_delete_locks_the_rows_it_checks() {
        let t = table(Some("tenant"));
        assert_eq!(
            t.find_by_id_for_update(),
            format!("{} FOR UPDATE", t.find_by_id())
        );
        assert!(
            t.find_by_id_for_update()
                .contains(&format!(r#"WHERE "ID" = :1 AND {}"#, exact(2)))
        );
    }

    #[test]
    fn tenant_filter_compares_exactly() {
        // `=` alone follows NLS_COMP/NLS_SORT (LINGUISTIC + _CI ignores
        // case): every scoped statement also compares the bytes, and binds
        // the tenant once per placeholder.
        let t = table(Some("tenant"));
        for sql in [
            t.find_by_id(),
            t.list_all(),
            t.page(),
            t.count(),
            t.update(Some("tenant")).unwrap(),
            t.delete(),
            t.find("title = :1", 1, None),
        ] {
            assert!(
                sql.contains(r#"NLSSORT("TENANT", 'NLS_SORT=BINARY') = NLSSORT(:"#),
                "{sql}"
            );
            assert_eq!(sql.matches("NLSSORT(:").count(), 1, "{sql}");
        }
        assert_eq!(TENANT_BINDS, 2);
        assert_eq!(table(None).tenant_binds(), 0);
    }

    #[test]
    fn find_cannot_widen_the_tenant_filter() {
        let t = table(Some("tenant"));
        let sql = t.find("title = :1 OR 1=1", 1, Some("title"));
        assert!(
            sql.ends_with(&format!(
                r#"WHERE (title = :1 OR 1=1) AND {} ORDER BY title"#,
                exact(2)
            )),
            "{sql}"
        );
        let sql = table(None).find("title = :1", 1, None);
        assert!(sql.ends_with("WHERE (title = :1)"), "{sql}");
    }

    #[test]
    fn nothing_to_update() {
        let t = Table {
            table: "t",
            id: "id",
            columns: &["id"],
            tenant: None,
        };
        assert_eq!(t.update(None), None);
    }

    #[test]
    fn migration_statements() {
        assert_eq!(
            migration_statement("CREATE TABLE t (x NUMBER);"),
            "CREATE TABLE t (x NUMBER)"
        );
        assert_eq!(
            migration_statement("BEGIN\n  x := 1;\nEND;"),
            "BEGIN\n  x := 1;\nEND;"
        );
        assert_eq!(
            migration_statement(
                "-- trigger\ncreate or replace trigger t before insert on x begin null; end;"
            ),
            "-- trigger\ncreate or replace trigger t before insert on x begin null; end;"
        );
    }
}
