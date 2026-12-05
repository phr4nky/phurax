//! Chooses the database backend behind `phurax::db`.
//!
//! An application enables one database feature. When several are enabled
//! (as `--all-features` does in this workspace), the first in this list wins.

/// Database features, in order of precedence, and whether the backend has
/// transactions (needed by the outbox and idempotent consumers).
const BACKENDS: &[(&str, bool)] = &[
    ("postgres", true),
    ("mysql", true),
    ("sqlite", true),
    ("mssql", true),
    ("oracle", true),
    ("mongodb", true),
    ("cassandra", false),
];

fn main() {
    println!(
        "cargo::rustc-check-cfg=cfg(phurax_db, values(\"postgres\", \"mysql\", \"sqlite\", \"mssql\", \"oracle\", \"mongodb\", \"cassandra\"))"
    );
    println!("cargo::rustc-check-cfg=cfg(phurax_has_db)");
    println!("cargo::rustc-check-cfg=cfg(phurax_db_tx)");
    println!("cargo::rustc-check-cfg=cfg(phurax_db_sqlx)");
    let enabled =
        |f: &str| std::env::var_os(format!("CARGO_FEATURE_{}", f.to_uppercase())).is_some();
    if let Some((name, tx)) = BACKENDS.iter().find(|(f, _)| enabled(f)) {
        println!("cargo::rustc-cfg=phurax_db=\"{name}\"");
        println!("cargo::rustc-cfg=phurax_has_db");
        if *tx {
            println!("cargo::rustc-cfg=phurax_db_tx");
        }
        if matches!(*name, "postgres" | "mysql" | "sqlite") {
            println!("cargo::rustc-cfg=phurax_db_sqlx");
        }
    }
}
