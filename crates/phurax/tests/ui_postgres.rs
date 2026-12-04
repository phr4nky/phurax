//! Compile-time guarantees of the persistence layer. Run with
//! `cargo test -p phurax --features postgres --test ui_postgres`;
//! regenerate with `TRYBUILD=overwrite`.

#[cfg(not(any(
    feature = "security",
    feature = "redis",
    feature = "openapi",
    feature = "testing",
    feature = "devservices"
)))]
#[test]
fn ui_postgres() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui_postgres/pass_*.rs");
    t.compile_fail("tests/ui_postgres/tenant_scoped_without_tenant.rs");
}
