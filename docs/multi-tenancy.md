# Multi-tenancy

Mark the tenant column of an entity and every access must name a tenant:

```rust
#[derive(Entity, Serialize)]
pub struct Document {
    pub id: Uuid,
    #[tenant]
    pub tenant: String,
    pub title: String,
}

#[get("/")]
#[authenticated]
async fn list(&self, tenant: Tenant) -> Result<Vec<Document>> {
    self.docs.tenant(&tenant).list_all().await
}
```

- `self.docs.list_all()` on a tenant-scoped entity **does not compile**
  ("`Document` is tenant-scoped, so it can only be accessed for one tenant").
- `Tenant` only comes from a verified token (`auth.oidc.tenant_claim`): `401` without login,
  `403` without a tenant.
- Every statement is filtered by the tenant column; rows of other tenants are invisible
  (`404`, so their ids are not revealed) and writing a row for another tenant fails with `403`.
- The tenant is compared byte for byte, whatever the collation of the column or collection
  (PostgreSQL also under `COLLATE "C"`, MongoDB with the `simple` collation, both re-checked in
  Rust): tenant `ACME` never reaches rows of `acme`. Scoped MongoDB operations, `find` included,
  filter and sort under the `simple` (binary) collation, whatever the collection's default
  collation.
- The primary key is unique across tenants. When a client may choose the id of a `#[tenant]`
  entity, `persist` answers `409` for an id another tenant already uses, which reveals that the
  id exists. Let the server generate ids (a random UUID) for tenant data, or make the tenant part
  of the key.
- Custom filters are wrapped in parentheses before the tenant filter is added, so an `OR` in
  `find("…")` cannot widen the result to other tenants. Fragments that could leave them (string
  quotes, PostgreSQL/CQL dollar quotes, Oracle `q'…'` quotes, comments) are refused.
