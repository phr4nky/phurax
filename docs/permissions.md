# Permissions and policies

Roles say who someone is; permissions say what they may do. Map roles to permissions in
`phurax.toml` (or read them from a token claim with `auth.oidc.permissions_claim = "scope"`;
token values ending in `*` are ignored unless `auth.oidc.permissions_claim_wildcards = true`) and
require them per endpoint:

```toml
[auth.permissions]
admin  = ["*"]
editor = ["documents:*"]          # covers documents:read, documents:delete, …
user   = ["documents:read"]
```

```rust
#[delete("/{id}")]
#[permissions_allowed("documents:delete")]
async fn delete(&self, id: Uuid) -> Result<()> { … }
```

Decisions that depend on the resource – "only the author may edit" – are policies: small, named,
unit-testable types. A denial is answered with `403` and logged with the policy's name:

```rust
struct EditDocument;

impl Policy<Document> for EditDocument {
    fn allows(&self, p: &Principal, doc: &Document) -> bool {
        doc.author == p.subject || p.has_permission("documents:edit-any")
    }
}

#[put("/{id}")]
#[authenticated]
async fn edit(&self, id: Uuid, principal: Principal, body: Json<Edit>) -> Result<Document> {
    let doc = self.docs.find_by_id(id).await?;
    principal.authorize(&doc, &EditDocument)?;
    …
}
```

Required permissions are concrete names; a wildcard in `#[permissions_allowed]` is a compile error,
so a typo can never grant more than intended.
