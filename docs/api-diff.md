# API changes in review

`cargo-phurax api-diff` tells a reviewer, before the merge, what a change does to the API contract
and to its security surface. Save a snapshot once and commit it:

```bash
cargo-phurax api-diff --save api-baseline.json        # [--profile prod]
```

In CI, compare the application with it:

```bash
cargo-phurax api-diff --base api-baseline.json --check   # [--format json]
```

```text
SECURITY: wider access (fails --check)
  security:public:GET /api/users/stats#5e0c1a7fca978112ca1bbdcafac231b3
      now public (was roles admin): anyone can call it without credentials
  security:widened:DELETE /api/users/{id}#b41d9e023e23e8160039594a33894f65
      role(s) support allowed too (was roles admin)
  security:audit:DELETE /api/users/{id}#7c3f06d52e7d2c03a9507ae265ecf5b5
      #[audited] removed: its calls are no longer audit events

BREAKING: existing clients may stop working (fails --check)
  breaking:required:POST /api/users:body.phone#2a98e4c118ac3e7343f016890c510e93
      new required property `phone`
```

- **Security** (listed first): an endpoint, MCP tool, resource, prompt or GraphQL field that became
  public or is new and public; an endpoint that is new for signed links or became one
  (`#[signed_url]`: whoever holds a link calls it without credentials); a rule that lets more
  callers in (a role or permission added to the allow list — any one of them suffices — or roles
  replaced by `#[authenticated]`); a rate limit removed or raised, or a longer window that admits a
  larger burst (`60/min` to `3600/h`); `#[audited]` or a middleware removed; a tool marked
  destructive or no longer `read_only` (`security:writes:tool <name>`).
- **Breaking**: an endpoint removed or its method changed, a path parameter renamed, the success
  status changed, a new required query or header parameter; in a request body a new required
  property, a changed type or a removed enum value; in a response a removed property, a changed
  type or one that may be missing or `null` now; a content type removed. Schemas come from the
  OpenAPI document (feature `openapi`), with `$ref`s followed; a change api-diff does not analyse
  (`oneOf` with data, `allOf`, …) is reported as `breaking:review:…`.
- **Tightened** (listed, never fails): fewer callers allowed, a lower rate limit (lower rate and no
  larger burst). Clients without the new rights get 401/403.
- **Compatible**: new endpoints, optional parameters and properties, new response properties, new
  enum values in a response (with a note: strict clients may reject a value they do not know).
- `--check` fails on security and breaking changes. An intended one is accepted by its key, with a
  reason, in `phurax.toml`. Save a new baseline once the change is released, and remove its
  acceptance then: an accepted key that matches no change is listed as stale and fails `--check`,
  because it would accept the same change again, unreviewed, if it came back later.

  ```toml
  [api_diff.accept]
  "security:public:GET /api/users/stats#5e0c1a7fca978112ca1bbdcafac231b3" = "the status page shows the counts"
  ```

  The key is the change id plus `#` and a 128-bit digest (32 hex digits) of the old and new
  values, exactly as the report prints it (`accept_key` in JSON). An acceptance covers only that
  change: widening the same endpoint again fails `--check` again. An entry without the digest
  accepts nothing, and the report prints the key to use. Keys written by earlier cargo-phurax
  builds had 8 digits and are no longer accepted; `--check` prints the new key.
