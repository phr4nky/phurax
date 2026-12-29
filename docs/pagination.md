# Pagination

Lists are paged by position (keyset), not by offset: a page continues after the last item of the
one before, so inserts and deletes do not shift items between pages, and deep pages cost no more
than the first. `cargo-phurax add pagination`, then:

```rust
#[get("/")]
#[authenticated]
async fn list(&self, tenant: Tenant, req: PageRequest<i64>) -> Result<Page<Product>> {
    // `after()`: the last id of the previous page (`None` on the first one).
    // In SQL: `WHERE tenant = $1 AND id > $2 ORDER BY id LIMIT $3`, values bound.
    let rows = self.products.after(&tenant, req.after().copied(), req.fetch_limit()).await?;
    req.page(rows, |p| p.id)
}
```

```http
GET /api/products?limit=20

200 OK
Link: </api/products?cursor=AQJwMc3o…&limit=20>; rel="next"

{"items": [...], "next": "AQJwMc3o…"}
```

```toml
[pagination]
default_limit = 20   # without `limit`
max_limit = 100      # a larger `limit` is lowered to this
ttl_secs = 3600      # how long a cursor works
current = "p1"       # the key that seals new cursors (optional with one key)
# keys from the environment: PHURAX_PAGINATION__KEYS__P1=$(openssl rand -base64 32)
```

- `K` is the position you choose: an id, or `(created_at, id)` for another order (end it with a
  unique column). `fetch_limit()` is one more than the page holds, so `page` knows whether there
  is a next page: the last page has `"next": null` and no `Link` header, never an empty page
  after it. `Page::map` turns entities into response types.
- Cursors are sealed with AES-256-GCM: clients cannot read the position (it may hold internal ids),
  change it or make one up. A cursor only works on the endpoint (method and route) that issued it,
  on the same path (path parameters such as a project id) with the same other query parameters
  (filters, in any order), for the same subject and tenant, and until it expires. Every other cursor, and one longer than
  1024 characters, is a `400` with the same message, so a client learns nothing about why.
- `limit`: a whole number from 1; above `max_limit` it is lowered (the `Link` header carries the
  limit used); `0`, negative or not a number is a `400`. `cursor` or `limit` twice is a `400`.
- The `Link` header is a relative reference built from the path the client called, never from
  `Host` or `X-Forwarded-Host`; other query parameters are kept (percent-encoded where needed).
- Keys: 32 random bytes in base64, the same on every instance. Rotate by adding a key and making
  it `current`; remove the old one after `ttl_secs`. Without keys dev and test use a random key per
  run; in prod an application with a `PageRequest` endpoint does not start without one.
- OpenAPI lists `cursor` and `limit` and the page schema with the items' schema.
