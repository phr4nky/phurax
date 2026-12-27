# Conditional requests

`GET` responses get an `ETag` without any code, and a client that already has the current
version gets `304 Not Modified` without the body. Updates check `If-Match`, so two clients
editing the same resource cannot overwrite each other's changes.

```toml
[http.etags]
enabled = true                  # default
max_body_bytes = 1048576        # larger bodies get no automatic ETag
```

```rust
#[get("/{id}")]
#[roles_allowed("editor")]
async fn get(&self, id: i64) -> Result<Tagged<Doc>> {
    let doc = self.docs.find(id).await?;
    Ok(Tagged(ETag::from_version(doc.version), doc))    // or return `doc`: ETag = hash of the body
}

#[put("/{id}")]
#[roles_allowed("editor")]
async fn update(&self, id: i64, if_match: IfMatch, Json(doc): Json<Doc>) -> Result<Tagged<Doc>> {
    let current = self.docs.find(id).await?;
    if_match.check(&ETag::from_version(current.version))?;   // 428 without If-Match, 412 if stale
    let saved = self.docs.update(id, doc).await?;
    Ok(Tagged(ETag::from_version(saved.version), saved))
}
```

- **Automatic ETags:** a `200` answer to `GET`/`HEAD` with a complete body up to `max_body_bytes`
  and no `ETag` of its own gets a strong one: SHA-256 of the body, 128 bits in base64url.
  `ETag::of(&value)` computes the same tag for a value, so an update can check `If-Match`
  without a version column. Streams (Server-Sent Events, WebSockets), larger bodies, error
  responses and other methods are left alone.
- **`If-None-Match`:** weak comparison, lists and `*` as in RFC 9110. A match gives `304` with
  the `ETag` and caching headers but no body. A malformed header is ignored, so the full
  response is sent. A response that sets a cookie is always sent in full.
- **`If-Match`:** take an `IfMatch` parameter and call `check(&current)`. A missing header is a
  `428`. A changed resource, a weak tag or a malformed header is a `412` problem response.
  `check_if_present` lets requests without `If-Match` through. OpenAPI lists the header and
  both responses.
- **Your own ETags:** `ETag::from_version(n)`, `ETag::from_bytes(…)` or `ETag::new("…")`, which
  accepts only characters allowed in an entity tag, so the header cannot be broken. Return
  `Tagged(etag, value)` or put the `etag` in a response tuple. `If-None-Match` is checked
  against that ETag too.
- **Caching is unchanged:** ETags make revalidation cheap, but they don't make anything cacheable.
  `Cache-Control` stays the handler's, and responses to requests with `Authorization` keep
  `no-store`. An automatic ETag is a hash of the body: anyone who sees the header can check a
  guess of a short body. Turn it off with `enabled = false` (which also turns off `304`) if
  headers are logged where bodies are not.
