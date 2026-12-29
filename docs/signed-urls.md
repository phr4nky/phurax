# Signed URLs

A download link in a mail, an `<img src>` in a browser, a file handed to a partner: none of these
can send a token, and a token in a URL ends up in browser histories and logs. A signed URL is a
time-limited link to one endpoint, and nothing more. `cargo-phurax add signed-urls`:

```rust
#[service]
struct Files {
    #[inject]
    links: SignedUrls,
}

#[controller("/files")]
impl Files {
    /// Anyone with a valid link, until it expires.
    #[get("/{id}")]
    #[signed_url]
    async fn download(&self, id: u64, principal: Option<Principal>) -> Result<Bytes> { … }

    #[post("/{id}/share")]
    #[authenticated]
    async fn share(&self, id: u64, principal: Principal) -> Result<String> {
        // "/files/42?exp=1767225600&kid=k1&sub=alice&sig=…": put your public URL in front.
        self.links.sign_for(&principal.subject, &format!("/files/{id}"), Duration::from_secs(3600))
    }
}
```

```toml
[signed_urls]
current = "k1"               # signs new links
max_ttl_secs = 86400         # the longest lifetime of a link (default one day)
# keys from the environment: PHURAX_SIGNED_URLS__KEYS__K1, made by `cargo-phurax signed-url-key k1`
```

- **An access rule like the others:** `#[signed_url]` takes the place of `#[permit_all]` or
  `#[roles_allowed]`, so deny-by-default still holds. It works on `#[get]` endpoints only (a
  compile error elsewhere, and links open with GET or HEAD); it cannot be combined with another
  rule. The Security Dev UI, `cargo-phurax routes` and OpenAPI (`signedUrl` scheme) show it.
- **Signed exactly:** `sig` is an HMAC-SHA256 over the path as the router sees it, byte for byte,
  and every other query parameter, sorted. Another path or endpoint, a changed, added, removed or
  repeated parameter, another spelling (`%37` for `7`, `//`, `..`) breaks the link. Signatures are
  compared in constant time.
- **Short-lived:** `exp` is part of the signature; a link with an expiry further out than
  `max_ttl_secs` is refused even when correctly signed, so lowering it also shortens links already
  handed out.
- **Who it was for:** `sign_for(subject, …)` adds `sub`; the endpoint sees it as the `Principal`
  (no roles, claims `auth = "signed_url"`: `phurax::web::via_signed_url(&principal)` tells it from a
  login), or takes `SignedUrlGrant` for subject, key id and expiry. A link replaces the
  caller's own login on its endpoint and grants nothing on others.
- **No oracle:** every refused link gets the same `403`; the reason (`expired`, `signature does not
  match`, …) goes to the `phurax::audit` log as `signed_url.refused`.
- **Rotation:** links name their key (`kid`). Add a new key, make it `current`, and keep the old
  one until its links have expired. Without keys, dev and test use a random key per run; in prod
  the application does not start.
- Anyone who has a link can use it until it expires: keep lifetimes short, and use it to read,
  never to change state. Responses get `Cache-Control: private` unless the endpoint sets its own.
