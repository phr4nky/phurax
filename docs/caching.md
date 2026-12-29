# Caching

`#[cached]` keeps the `Ok` results of an `async fn … -> Result<T>` in memory:

```rust
impl Catalog {
    #[cached(ttl = "5m", max = 10_000)]
    pub async fn product(&self, id: Uuid, tenant: Tenant) -> Result<Product> { … }
}
```

- Every parameter is part of the key, so a `Tenant` parameter keeps tenants apart. A `Principal`
  parameter does not compile: pass what the result really depends on.
- The receiver (`&self`) is not part of the key: one cache per method, shared by all instances of
  the type. That fits components (one per container); a type you build several times with
  different state (a client per tenant) must pass what tells them apart as a parameter.
- Errors are never cached. Concurrent calls with the same key wait for one computation.
- Entries expire after `ttl` (default 1 min); at most `max` (default 10 000) are kept.
- In a generic `impl<T>` each `Self` type has its own cache (`"module::Repo<module::A>::method"`;
  in Redis, its own keys). With `name = "…"` the types share that name, and in Redis its entries:
  leave the name out there. Associated functions without `self` have one cache for all types.
- `phurax::cache::invalidate("module::fn").await` (methods: `"module::Type::method"`; or the
  `name = "…"` you gave) and
  `phurax::cache::invalidate_all().await` empty caches after writes; `/q/dev/caches` shows hit
  rates.

With several instances, `store = "redis"` (feature `redis`) shares one cache between all of them:

```rust
#[cached(ttl = "5m", store = "redis")]
pub async fn product(&self, id: Uuid, tenant: Tenant) -> Result<Product> { … }
```

- Parameters must be `Serialize`, the value `Serialize + DeserializeOwned`. The key is a SHA-256
  hash of the parameters' JSON (not their `Hash`/`Eq` as in memory: values with the same JSON
  share an entry, so key types must not skip fields that tell them apart, and untagged enums
  must not have variants with the same JSON), so e-mail addresses or tenant ids never appear in
  Redis key names, and tenants stay apart as in memory. A parameter type containing
  `Option<Option<_>>` (`None` and `Some(None)` are both `null`) does not compile. Keys are
  `<prefix>:<length of the cache name>:<cache name>:<hash>`, so caches whose names start the same
  never touch each other's keys.
- Values are sealed like sessions: bound to `app.namespace` and the entry's key, and with
  `app.store_secret` an HMAC-SHA256. An entry someone else wrote to the Redis, one moved to another
  key and one that no longer decodes (its type changed in a new release) count as a miss and are
  replaced, so rolling deployments need no cache flush. In prod without `app.store_secret` (and
  without `app.allow_store_without_secret = true`) Redis caches stay off: every call computes its
  value and an error naming the setting is logged.
- If Redis is down, values are computed without the cache: Redis never takes the application
  down with it. `invalidate` removes the entries for every instance, also when called on an
  instance that has not used that cache yet (it then returns `true` for any name and leaves a
  generation key for it). It returns `false` when Redis could not be reached: the old entries may
  then be served until their `ttl`, so call it again. `invalidate_all` also clears caches under the prefix that this instance
  never used. A load that began before it does not store its stale value afterwards (each cache
  keeps a generation counter).

```toml
[cache.redis]
prefix = "phurax:orders:cache"  # default "phurax:<app.namespace>:cache"
max_value_bytes = 1048576   # larger values are returned but not stored
```
