//! Recipe: a list endpoint with keyset pagination (`cargo phurax add
//! pagination`).
//!
//! The client gets `{"items": [...], "next": "<cursor>"}` and a
//! `Link: </api/products?cursor=…&limit=20>; rel="next"` header; it sends
//! `?cursor=…` back for the next page. Cursors are sealed (AES-256-GCM):
//! the client cannot read the position, change it, or use it on another
//! endpoint, as another user or tenant, or after `[pagination] ttl_secs`.
//! Any of that is a `400`. Never build your own cursors (base64 of an id,
//! offsets): use `PageRequest`.
//!
//! Production needs a key, the same on every instance:
//! `PHURAX_PAGINATION__KEYS__P1=$(openssl rand -base64 32)`. Rotation: add
//! `p2`, set `[pagination] current = "p2"`, drop `p1` after `ttl_secs`.

use std::sync::Mutex;

use phurax::prelude::*;
use serde::Serialize;

#[derive(Serialize, Clone)]
pub struct Product {
    pub id: i64,
    pub name: String,
    pub tenant: String,
}

#[service]
pub struct Catalog {
    // Stands for a table; see below for the SQL.
    products: Mutex<Vec<Product>>,
}

impl Catalog {
    /// Up to `limit` products of the tenant with an id greater than
    /// `after`, in id order. In SQL, with the values bound, never formatted:
    /// `WHERE tenant = $1 AND id > $2 ORDER BY id LIMIT $3` (for a position
    /// of two columns, `(created_at, id) > ($2, $3) ORDER BY created_at, id`;
    /// the order must be unique, so end it with the id).
    fn after(&self, tenant: &Tenant, after: Option<i64>, limit: usize) -> Vec<Product> {
        let products = self.products.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows: Vec<Product> = products
            .iter()
            .filter(|p| p.tenant == tenant.id() && after.is_none_or(|a| p.id > a))
            .cloned()
            .collect();
        rows.sort_by_key(|p| p.id);
        rows.truncate(limit);
        rows
    }
}

#[controller("/api/products")]
impl Catalog {
    /// Lists the tenant's products, `limit` (default 20, at most 100) at a
    /// time.
    #[get("/")]
    #[authenticated]
    async fn list(&self, tenant: Tenant, req: PageRequest<i64>) -> Result<Page<Product>> {
        // `after()`: the last id of the previous page, `None` on the first.
        // `fetch_limit()` is one more than the page holds: that is how
        // `page` knows whether a next page exists.
        let rows = self.after(&tenant, req.after().copied(), req.fetch_limit());
        // The position of the last item becomes the sealed `next` cursor.
        req.page(rows, |p| p.id)
    }
}
