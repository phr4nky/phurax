//! Recipe: REST endpoints with configuration, validation, errors, access
//! rules and a policy.
//!
//! Protected endpoints need a way to log in: run `cargo phurax add oidc`
//! once (without it `#[authenticated]` and the other rules do not build).
//! Tests need no login server, see `api_test.rs`.
//!
//! In a project this is `src/main.rs` (or a module of it), followed by:
//!
//! ```ignore
//! #[application]
//! async fn main() {
//!     Phurax::run().await;
//! }
//! ```

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use phurax::prelude::*;
use serde::{Deserialize, Serialize};

/// Typed configuration: the `[shop]` section of phurax.toml. Fields are
/// any type serde can read; a missing key stops the start with a message
/// that names it, unless the field is an `Option`.
#[config("shop")]
pub struct ShopConfig {
    pub currency: String,
    pub max_quantity: u32,
    pub note: Option<String>,
    /// `true` refuses changes (see `ReadOnly` below); absent means `false`.
    pub read_only: Option<bool>,
}

/// Input: validated before the handler runs (422 with the failing fields).
#[derive(Deserialize, Validate)]
pub struct NewOrder {
    #[validate(length(min = 1, max = 40), not_blank)]
    pub sku: String,
    #[validate(range(min = 1, max = 1000))]
    pub quantity: u32,
}

/// Input of a change to an existing order.
#[derive(Deserialize, Validate)]
pub struct QuantityChange {
    #[validate(range(min = 1, max = 1000))]
    pub quantity: u32,
}

#[derive(Serialize, Clone)]
pub struct Order {
    pub id: u64,
    pub sku: String,
    pub quantity: u32,
    pub currency: String,
    pub ordered_by: String,
}

/// A rule that depends on the resource: who may change or cancel an order.
/// Use a policy when an attribute cannot say it ("the owner, or someone with
/// a permission"). Check it on every endpoint that acts on one existing
/// resource, not only on delete.
pub struct MayChange;

impl Policy<Order> for MayChange {
    fn allows(&self, principal: &Principal, order: &Order) -> bool {
        order.ordered_by == principal.subject || principal.has_permission("orders:manage")
    }
}

/// A service: one instance, dependencies injected. Fields without
/// `#[inject]` start from `Default`.
#[service]
pub struct Orders {
    #[inject]
    config: ShopConfig,
    orders: Mutex<Vec<Order>>,
    /// The last id given out. Never `len() + 1`: after a delete that would
    /// give a new order the id of an existing one.
    last_id: AtomicU64,
}

/// Middleware: code around endpoints, as a service with injection. It
/// runs after the endpoint's access rule (refused requests never reach it)
/// and cannot change who the caller is. `#[middleware(global)]` would apply
/// it to every endpoint; here the controller names it with `#[with]`.
#[service]
pub struct ReadOnly {
    #[inject]
    config: ShopConfig,
}

#[middleware]
impl Middleware for ReadOnly {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        if self.config.read_only == Some(true) && req.method() != "GET" {
            // An error becomes the usual problem response.
            return Err(Error::unavailable("orders are read-only right now"));
        }
        Ok(next.run(req).await)
    }
}

#[controller("/api/orders")]
#[with(ReadOnly)]
impl Orders {
    /// Lists the orders.
    #[get("/")]
    #[permissions_allowed("orders:read")]
    async fn list(&self) -> Result<Vec<Order>> {
        Ok(self.orders.lock().unwrap().clone())
    }

    /// One order. `{id}` binds to the parameter of the same name.
    #[get("/{id}")]
    #[permissions_allowed("orders:read")]
    async fn find(&self, id: u64) -> Result<Order> {
        self.orders
            .lock()
            .unwrap()
            .iter()
            .find(|o| o.id == id)
            .cloned()
            .ok_or_else(|| Error::not_found("no such order"))
    }

    /// Changes an order without losing a concurrent change: the client
    /// sends the `ETag` of its GET as `If-Match` (428 without it, 412 when
    /// someone changed the order meanwhile). `ETag::of` is the ETag Phurax
    /// put on the GET of the same JSON; with a version column use
    /// `ETag::from_version(order.version)` and return `Tagged(etag, order)`.
    /// The permission lets clerks in; the policy decides per order (403 for
    /// another clerk's order).
    #[patch("/{id}")]
    #[permissions_allowed("orders:write")]
    #[audited]
    async fn change(
        &self,
        id: u64,
        principal: Principal,
        if_match: IfMatch,
        Json(change): Json<QuantityChange>,
    ) -> Result<Order> {
        let mut orders = self.orders.lock().unwrap();
        let order = orders
            .iter_mut()
            .find(|o| o.id == id)
            .ok_or_else(|| Error::not_found("no such order"))?;
        principal.authorize(&*order, &MayChange)?;
        if_match.check(&ETag::of(order)?)?;
        order.quantity = change.quantity;
        Ok(order.clone())
    }

    /// Places an order. `Principal` is the caller; the JSON body comes last.
    #[post("/")]
    #[permissions_allowed("orders:write")]
    #[audited]
    async fn create(
        &self,
        principal: Principal,
        Json(new): Json<NewOrder>,
    ) -> Result<Created<Order>> {
        // A business rule beyond field validation.
        if new.quantity > self.config.max_quantity {
            return Err(Error::bad_request(format!(
                "at most {} per order",
                self.config.max_quantity
            )));
        }
        let mut orders = self.orders.lock().unwrap();
        let order = Order {
            id: self.last_id.fetch_add(1, Ordering::Relaxed) + 1,
            sku: new.sku,
            quantity: new.quantity,
            currency: self.config.currency.clone(),
            ordered_by: principal.subject,
        };
        orders.push(order.clone());
        Ok(Created(order))
    }

    /// Cancels an order: 204, 404, or 403 from the policy. The attribute
    /// lets every logged-in caller in; the policy decides per order, and a
    /// refusal is written to the audit log.
    #[delete("/{id}")]
    #[authenticated]
    #[audited]
    async fn cancel(&self, id: u64, principal: Principal) -> Result<()> {
        let mut orders = self.orders.lock().unwrap();
        let position = orders
            .iter()
            .position(|o| o.id == id)
            .ok_or_else(|| Error::not_found("no such order"))?;
        principal.authorize(&orders[position], &MayChange)?;
        orders.remove(position);
        Ok(())
    }

    /// Removes all orders: a role instead of a permission.
    #[delete("/")]
    #[roles_allowed("admin")]
    #[audited]
    async fn clear(&self) -> Result<()> {
        self.orders.lock().unwrap().clear();
        Ok(())
    }

    /// Public on purpose: nothing here depends on the caller.
    #[get("/currency")]
    #[permit_all]
    async fn currency(&self) -> Result<String> {
        Ok(self.config.currency.clone())
    }
}
