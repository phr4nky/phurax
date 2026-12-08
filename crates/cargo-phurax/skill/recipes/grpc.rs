//! Recipe: gRPC, unary and streaming. `cargo phurax add grpc`.
//!
//! Messages are structs; there is no build script. `cargo phurax proto`
//! writes the `.proto` files for clients in other languages. Methods are
//! served on the application's port over HTTP/2, under the same access
//! rules, validation and limits as REST endpoints.

use phurax::prelude::*;

/// Every field has its number: it is the wire contract. Never change or
/// reuse a number. `#[grpc_message]` goes above `#[derive(…)]`.
#[grpc_message]
#[derive(Validate, Clone)]
pub struct NewOrder {
    #[tag(1)]
    #[validate(length(min = 1, max = 40))]
    pub sku: String,
    #[tag(2)]
    #[validate(range(min = 1, max = 1000))]
    pub quantity: u32,
    #[tag(3)]
    pub note: Option<String>,
}

/// An enum: every variant has its number, and one is `= 0` (the value of a
/// field that is not set, and of numbers a newer client sends). In the
/// `.proto` file: `ORDER_STATE_PLACED = 1`.
#[grpc_enum]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OrderState {
    Unspecified = 0,
    Placed = 1,
    Shipped = 2,
}

#[grpc_message]
#[derive(Clone)]
pub struct Order {
    #[tag(1)]
    pub id: String,
    #[tag(2)]
    pub owner: String,
    #[tag(3)]
    pub request: NewOrder,
    #[tag(4)]
    pub state: OrderState,
    /// A map: `map<string, string> labels = 5;`. Keys are String, bool or
    /// integers; `BTreeMap` keeps them sorted.
    #[tag(5)]
    pub labels: std::collections::BTreeMap<String, String>,
}

#[grpc_message]
pub struct Watch {
    #[tag(1)]
    pub after_id: String,
}

#[grpc_message]
pub struct Imported {
    #[tag(1)]
    pub count: u32,
}

#[service]
pub struct OrderService;

#[grpc("shop.v1.Orders")]
impl OrderService {
    /// Unary: `shop.v1.Orders/CreateOrder`.
    #[rpc]
    #[permissions_allowed("orders:write")]
    #[audited]
    async fn create_order(&self, request: NewOrder, principal: Principal) -> Result<Order> {
        Ok(Order {
            id: "o-1".into(),
            owner: principal.subject,
            request,
            state: OrderState::Placed,
            labels: [("channel".to_string(), "grpc".to_string())].into(),
        })
    }

    /// Server streaming. The closure runs while the caller reads and stops
    /// when the caller goes away.
    #[rpc]
    #[permissions_allowed("orders:read")]
    async fn watch(&self, request: Watch, principal: Principal) -> Result<ResponseStream<Order>> {
        Ok(ResponseStream::new(move |out| async move {
            for n in 1..=3 {
                out.send(Order {
                    id: format!("{}-{n}", request.after_id),
                    owner: principal.subject.clone(),
                    request: NewOrder::default(),
                    ..Default::default()
                })
                .await?;
            }
            Ok(())
        }))
    }

    /// Client streaming. Every message is validated and limited in size
    /// before the method sees it.
    #[rpc]
    #[permissions_allowed("orders:write")]
    async fn import(&self, mut request: Streaming<NewOrder>) -> Result<Imported> {
        let mut count = 0;
        while let Some(_order) = request.message().await? {
            count += 1;
        }
        Ok(Imported { count })
    }
}
