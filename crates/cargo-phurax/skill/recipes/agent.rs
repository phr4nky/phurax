//! Recipe: an agent that calls your code. `cargo phurax add llm`.
//!
//! An agent is a model that calls `#[tool]` methods until it can answer. Its
//! doc comment is its instructions. It acts with the caller's rights: it is
//! offered only the tools whose access rule the caller passes, so a tool
//! that changes data needs the same rule as the endpoint that would.
//!
//! ```toml
//! [llm.models.claude]
//! provider = "anthropic"
//! model = "claude-opus-5-5"
//!
//! [llm.purposes.order-support]
//! description = "Answers customer questions about their orders"
//! roles = ["support"]
//! ```
//!
//! In tests, `provider = "mock"` calls a tool when the question contains
//! `call:<tool> {json}` and then answers `mock: <tool results>`.

use phurax::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, schemars::JsonSchema)]
pub struct OrderRef {
    /// The order number.
    pub id: u64,
}

#[derive(Serialize)]
pub struct OrderStatus {
    pub id: u64,
    pub status: String,
}

#[service]
#[derive(Default)]
pub struct Orders;

#[tools]
impl Orders {
    /// The status of an order.
    #[tool(read_only)]
    #[roles_allowed("support")]
    async fn order_status(&self, args: OrderRef) -> Result<OrderStatus> {
        Ok(OrderStatus {
            id: args.id,
            status: "shipped".into(),
        })
    }

    /// Cancels an order that has not shipped.
    #[tool(destructive)]
    #[roles_allowed("support-lead")]
    async fn cancel_order(&self, args: OrderRef) -> Result<String> {
        Ok(format!("order {} cancelled", args.id))
    }
}

/// You answer customer questions about their orders. Look an order up before
/// you answer. Cancel an order only when the customer asks for it.
#[agent(purpose = "order-support", tools = ["order_status", "cancel_order"], max_steps = 6)]
pub struct OrderAgent;

#[service]
pub struct SupportDesk {
    #[inject]
    agent: OrderAgent,
}

#[controller("/api/support")]
impl SupportDesk {
    #[post("/agent")]
    #[roles_allowed("support")]
    async fn ask(&self, principal: Principal, question: String) -> Result<String> {
        let reply = self.agent.run(&principal, question).await?;
        Ok(reply.text)
    }
}
