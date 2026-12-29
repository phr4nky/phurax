use phurax::prelude::*;

/// You answer questions about orders.
#[agent(tools = ["order_status"])]
pub struct OrderAgent {
    name: String,
}

fn main() {}
