use phurax::prelude::*;

/// You answer questions about orders.
#[agent(purpose = "orders", tools = ["order_status"])]
pub struct OrderAgent;

fn main() {}
