use phurax::prelude::*;

/// You help with orders.
#[agent(tools = ["cancel_order"], approve = ["cancel_order"])]
pub struct OrderAgent;

fn main() {}
