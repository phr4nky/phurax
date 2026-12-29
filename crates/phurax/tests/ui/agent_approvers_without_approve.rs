use phurax::prelude::*;

/// You help with orders.
#[agent(tools = ["cancel_order"], approvers = ["support-lead"])]
pub struct OrderAgent;

fn main() {}
