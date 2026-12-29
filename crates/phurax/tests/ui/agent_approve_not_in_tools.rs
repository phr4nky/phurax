use phurax::prelude::*;

/// You help with orders.
#[agent(tools = ["find_order"], approve = ["cancel_order"], approvers = ["support-lead"])]
pub struct OrderAgent;

fn main() {}
