use phurax::prelude::*;

#[grpc_message]
pub struct Checkout {
    #[tag(1)]
    pub id: String,
    #[oneof]
    #[tag(2)]
    pub payment: Option<Payment>,
}

fn main() {}
