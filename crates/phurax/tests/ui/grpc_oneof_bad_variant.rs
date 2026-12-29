use phurax::prelude::*;

#[grpc_oneof]
pub enum Payment {
    #[tag(3)]
    Ibans(Vec<String>),
}

fn main() {}
