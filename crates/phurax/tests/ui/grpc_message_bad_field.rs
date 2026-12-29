use phurax::prelude::*;

#[grpc_message]
pub struct Ping {
    #[tag(1)]
    pub count: u8,
}

fn main() {}
