use phurax::prelude::*;

#[grpc_message]
pub struct Ping {
    #[tag(1)]
    pub text: String,
    pub count: u32,
}

fn main() {}
