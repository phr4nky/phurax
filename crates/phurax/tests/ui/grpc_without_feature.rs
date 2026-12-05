use phurax::prelude::*;

#[grpc_message]
pub struct Ping {
    #[tag(1)]
    pub text: String,
}

#[service]
struct Echo;

#[grpc("demo.Echo")]
impl Echo {
    #[rpc]
    #[permit_all]
    async fn ping(&self, request: Ping) -> Result<Ping> {
        Ok(request)
    }
}

fn main() {}
