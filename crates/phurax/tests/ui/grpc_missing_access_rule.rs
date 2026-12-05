use phurax::prelude::*;

#[service]
struct Echo;

#[grpc("demo.Echo")]
impl Echo {
    #[rpc]
    async fn ping(&self, request: Ping) -> Result<Ping> {
        Ok(request)
    }
}

fn main() {}
