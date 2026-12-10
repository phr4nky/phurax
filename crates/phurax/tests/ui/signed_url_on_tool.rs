use phurax::prelude::*;

#[service]
struct Shop;

#[tools]
impl Shop {
    #[tool(read_only)]
    #[signed_url]
    async fn ping(&self) -> Result<String> {
        Ok("pong".into())
    }
}

fn main() {}
