use phurax::prelude::*;

#[service]
struct Shop;

#[tools]
impl Shop {
    #[tool(read_only)]
    #[permit_all]
    async fn ping(&self) -> Result<String> {
        Ok("pong".into())
    }
}

fn main() {}
