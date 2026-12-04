use phurax::prelude::*;

#[service]
struct Docs;

#[controller("/docs")]
impl Docs {
    #[get("/")]
    #[permissions_allowed("documents:*")]
    async fn list(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
