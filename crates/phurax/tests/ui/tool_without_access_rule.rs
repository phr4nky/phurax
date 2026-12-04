use phurax::prelude::*;

#[service]
struct Shop;

#[tools]
impl Shop {
    /// Deletes everything.
    #[tool(destructive)]
    async fn wipe(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
