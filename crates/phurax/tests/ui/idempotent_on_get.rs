use phurax::prelude::*;

#[service]
struct Orders;

#[controller("/orders")]
impl Orders {
    #[get("/")]
    #[permit_all]
    #[idempotent]
    async fn list(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
