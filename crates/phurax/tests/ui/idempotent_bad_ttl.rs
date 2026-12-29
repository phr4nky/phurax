use phurax::prelude::*;

#[service]
struct Orders;

#[controller("/orders")]
impl Orders {
    #[post("/")]
    #[permit_all]
    #[idempotent(ttl_secs = 0)]
    async fn create(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
