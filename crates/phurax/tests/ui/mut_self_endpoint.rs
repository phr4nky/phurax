use phurax::prelude::*;

#[service]
struct Counter;

#[controller("/counter")]
impl Counter {
    #[post("/")]
    #[permit_all]
    async fn increment(&mut self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
