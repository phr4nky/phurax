use phurax::prelude::*;

#[derive(Default)]
#[service]
struct Catalog;

impl Catalog {
    #[cached(ttl = "5m", store = "redis")]
    async fn price(&self, sku: String) -> Result<u32> {
        Ok(sku.len() as u32)
    }
}

fn main() {}
