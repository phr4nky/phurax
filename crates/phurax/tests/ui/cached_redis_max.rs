use phurax::prelude::*;

#[derive(Default)]
#[service]
struct Catalog;

impl Catalog {
    #[cached(ttl = "5m", max = 100, store = "redis")]
    async fn price(&self, sku: String) -> Result<u32> {
        Ok(sku.len() as u32)
    }

    #[cached(ttl = "5m", store = "disk")]
    async fn stock(&self, sku: String) -> Result<u32> {
        Ok(sku.len() as u32)
    }
}

fn main() {}
