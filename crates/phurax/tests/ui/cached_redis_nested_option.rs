use phurax::prelude::*;

#[derive(Default)]
#[service]
struct Catalog;

impl Catalog {
    #[cached(ttl = "5m", store = "redis")]
    async fn price(&self, discount: Option<Option<u32>>) -> Result<u32> {
        Ok(discount.flatten().unwrap_or(0))
    }

    #[cached(ttl = "5m", store = "redis")]
    async fn stock(&self, skus: &[(String, Option<Option<u32>>)]) -> Result<usize> {
        Ok(skus.len())
    }

    // In memory the key is `Hash`/`Eq`, which tells them apart.
    #[cached(ttl = "5m")]
    async fn shipping(&self, zone: Option<Option<u32>>) -> Result<u32> {
        Ok(zone.flatten().unwrap_or(0))
    }
}

fn main() {}
