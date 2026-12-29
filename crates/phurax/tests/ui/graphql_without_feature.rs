use phurax::prelude::*;

#[service]
struct Library;

#[graphql]
impl Library {
    #[query]
    #[permit_all]
    async fn count(&self) -> Result<i32> {
        Ok(0)
    }
}

fn main() {}
