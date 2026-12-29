use phurax::prelude::*;

#[derive(Entity)]
struct Doc {
    id: i64,
    #[tenant]
    tenant: String,
}

#[service]
struct Docs {
    #[inject]
    docs: Repository<Doc>,
}

impl Docs {
    async fn all(&self) -> Result<Vec<Doc>> {
        self.docs.list_all().await
    }
}

fn main() {}
