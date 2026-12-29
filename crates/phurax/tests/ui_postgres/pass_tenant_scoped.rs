use phurax::prelude::*;

#[derive(Entity)]
#[entity(table = "docs")]
struct Doc {
    id: i64,
    #[tenant]
    tenant: String,
    title: String,
}

#[derive(Entity)]
struct Note {
    #[id]
    key: String,
    text: String,
}

#[service]
struct Docs {
    #[inject]
    docs: Repository<Doc>,
    #[inject]
    notes: Repository<Note>,
}

impl Docs {
    async fn all(&self, tenant: &Tenant) -> Result<Vec<Doc>> {
        let _ = self.notes.list_all().await?;
        self.docs.tenant(tenant).list_all().await
    }
}

fn main() {}
