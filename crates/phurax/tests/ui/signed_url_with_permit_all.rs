use phurax::prelude::*;

#[service]
struct Files;

#[controller("/files")]
impl Files {
    #[get("/{id}")]
    #[signed_url]
    #[permit_all]
    async fn download(&self, id: u32) -> Result<String> {
        Ok(id.to_string())
    }
}

fn main() {}
