use phurax::prelude::*;

#[service]
struct Files;

#[controller("/files")]
impl Files {
    #[post("/{id}/delete")]
    #[signed_url]
    async fn delete(&self, id: u32) -> Result<()> {
        let _ = id;
        Ok(())
    }
}

fn main() {}
