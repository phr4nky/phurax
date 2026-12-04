use phurax::prelude::*;

#[service]
struct Admin;

#[controller("/admin")]
impl Admin {
    #[delete("/cache")]
    #[roles_allowed("admin")]
    async fn clear(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
