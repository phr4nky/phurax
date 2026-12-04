use phurax::prelude::*;

#[service]
struct Users;

#[controller("/users")]
impl Users {
    #[get("/")]
    #[permit_all]
    #[authenticated]
    async fn list(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
