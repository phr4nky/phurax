use phurax::prelude::*;

#[service]
struct Users;

#[controller("/users")]
impl Users {
    #[get("/")]
    async fn list(&self) -> Result<Vec<String>> {
        Ok(vec![])
    }
}

fn main() {}
