use phurax::prelude::*;

#[service]
struct Users;

#[controller("/users")]
impl Users {
    #[get("/{id}")]
    #[permit_all]
    async fn find(&self, user_id: u64) -> Result<u64> {
        Ok(user_id)
    }
}

fn main() {}
