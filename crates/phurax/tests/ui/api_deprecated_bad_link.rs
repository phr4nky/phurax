use phurax::prelude::*;

#[service]
struct Users;

#[controller("/v1/users")]
impl Users {
    #[get("/")]
    #[permit_all]
    #[api_deprecated(since = "2026-12-01", link = "http://api.example.com/migrate")]
    async fn list(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
