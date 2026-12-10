use phurax::prelude::*;

#[service]
struct Users;

#[controller("/v1/users")]
impl Users {
    #[get("/")]
    #[permit_all]
    #[api_deprecated(since = "2027-06-30", sunset = "2027-01-01")]
    async fn list(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
