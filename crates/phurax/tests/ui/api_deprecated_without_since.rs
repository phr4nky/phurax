use phurax::prelude::*;

#[service]
struct Users;

#[controller("/v1/users")]
#[permit_all]
#[api_deprecated(sunset = "2027-06-30")]
impl Users {
    #[get("/")]
    async fn list(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
