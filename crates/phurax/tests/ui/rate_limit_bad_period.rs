use phurax::prelude::*;

#[service]
struct Login;

#[controller("/login")]
impl Login {
    #[post("/")]
    #[permit_all]
    #[rate_limit(per_day = 10)]
    async fn login(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
