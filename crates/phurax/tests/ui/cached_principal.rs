use phurax::prelude::*;

#[service]
struct Profiles;

impl Profiles {
    #[cached(ttl = "5m")]
    async fn me(&self, principal: Principal) -> Result<String> {
        Ok(principal.subject)
    }
}

fn main() {}
