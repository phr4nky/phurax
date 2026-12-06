use phurax::prelude::*;

#[derive(Default)]
#[service]
struct Plain;

#[derive(Default)]
#[service]
struct Api;

#[controller("/api")]
impl Api {
    #[get("/")]
    #[permit_all]
    #[with(Plain)]
    async fn index(&self) -> Result<&'static str> {
        Ok("ok")
    }
}

fn main() {}
