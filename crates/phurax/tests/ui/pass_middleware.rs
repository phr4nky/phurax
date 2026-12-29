use phurax::prelude::*;

#[derive(Default)]
#[service]
struct Timing;

#[middleware(global, order = 1)]
impl Middleware for Timing {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        let response = next.run(req).await;
        Ok(response)
    }
}

#[derive(Default)]
#[service]
struct Header;

#[middleware]
impl Middleware for Header {
    async fn handle(&self, _req: Request, _next: Next) -> Result<Response> {
        Err(Error::forbidden("no"))
    }
}

#[derive(Default)]
#[service]
struct Api;

#[controller("/api")]
#[with(Header)]
impl Api {
    #[get("/")]
    #[permit_all]
    #[with(Timing, Header)]
    async fn index(&self) -> Result<&'static str> {
        Ok("ok")
    }
}

fn main() {}
