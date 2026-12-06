use phurax::prelude::*;

#[derive(Default)]
#[service]
struct Timing;

#[middleware(order = 3)]
impl Middleware for Timing {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        Ok(next.run(req).await)
    }
}

fn main() {}
