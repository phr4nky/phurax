use phurax::prelude::*;

#[derive(Default)]
#[service]
struct Timing;

#[middleware]
impl Middleware for Timing {
    fn handle(&self, req: Request, next: Next) -> Result<Response> {
        let _ = (req, next);
        Err(Error::internal(anyhow::anyhow!("x")))
    }
}

fn main() {}
