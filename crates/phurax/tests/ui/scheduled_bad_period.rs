use phurax::prelude::*;

#[service]
struct Jobs;

#[scheduled]
impl Jobs {
    #[every("5 minutes")]
    async fn cleanup(&self) -> Result<()> {
        Ok(())
    }
}

fn main() {}
