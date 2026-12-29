use phurax::prelude::*;

#[service]
struct Billing;

#[consumer]
impl Billing {
    #[incoming("orders.>")]
    async fn on_order(&self, order: String) -> Result<()> {
        let _ = order;
        Ok(())
    }
}

fn main() {}
