use phurax::prelude::*;

#[derive(serde::Serialize, serde::Deserialize)]
struct SendInvoice {
    id: i64,
}

#[service]
struct Billing;

#[tasks]
impl Billing {
    #[task]
    async fn send_invoice(&self, task: SendInvoice) -> Result<()> {
        let _ = task.id;
        Ok(())
    }
}

fn main() {}
