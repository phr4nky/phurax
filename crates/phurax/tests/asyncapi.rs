//! The AsyncAPI document lists the topics the application consumes (from
//! `#[incoming]`) and sends to (`[messaging.asyncapi] sends`), with
//! CloudEvents headers when they are on, and nothing about the broker's
//! address or credentials.

use phurax::prelude::*;
use phurax::{Config, Profile};

#[derive(serde::Deserialize)]
pub struct OrderPlaced {
    #[allow(dead_code)]
    pub id: u64,
}

#[service]
struct Shipping;

#[consumer]
impl Shipping {
    #[incoming("orders.placed", group = "shipping")]
    async fn on_order(&self, _order: OrderPlaced) -> Result<()> {
        Ok(())
    }
}

#[test]
fn the_document_describes_consumers_and_producers() {
    let config = Config::from_toml_str(
        r#"
        [app]
        name = "shop"
        [messaging]
        url = "nats://user:s3cr3t@broker.internal:4222"
        [messaging.asyncapi]
        sends = ["invoices.paid"]
        [messaging.cloudevents]
        enabled = true
        source = "/shop"
        "#,
        Profile::Test,
    )
    .unwrap();
    let doc = phurax::messaging::asyncapi_document(&config).unwrap();
    assert_eq!(doc["asyncapi"], "3.0.0");
    assert_eq!(doc["info"]["title"], "shop");
    let placed = &doc["channels"]["orders_placed"];
    assert_eq!(placed["address"], "orders.placed");
    let message = &placed["messages"]["OrderPlaced"];
    assert_eq!(message["payload"]["title"], "OrderPlaced");
    assert_eq!(
        message["headers"]["properties"]["ce_source"]["const"],
        "/shop"
    );
    let op = &doc["operations"]["Shipping__on_order"];
    assert_eq!(op["action"], "receive");
    assert_eq!(op["channel"]["$ref"], "#/channels/orders_placed");
    assert_eq!(op["x-consumer-group"], "shipping");
    assert_eq!(doc["operations"]["send_invoices_paid"]["action"], "send");
    let text = doc.to_string();
    assert!(
        !text.contains("s3cr3t") && !text.contains("broker.internal"),
        "{text}"
    );

    // An invalid topic in `sends` is a startup error.
    let bad =
        Config::from_toml_str("[messaging.asyncapi]\nsends = [\"a..b\"]\n", Profile::Test).unwrap();
    assert!(phurax::messaging::asyncapi_document(&bad).is_err());
}
