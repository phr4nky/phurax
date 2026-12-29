//! The MongoDB Dev Service: `mongo:8.0` as a single-node replica set, so
//! that transactions work in dev and test.

use std::time::Duration;

use mongodb::Client;
use mongodb::bson::{Document, doc};
use mongodb::options::ClientOptions;
use phurax_core::{Config, Error, Result};

/// The replica set name of the Dev Service.
const REPLICA_SET: &str = "rs0";

/// MongoDB's error code when `replSetInitiate` has not run yet.
const NOT_YET_INITIALIZED: i32 = 94;
/// … and when it has (another process initiated it meanwhile).
const ALREADY_INITIALIZED: i32 = 23;

/// The `db.url` of the Dev Service, or `None` if Dev Services are off.
///
/// The container's published port differs from 27017, the port in the
/// replica set configuration, so clients connect with
/// `directConnection=true` instead of discovering the set's members.
pub(crate) async fn dev_url(config: &Config) -> Result<Option<String>> {
    if !phurax_devservices::enabled(config) {
        return Ok(None);
    }
    let image = phurax_devservices::image(config, "mongodb", "mongo:8.0")?;
    let spec = phurax_devservices::DevService::new("mongodb", image, 27017).args([
        "--replSet",
        REPLICA_SET,
        "--bind_ip_all",
    ]);
    let running = phurax_devservices::start(config, &spec).await?;
    let url = format!(
        "mongodb://{}:{}/{}?directConnection=true",
        running.host,
        running.port,
        crate::DEFAULT_DATABASE
    );
    let client = direct_client(&running.host, running.port).await?;
    phurax_devservices::retry(Duration::from_secs(90), || init_replica_set(&client)).await?;
    Ok(Some(url))
}

async fn direct_client(host: &str, port: u16) -> Result<Client> {
    let mut options =
        ClientOptions::parse(format!("mongodb://{host}:{port}/?directConnection=true"))
            .await
            .map_err(|e| Error::config(format!("MongoDB Dev Service: {e}")))?;
    options.server_selection_timeout = Some(Duration::from_secs(5));
    options.connect_timeout = Some(Duration::from_secs(5));
    Client::with_options(options).map_err(|e| Error::config(format!("MongoDB Dev Service: {e}")))
}

/// Initiates the single-node replica set if needed and succeeds once the
/// node is a writable primary.
async fn init_replica_set(client: &Client) -> Result<()> {
    let admin = client.database("admin");
    let not_ready = |e: mongodb::error::Error| {
        Error::config(format!("the MongoDB Dev Service did not become ready: {e}"))
    };
    if let Err(e) = admin.run_command(doc! { "replSetGetStatus": 1 }).await {
        if crate::error_code(&e) != Some(NOT_YET_INITIALIZED) {
            return Err(not_ready(e));
        }
        let config = doc! {
            "_id": REPLICA_SET,
            "members": [{ "_id": 0, "host": "127.0.0.1:27017" }],
        };
        match admin.run_command(doc! { "replSetInitiate": config }).await {
            Ok(_) => tracing::info!("Dev Services: MongoDB replica set initiated"),
            Err(e) if crate::error_code(&e) == Some(ALREADY_INITIALIZED) => {}
            Err(e) => return Err(not_ready(e)),
        }
    }
    let hello: Document = admin
        .run_command(doc! { "hello": 1 })
        .await
        .map_err(not_ready)?;
    if hello.get_bool("isWritablePrimary").unwrap_or(false) {
        Ok(())
    } else {
        Err(Error::config(
            "the MongoDB Dev Service has no primary yet (replica set rs0)",
        ))
    }
}
