use phurax::prelude::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Typed configuration, read from the `[app]` section of phurax.toml.
#[config("app")]
pub struct AppConfig {
    pub greeting: String,
}

#[derive(Serialize, JsonSchema)]
pub struct Greeting {
    pub message: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct GreetingRequest {
    pub name: String,
}

/// A service: a singleton with injected dependencies.
#[service]
pub struct Greeter {
    #[inject]
    config: AppConfig,
}

impl Greeter {
    fn greet(&self, name: &str) -> Greeting {
        Greeting {
            message: format!("{}, {name}!", self.config.greeting),
        }
    }
}

/// The same service exposed as REST endpoints.
#[controller("/hello")]
impl Greeter {
    /// Greets the caller by name.
    #[get("/{name}")]
    #[permit_all]
    async fn hello(&self, name: String) -> Result<Greeting> {
        if name.trim().is_empty() {
            return Err(Error::bad_request("name must not be empty"));
        }
        Ok(self.greet(&name))
    }

    /// Greets the name from the request body.
    #[post("/")]
    #[permit_all]
    async fn hello_json(&self, Json(req): Json<GreetingRequest>) -> Result<Created<Greeting>> {
        Ok(Created(self.greet(&req.name)))
    }
}

#[application]
async fn main() {
    Phurax::run().await;
}
