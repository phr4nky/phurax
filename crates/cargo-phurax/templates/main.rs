use phurax::prelude::*;
use serde::Serialize;

/// Typed configuration from the `[app]` section of phurax.toml.
#[config("app")]
pub struct AppConfig {
    pub greeting: String,
}

#[derive(Serialize)]
pub struct Greeting {
    pub message: String,
}

/// A service: a singleton with injected dependencies.
#[service]
pub struct GreetingService {
    #[inject]
    config: AppConfig,
}

#[controller("/hello")]
impl GreetingService {
    /// Greets the caller.
    #[get("/{name}")]
    #[permit_all]
    async fn hello(&self, name: String) -> Result<Greeting> {
        Ok(Greeting {
            message: format!("{}, {name}!", self.config.greeting),
        })
    }
}

#[application]
async fn main() {
    Phurax::run().await;
}
