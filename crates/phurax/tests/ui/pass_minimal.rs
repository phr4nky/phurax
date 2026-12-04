use phurax::prelude::*;

#[config("app")]
struct AppConfig {
    #[serde(default)]
    name: String,
}

#[service]
struct Users {
    #[inject]
    config: AppConfig,
    #[inject]
    shared: Arc<AppConfig>,
}

#[controller("/users")]
#[permit_all]
impl Users {
    #[get("/")]
    async fn list(&self) -> Result<Vec<String>> {
        Ok(vec![self.config.name.clone(), self.shared.name.clone()])
    }

    #[get("/{org}/{id}")]
    async fn find(&self, id: u64, org: String) -> String {
        format!("{org}/{id}")
    }

    #[delete("/{id}")]
    async fn remove(&self, id: u64) -> Result<()> {
        let _ = id;
        Ok(())
    }
}

fn main() {}
