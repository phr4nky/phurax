//! Multi-tenancy against a real Postgres (Dev Service). Skipped without Docker.

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Entity, Serialize, Clone)]
#[entity(table = "docs")]
struct Doc {
    id: Uuid,
    #[tenant]
    tenant: String,
    title: String,
}

#[derive(Deserialize)]
struct NewDoc {
    title: String,
}

#[service]
struct Docs {
    #[inject]
    docs: Repository<Doc>,
}

#[controller("/docs")]
#[authenticated]
impl Docs {
    #[get("/")]
    async fn list(&self, tenant: Tenant) -> Result<Vec<Doc>> {
        self.docs.tenant(&tenant).list_all().await
    }

    #[get("/{id}")]
    async fn get(&self, id: Uuid, tenant: Tenant) -> Result<Doc> {
        self.docs.tenant(&tenant).get(&id).await
    }

    #[post("/")]
    async fn create(&self, tenant: Tenant, Json(new): Json<NewDoc>) -> Result<Created<Doc>> {
        let doc = Doc {
            id: Uuid::new_v4(),
            tenant: tenant.id().to_string(),
            title: new.title,
        };
        Ok(Created(self.docs.tenant(&tenant).persist(&doc).await?))
    }

    /// Tries to write a row for another tenant: must be refused.
    #[post("/foreign")]
    async fn create_foreign(
        &self,
        tenant: Tenant,
        Json(new): Json<NewDoc>,
    ) -> Result<Created<Doc>> {
        let doc = Doc {
            id: Uuid::new_v4(),
            tenant: format!("not-{tenant}"),
            title: new.title,
        };
        Ok(Created(self.docs.tenant(&tenant).persist(&doc).await?))
    }

    #[put("/{id}")]
    async fn rename(&self, id: Uuid, tenant: Tenant, Json(new): Json<NewDoc>) -> Result<Doc> {
        let doc = Doc {
            id,
            tenant: tenant.id().to_string(),
            title: new.title,
        };
        self.docs.tenant(&tenant).update(&doc).await
    }

    #[delete("/{id}")]
    async fn delete(&self, id: Uuid, tenant: Tenant) -> Result<()> {
        if self.docs.tenant(&tenant).delete_by_id(&id).await? {
            Ok(())
        } else {
            Err(Error::not_found("Doc not found"))
        }
    }

    /// A careless clause with `OR`: the tenant filter must still hold.
    #[get("/search/{title}")]
    async fn search(&self, title: String, tenant: Tenant) -> Result<Vec<Doc>> {
        self.docs
            .tenant(&tenant)
            .find("title = $1 OR true")
            .bind(title)
            .all()
            .await
    }
}

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[phurax::test]
async fn tenants_are_isolated() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let app = TestApp::start_with(
        Phurax::builder()
            .set("app.name", "phurax-tests")
            .set("db.migrations", "tests/migrations")
            .extension(TestIdentity),
    )
    .await;
    let run = Uuid::new_v4().simple().to_string();
    let acme = format!("ann@acme-{run}; user");
    let globex = format!("bob@globex-{run}; user");
    let http = reqwest::Client::new();
    let send = |req: reqwest::RequestBuilder, who: &str| {
        req.header(TEST_USER_HEADER, who.to_string()).send()
    };

    // acme creates a document.
    let created = send(
        http.post(app.url("/docs"))
            .json(&serde_json::json!({ "title": "secret plan" })),
        &acme,
    )
    .await
    .unwrap();
    assert_eq!(
        created.status(),
        201,
        "{}",
        created.text().await.unwrap_or_default()
    );
    let doc: serde_json::Value = created.json().await.unwrap();
    let id = doc["id"].as_str().unwrap().to_string();
    assert_eq!(doc["tenant"], format!("acme-{run}"));

    // globex sees nothing of it.
    let list: Vec<serde_json::Value> = send(http.get(app.url("/docs")), &globex)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list.is_empty(), "{list:?}");
    for (req, expected) in [
        (http.get(app.url(&format!("/docs/{id}"))), 404),
        (
            http.put(app.url(&format!("/docs/{id}")))
                .json(&serde_json::json!({ "title": "stolen" })),
            404,
        ),
        (http.delete(app.url(&format!("/docs/{id}"))), 404),
    ] {
        assert_eq!(send(req, &globex).await.unwrap().status(), expected);
    }
    let found: Vec<serde_json::Value> = send(http.get(app.url("/docs/search/anything")), &globex)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        found.is_empty(),
        "OR in the clause widened the tenant filter: {found:?}"
    );

    // Writing a row of another tenant is refused.
    let foreign = send(
        http.post(app.url("/docs/foreign"))
            .json(&serde_json::json!({ "title": "x" })),
        &acme,
    )
    .await
    .unwrap();
    assert_eq!(foreign.status(), 403);

    // A user without a tenant cannot use tenant data at all.
    assert_eq!(
        send(http.get(app.url("/docs")), "carl; user")
            .await
            .unwrap()
            .status(),
        403
    );

    // acme still has its document, unchanged, and can delete it.
    let mine: Vec<serde_json::Value> = send(http.get(app.url("/docs")), &acme)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0]["title"], "secret plan");
    let all: Vec<serde_json::Value> = send(http.get(app.url("/docs/search/whatever")), &acme)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(all.len(), 1, "the clause applies only within the tenant");
    assert_eq!(
        send(http.delete(app.url(&format!("/docs/{id}"))), &acme)
            .await
            .unwrap()
            .status(),
        204
    );
}
