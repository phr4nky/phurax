//! Permissions (`#[permissions_allowed]`, role → permission mapping) and
//! attribute-based policies.

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::{Config, Profile};

struct Document {
    author: &'static str,
}

/// Authors may edit their documents; `documents:edit-any` may edit all.
struct EditDocument;

impl Policy<Document> for EditDocument {
    fn allows(&self, p: &Principal, doc: &Document) -> bool {
        doc.author == p.subject || p.has_permission("documents:edit-any")
    }
}

#[service]
struct Documents;

#[controller("/docs")]
impl Documents {
    #[get("/")]
    #[permissions_allowed("documents:read")]
    async fn list(&self) -> Result<Vec<&'static str>> {
        Ok(vec!["plan"])
    }

    #[delete("/{id}")]
    #[permissions_allowed("documents:delete", "documents:admin")]
    async fn delete(&self, id: u32) -> Result<()> {
        let _ = id;
        Ok(())
    }

    #[put("/{id}")]
    #[authenticated]
    async fn edit(&self, id: u32, principal: Principal) -> Result<()> {
        let doc = Document {
            author: if id == 1 { "alice" } else { "nobody" },
        };
        principal.authorize(&doc, &EditDocument)
    }
}

const CONFIG: &str = r#"
[auth.permissions]
user = ["documents:read"]
editor = ["documents:*"]
"#;

async fn app() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .config(Config::from_toml_str(CONFIG, Profile::Test).unwrap())
            .extension(TestIdentity),
    )
    .await
}

async fn status(app: &TestApp, method: reqwest::Method, path: &str, user: Option<&str>) -> u16 {
    let mut req = reqwest::Client::new().request(method, app.url(path));
    if let Some(u) = user {
        req = req.header(TEST_USER_HEADER, u);
    }
    req.send().await.unwrap().status().as_u16()
}

#[phurax::test]
async fn permissions_come_from_roles() {
    let app = app().await;
    let (get, delete) = (reqwest::Method::GET, reqwest::Method::DELETE);
    assert_eq!(status(&app, get.clone(), "/docs", None).await, 401);
    assert_eq!(
        status(&app, get.clone(), "/docs", Some("nora; guest")).await,
        403
    );
    assert_eq!(
        status(&app, get.clone(), "/docs", Some("bob; user")).await,
        200
    );
    assert_eq!(
        status(&app, delete.clone(), "/docs/7", Some("bob; user")).await,
        403
    );
    // `documents:*` covers `documents:delete`.
    assert_eq!(
        status(&app, delete.clone(), "/docs/7", Some("ed; editor")).await,
        204
    );
    assert_eq!(
        status(&app, get.clone(), "/docs", Some("ed; editor")).await,
        200
    );
}

#[phurax::test]
async fn policies_decide_on_the_resource() {
    let app = app().await;
    let put = reqwest::Method::PUT;
    assert_eq!(
        status(&app, put.clone(), "/docs/1", Some("alice; user")).await,
        204
    );
    assert_eq!(
        status(&app, put.clone(), "/docs/1", Some("bob; user")).await,
        403
    );
    // editors have `documents:*`, which covers `documents:edit-any`.
    assert_eq!(
        status(&app, put.clone(), "/docs/1", Some("ed; editor")).await,
        204
    );
    assert_eq!(
        status(&app, put.clone(), "/docs/2", Some("alice; user")).await,
        403
    );
}
