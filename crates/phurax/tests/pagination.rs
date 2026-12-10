//! Keyset pagination: sealed cursors that clients cannot read, change, make
//! or carry to another endpoint, user or tenant; `Link` headers.

use std::collections::BTreeSet;

use phurax::PhuraxBuilder;
use phurax::core::Profile;
use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
struct Item {
    id: i64,
    name: String,
}

#[service]
struct Items;

impl Items {
    /// 45 items in id order, the "table" of this test.
    fn after(after: Option<i64>, limit: usize) -> Vec<Item> {
        (1..=45)
            .filter(|id| after.is_none_or(|a| *id > a))
            .take(limit)
            .map(|id| Item {
                id,
                name: format!("item {id}"),
            })
            .collect()
    }
}

#[controller("/items")]
impl Items {
    /// Lists items.
    #[get("/")]
    #[authenticated]
    async fn list(&self, req: PageRequest<i64>) -> Result<Page<Item>> {
        let rows = Self::after(req.after().copied(), req.fetch_limit());
        req.page(rows, |i| i.id)
    }

    #[get("/other")]
    #[authenticated]
    async fn other(&self, req: PageRequest<i64>) -> Result<Page<Item>> {
        let rows = Self::after(req.after().copied(), req.fetch_limit());
        req.page(rows, |i| i.id)
    }

    #[get("/public")]
    #[permit_all]
    async fn public(&self, req: PageRequest<i64>) -> Result<Page<Item>> {
        let rows = Self::after(req.after().copied(), req.fetch_limit());
        req.page(rows, |i| i.id)
    }

    /// A page of other items than the keys came from.
    #[get("/names")]
    #[authenticated]
    async fn names(&self, req: PageRequest<i64>) -> Result<Page<String>> {
        let rows = Self::after(req.after().copied(), req.fetch_limit());
        Ok(req.page(rows, |i| i.id)?.map(|i| i.name))
    }
}

async fn app_with(builder: PhuraxBuilder) -> TestApp {
    TestApp::start_with(builder.extension(TestIdentity)).await
}

async fn app() -> TestApp {
    app_with(Phurax::builder()).await
}

async fn get(app: &TestApp, path: &str, user: Option<&str>) -> reqwest::Response {
    let mut req = reqwest::Client::new().get(app.url(path));
    if let Some(u) = user {
        req = req.header(TEST_USER_HEADER, u);
    }
    req.send().await.unwrap()
}

/// Status, body, `Link` header.
async fn page(app: &TestApp, path: &str, user: Option<&str>) -> (u16, Value, Option<String>) {
    let res = get(app, path, user).await;
    let status = res.status().as_u16();
    let link = res
        .headers()
        .get("link")
        .map(|v| v.to_str().unwrap().to_string());
    (status, res.json().await.unwrap(), link)
}

fn ids(body: &Value) -> Vec<i64> {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_i64().unwrap())
        .collect()
}

fn next(body: &Value) -> String {
    body["next"].as_str().unwrap().to_string()
}

const ALICE: Option<&str> = Some("alice@acme; user");

#[phurax::test]
async fn pages_through_all_items_once() {
    let app = app().await;
    let mut seen = BTreeSet::new();
    let mut sizes = Vec::new();
    let mut path = "/items?limit=20".to_string();
    loop {
        let (status, body, link) = page(&app, &path, ALICE).await;
        assert_eq!(status, 200, "{body}");
        let page_ids = ids(&body);
        sizes.push(page_ids.len());
        for id in page_ids {
            assert!(seen.insert(id), "item {id} twice");
        }
        match link {
            // The next page is where the `Link` header points.
            Some(link) => {
                let (target, rel) = link.split_once(">; ").unwrap();
                assert_eq!(rel, "rel=\"next\"");
                let target = target.strip_prefix('<').unwrap();
                assert_eq!(
                    target,
                    format!("/items?cursor={}&limit=20", next(&body)),
                    "relative, with the effective limit"
                );
                path = target.to_string();
            }
            None => {
                assert!(body["next"].is_null(), "{body}");
                break;
            }
        }
    }
    assert_eq!(sizes, [20, 20, 5]);
    assert_eq!(seen, (1..=45).collect());

    // Default limit (20) without `limit`; the position is not readable.
    let (_, body, _) = page(&app, "/items", ALICE).await;
    assert_eq!(ids(&body).len(), 20);
    assert!(!next(&body).contains("20"));
    // A page of another type than the keyset (mapped items).
    let (status, body, _) = page(&app, "/items/names?limit=2", ALICE).await;
    assert_eq!(status, 200);
    assert_eq!(body["items"], serde_json::json!(["item 1", "item 2"]));
}

#[phurax::test]
async fn link_keeps_other_parameters_encoded() {
    let app = app().await;
    let (status, body, link) = page(
        &app,
        "/items?status=open&q=a%20b+c&limit=3&tag=%3Cx%3E",
        ALICE,
    )
    .await;
    assert_eq!(status, 200);
    let link = link.unwrap();
    assert_eq!(
        link,
        format!(
            "</items?status=open&q=a%20b+c&tag=%3Cx%3E&cursor={}&limit=3>; rel=\"next\"",
            next(&body)
        )
    );
    // Never a host: neither from `Host` nor from `X-Forwarded-Host`.
    let res = reqwest::Client::new()
        .get(app.url("/items?limit=3"))
        .header(TEST_USER_HEADER, ALICE.unwrap())
        .header("x-forwarded-host", "evil.example")
        .send()
        .await
        .unwrap();
    let link = res.headers()["link"].to_str().unwrap();
    assert!(link.starts_with("</items?cursor="), "{link}");
    assert!(
        !link.contains("evil") && !link.contains("127.0.0.1"),
        "{link}"
    );
}

async fn first_cursor(app: &TestApp, path: &str, user: Option<&str>) -> String {
    let (status, body, _) = page(app, path, user).await;
    assert_eq!(status, 200, "{body}");
    next(&body)
}

async fn refused(app: &TestApp, path: &str, user: Option<&str>) {
    let (status, body, link) = page(app, path, user).await;
    assert_eq!(status, 400, "{path}: {body}");
    // One message for every reason: no oracle.
    assert_eq!(
        body["detail"], "invalid or expired cursor: request the first page again without `cursor`",
        "{path}"
    );
    assert!(link.is_none());
}

#[phurax::test]
async fn altered_and_made_up_cursors_are_refused() {
    let app = app().await;
    let cursor = first_cursor(&app, "/items?limit=5", ALICE).await;
    assert_eq!(
        ids(
            &page(&app, &format!("/items?limit=5&cursor={cursor}"), ALICE)
                .await
                .1
        ),
        [6, 7, 8, 9, 10]
    );

    // A changed character at every position.
    for i in 0..cursor.len() {
        let mut bytes = cursor.clone().into_bytes();
        bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
        let altered = String::from_utf8(bytes).unwrap();
        refused(&app, &format!("/items?cursor={altered}"), ALICE).await;
    }
    // Truncated, extended, made up, empty, not base64, oversized.
    for bad in [
        cursor[..cursor.len() - 1].to_string(),
        cursor[..cursor.len() / 2].to_string(),
        format!("{cursor}AA"),
        "AQJkZXYAAAAAAAAAAAAAAAAAAAAAeyJwIjo1LCJ4Ijo5OTk5OTk5OTk5fQ".to_string(),
        String::new(),
        "%00%FF".to_string(),
        "A".repeat(2000),
    ] {
        refused(&app, &format!("/items?cursor={bad}"), ALICE).await;
    }
    // Twice: refused, not "the first one wins".
    let (status, _, _) = page(
        &app,
        &format!("/items?cursor={cursor}&cursor={cursor}"),
        ALICE,
    )
    .await;
    assert_eq!(status, 400);
}

#[phurax::test]
async fn cursors_are_bound_to_endpoint_user_and_tenant() {
    let app = app().await;
    let cursor = first_cursor(&app, "/items?limit=5", ALICE).await;
    let path = format!("/items?cursor={cursor}");
    // The same caller on another endpoint with the same key type.
    refused(&app, &format!("/items/other?cursor={cursor}"), ALICE).await;
    // Another user, the same user in another tenant or without one.
    refused(&app, &path, Some("bob@acme; user")).await;
    refused(&app, &path, Some("alice@globex; user")).await;
    refused(&app, &path, Some("alice; user")).await;
    // Roles do not matter: the same subject and tenant.
    let (status, _, _) = page(&app, &path, Some("alice@acme; user, admin")).await;
    assert_eq!(status, 200);

    // Anonymous cursors stay anonymous.
    let public = first_cursor(&app, "/items/public?limit=5", None).await;
    let (status, body, _) = page(&app, &format!("/items/public?cursor={public}"), None).await;
    assert_eq!(status, 200);
    assert_eq!(ids(&body)[0], 6);
    refused(&app, &format!("/items/public?cursor={public}"), ALICE).await;
    let alices = first_cursor(&app, "/items/public?limit=5", ALICE).await;
    refused(&app, &format!("/items/public?cursor={alices}"), None).await;

    // Another application (another key) does not accept it.
    let other = app_with(Phurax::builder()).await;
    refused(&other, &path, ALICE).await;
}

#[phurax::test]
async fn instances_with_the_same_key_share_cursors() {
    let key = "0123456789abcdef0123456789abcdef0123456789A=";
    let one = app_with(Phurax::builder().set("pagination.keys.p1", key)).await;
    let two = app_with(Phurax::builder().set("pagination.keys.p1", key)).await;
    let cursor = first_cursor(&one, "/items?limit=5", ALICE).await;
    let (status, body, _) = page(&two, &format!("/items?cursor={cursor}"), ALICE).await;
    assert_eq!(status, 200);
    assert_eq!(ids(&body)[0], 6);
}

#[phurax::test]
async fn expired_cursors_are_refused() {
    let app = app_with(Phurax::builder().set("pagination.ttl_secs", 1)).await;
    let cursor = first_cursor(&app, "/items?limit=5", ALICE).await;
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    refused(&app, &format!("/items?cursor={cursor}"), ALICE).await;
}

#[phurax::test]
async fn limits_are_checked_and_capped() {
    let app = app_with(
        Phurax::builder()
            .set("pagination.default_limit", 4)
            .set("pagination.max_limit", 10),
    )
    .await;
    let (_, body, _) = page(&app, "/items", ALICE).await;
    assert_eq!(ids(&body).len(), 4);
    // Above the maximum: lowered to it, and the link says so.
    for limit in ["11", "1000", "99999999999999999999999"] {
        let (status, body, link) = page(&app, &format!("/items?limit={limit}"), ALICE).await;
        assert_eq!(status, 200);
        assert_eq!(ids(&body).len(), 10);
        assert!(link.unwrap().ends_with("&limit=10>; rel=\"next\""));
    }
    for bad in ["0", "-1", "abc", "", "1.5", "%2B5"] {
        let (status, body, _) = page(&app, &format!("/items?limit={bad}"), ALICE).await;
        assert_eq!(status, 400, "limit={bad}");
        assert_eq!(body["detail"], "`limit` is a whole number from 1 to 10");
    }
}

#[phurax::test]
async fn prod_needs_a_key() {
    // Only the pagination extension: other features have prod settings of
    // their own (`db.url`, …).
    let prod = || {
        PhuraxBuilder::bare()
            .profile(Profile::Prod)
            .extension(phurax::pagination::PaginationExtension)
    };
    let err = prod()
        .build()
        .await
        .err()
        .expect("no key in prod")
        .to_string();
    assert!(err.contains("PHURAX_PAGINATION__KEYS__P1"), "{err}");
    // With a key it builds.
    let key = "0123456789abcdef0123456789abcdef0123456789A=";
    let built = prod().set("pagination.keys.p1", key).build().await;
    assert!(built.is_ok(), "{:?}", built.err());
}

#[cfg(feature = "openapi")]
#[phurax::test]
async fn openapi_documents_cursor_limit_and_page() {
    let app = app().await;
    let doc: Value = reqwest::get(app.url("/q/openapi"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let op = &doc["paths"]["/items"]["get"];
    let names: Vec<&str> = op["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["cursor", "limit"]);
    assert!(op["responses"]["400"].is_object());
    let schema = &op["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(schema["required"], serde_json::json!(["items", "next"]));
    assert!(schema["properties"]["items"]["items"]["properties"]["id"].is_object());
    let names = &doc["paths"]["/items/names"]["get"]["responses"]["200"]["content"]["application/json"]
        ["schema"];
    assert_eq!(names["properties"]["items"]["items"]["type"], "string");
}
