//! `#[api_deprecated]`: `Deprecation`, `Sunset` and `Link` headers on every
//! response of a deprecated endpoint, `410 Gone` after the sunset only with
//! `[http.deprecation] enforce_sunset`, untouched endpoints, and access rules
//! that still apply.

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax_http::response::IntoResponse;

#[service]
struct UsersV1;

#[controller("/v1")]
impl UsersV1 {
    #[get("/users")]
    #[permit_all]
    #[api_deprecated(
        since = "2026-12-01",
        sunset = "2099-12-31",
        link = "https://api.example.com/migrate/v2"
    )]
    async fn users(&self) -> impl IntoResponse {
        // A link the handler sets itself stays.
        (
            [("link", "</v2/users>; rel=\"successor-version\"")],
            "v1 users",
        )
    }

    #[get("/retired")]
    #[permit_all]
    #[api_deprecated(since = "2020-01-01", sunset = "2021-01-01", link = "/docs/migrate")]
    async fn retired(&self) -> Result<&'static str> {
        Ok("still here")
    }

    #[get("/private")]
    #[authenticated]
    #[api_deprecated(since = "2026-12-01", sunset = "2099-12-31")]
    async fn private(&self) -> Result<&'static str> {
        Ok("secret")
    }

    #[get("/current")]
    #[permit_all]
    async fn current(&self) -> Result<&'static str> {
        Ok("current")
    }
}

/// Every endpoint of a deprecated controller is deprecated; its own
/// attribute wins.
#[service]
struct Legacy;

#[controller("/legacy")]
#[permit_all]
#[api_deprecated(since = "2026-01-15")]
impl Legacy {
    #[get("/a")]
    async fn a(&self) -> Result<&'static str> {
        Ok("a")
    }

    #[get("/b")]
    #[api_deprecated(since = "2026-02-01", sunset = "2099-12-31")]
    async fn b(&self) -> Result<&'static str> {
        Ok("b")
    }
}

async fn app(enforce: bool) -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("http.deprecation.enforce_sunset", enforce)
            .extension(TestIdentity),
    )
    .await
}

async fn get(app: &TestApp, path: &str) -> reqwest::Response {
    reqwest::get(app.url(path)).await.unwrap()
}

fn header<'a>(res: &'a reqwest::Response, name: &str) -> Option<&'a str> {
    res.headers().get(name).map(|v| v.to_str().unwrap())
}

#[phurax::test]
async fn deprecated_endpoints_carry_the_headers() {
    let app = app(false).await;
    let res = get(&app, "/v1/users").await;
    assert_eq!(res.status(), 200);
    // RFC 9745: a structured-field date, Unix seconds of 2026-12-01.
    assert_eq!(header(&res, "deprecation"), Some("@1796083200"));
    // RFC 8594: an IMF-fixdate.
    assert_eq!(
        header(&res, "sunset"),
        Some("Thu, 31 Dec 2099 00:00:00 GMT")
    );
    // Appended, not replacing the handler's link.
    let links: Vec<&str> = res
        .headers()
        .get_all("link")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(
        links,
        [
            "</v2/users>; rel=\"successor-version\"",
            "<https://api.example.com/migrate/v2>; rel=\"deprecation\""
        ]
    );
    assert_eq!(res.text().await.unwrap(), "v1 users");

    // Without enforcement the endpoint keeps answering after its sunset.
    let res = get(&app, "/v1/retired").await;
    assert_eq!(res.status(), 200);
    assert_eq!(header(&res, "deprecation"), Some("@1577836800"));
    assert_eq!(
        header(&res, "sunset"),
        Some("Fri, 01 Jan 2021 00:00:00 GMT")
    );
    assert_eq!(
        header(&res, "link"),
        Some("</docs/migrate>; rel=\"deprecation\"")
    );

    // Endpoints that are not deprecated get none of it.
    let res = get(&app, "/v1/current").await;
    assert_eq!(res.status(), 200);
    for name in ["deprecation", "sunset", "link"] {
        assert_eq!(header(&res, name), None, "{name}");
    }

    // Controller level, and the endpoint's own attribute first.
    let a = get(&app, "/legacy/a").await;
    assert_eq!(header(&a, "deprecation"), Some("@1768435200"));
    assert_eq!(header(&a, "sunset"), None);
    assert_eq!(header(&a, "link"), None);
    let b = get(&app, "/legacy/b").await;
    assert_eq!(header(&b, "deprecation"), Some("@1769904000"));
    assert!(header(&b, "sunset").is_some());

    // The route list and OpenAPI show it.
    let routes = phurax::web::routes();
    let users = routes.iter().find(|r| r.path == "/v1/users").unwrap();
    assert_eq!(users.deprecation.unwrap().sunset, Some("2099-12-31"));
    assert!(
        routes
            .iter()
            .find(|r| r.path == "/v1/current")
            .unwrap()
            .deprecation
            .is_none()
    );
    #[cfg(feature = "openapi")]
    {
        let doc: serde_json::Value = get(&app, "/q/openapi").await.json().await.unwrap();
        let op = &doc["paths"]["/v1/users"]["get"];
        assert_eq!(op["deprecated"], true, "{op}");
        assert_eq!(op["x-sunset"], "2099-12-31");
        assert_eq!(
            op["externalDocs"]["url"],
            "https://api.example.com/migrate/v2"
        );
        assert!(op["responses"]["410"].is_object(), "{op}");
        let current = &doc["paths"]["/v1/current"]["get"];
        assert!(current.get("deprecated").is_none(), "{current}");
    }

    // Every request counts, labelled by route (not by caller).
    #[cfg(feature = "observability")]
    {
        let metrics = get(&app, "/q/metrics").await.text().await.unwrap();
        assert!(
            metrics
                .lines()
                .any(|l| l.starts_with("http_deprecated_requests_total{")
                    && l.contains("route=\"/v1/users\"")),
            "{metrics}"
        );
        assert!(
            !metrics
                .lines()
                .any(|l| l.starts_with("http_deprecated_requests_total{")
                    && (l.contains("route=\"/v1/current\"") || l.contains("subject")))
        );
    }
}

#[phurax::test]
async fn deprecation_does_not_bypass_access_rules() {
    let app = app(true).await;
    // No credentials: refused by the access rule, with the headers.
    let res = get(&app, "/v1/private").await;
    assert_eq!(res.status(), 401);
    assert_eq!(header(&res, "deprecation"), Some("@1796083200"));
    assert!(!res.text().await.unwrap().contains("secret"));
    let res = reqwest::Client::new()
        .get(app.url("/v1/private"))
        .header(TEST_USER_HEADER, "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "secret");
}

#[phurax::test]
async fn sunset_is_enforced_only_when_configured() {
    let app = app(true).await;
    let res = get(&app, "/v1/retired").await;
    assert_eq!(res.status(), 410);
    assert_eq!(
        header(&res, "content-type"),
        Some("application/problem+json")
    );
    assert_eq!(header(&res, "deprecation"), Some("@1577836800"));
    assert_eq!(
        header(&res, "link"),
        Some("</docs/migrate>; rel=\"deprecation\"")
    );
    let problem: serde_json::Value = res.json().await.unwrap();
    assert_eq!(problem["status"], 410);
    let detail = problem["detail"].as_str().unwrap();
    assert!(
        detail.contains("2021-01-01") && detail.contains("/docs/migrate"),
        "{detail}"
    );
    // The handler never ran.
    assert!(!problem.to_string().contains("still here"));
    // Endpoints before their sunset answer as usual.
    assert_eq!(get(&app, "/v1/users").await.status(), 200);
    assert_eq!(get(&app, "/legacy/a").await.status(), 200);
}

#[phurax::test]
async fn unknown_settings_are_refused() {
    let err = TestApp::try_start_with(
        Phurax::builder()
            .set("http.deprecation.enforce", true)
            .extension(TestIdentity),
    )
    .await
    .err()
    .expect("an unknown key must not start");
    let msg = err.to_string();
    assert!(msg.contains("http.deprecation"), "{msg}");
}
