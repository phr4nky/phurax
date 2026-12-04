//! Validation of request bodies and query strings, and JSON errors that do
//! not echo the request.

use phurax::prelude::*;
use phurax::{Config, Profile};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

fn no_admin(handle: &str) -> std::result::Result<(), &'static str> {
    if handle.contains("admin") {
        Err("must not contain `admin`")
    } else {
        Ok(())
    }
}

#[derive(Deserialize, Serialize, Validate, schemars::JsonSchema)]
struct Address {
    #[validate(length(min = 2))]
    city: String,
}

#[derive(Deserialize, Serialize, Validate, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct NewUser {
    #[validate(length(min = 1, max = 20), not_blank)]
    display_name: String,
    #[validate(email)]
    email: String,
    #[validate(range(min = 13, max = 150))]
    age: Option<u8>,
    #[validate(pattern = "^[a-z0-9-]+$", custom = "no_admin")]
    handle: String,
    #[validate(url)]
    homepage: Option<String>,
    #[validate(required)]
    accepted_terms: Option<bool>,
    #[validate(nested)]
    address: Option<Address>,
    #[validate(nested, length(max = 2))]
    #[serde(default)]
    other_addresses: Vec<Address>,
}

#[derive(Deserialize, Validate)]
struct Search {
    #[validate(length(min = 2, max = 50))]
    q: String,
    #[validate(range(min = 1, max = 100))]
    limit: Option<u32>,
}

#[derive(Deserialize, Serialize)]
struct Plain {
    n: u32,
}

#[service]
struct Users;

#[controller("/v")]
impl Users {
    #[post("/users")]
    #[permit_all]
    async fn create(&self, user: Json<NewUser>) -> Result<NewUser> {
        Ok(user.0)
    }

    #[get("/search")]
    #[permit_all]
    async fn search(&self, query: Query<Search>) -> Result<String> {
        Ok(query.0.q)
    }

    #[post("/plain")]
    #[permit_all]
    async fn plain(&self, Json(body): Json<Plain>) -> Result<Plain> {
        Ok(body)
    }
}

async fn serve() -> String {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    format!("http://{addr}")
}

fn valid() -> Value {
    json!({
        "displayName": "Ada",
        "email": "ada@example.com",
        "age": 36,
        "handle": "ada-l",
        "homepage": "https://ada.example",
        "acceptedTerms": true,
        "address": { "city": "London" },
        "otherAddresses": [{ "city": "Paris" }],
    })
}

async fn post(base: &str, path: &str, body: &Value) -> (u16, Value) {
    let res = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(Value::Null))
}

fn fields(problem: &Value) -> Vec<(String, String)> {
    let mut f: Vec<(String, String)> = problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["field"].as_str().unwrap().to_string(),
                e["code"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    f.sort();
    f
}

#[tokio::test]
async fn bodies_are_validated() {
    let base = serve().await;
    let (status, body) = post(&base, "/v/users", &valid()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["displayName"], "Ada");

    let bad = json!({
        "displayName": "   ",
        "email": "ada@",
        "age": 7,
        "handle": "Admin!",
        "homepage": "javascript:alert(1)",
        "address": { "city": "X" },
        "otherAddresses": [{ "city": "Paris" }, { "city": "Y" }, { "city": "Rome" }],
    });
    let (status, problem) = post(&base, "/v/users", &bad).await;
    assert_eq!(status, 422);
    assert_eq!(problem["detail"], "the request is invalid");
    assert_eq!(
        fields(&problem),
        [
            ("acceptedTerms", "required"),
            ("address.city", "length"),
            ("age", "range"),
            ("displayName", "not_blank"),
            ("email", "email"),
            ("handle", "pattern"),
            ("homepage", "url"),
            ("otherAddresses", "length"),
            ("otherAddresses[1].city", "length"),
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
    );
    let text = problem.to_string();
    for secret in ["ada@\"", "Admin!", "javascript"] {
        assert!(!text.contains(secret), "{secret} echoed: {text}");
    }
    let age = problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["field"] == "age")
        .unwrap();
    assert_eq!(age["message"], "must be at least 13");

    let mut custom = valid();
    custom["handle"] = "superadmin".into();
    let (status, problem) = post(&base, "/v/users", &custom).await;
    assert_eq!(status, 422);
    assert_eq!(problem["errors"][0]["code"], "custom");
    assert_eq!(problem["errors"][0]["message"], "must not contain `admin`");
}

#[tokio::test]
async fn json_errors_do_not_echo_the_request() {
    let base = serve().await;
    let (status, problem) = post(&base, "/v/plain", &json!({ "n": "s3cr3t" })).await;
    assert_eq!(status, 422);
    let detail = problem["detail"].as_str().unwrap();
    assert!(
        detail.contains("invalid type: string, expected u32"),
        "{detail}"
    );
    assert!(!detail.contains("s3cr3t"));

    let (status, problem) = post(&base, "/v/plain", &json!({})).await;
    assert_eq!(status, 422);
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("missing field `n`")
    );

    let malformed = reqwest::Client::new()
        .post(format!("{base}/v/plain"))
        .header("content-type", "application/json")
        .body("{\"n\": 1,,}")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status().as_u16(), 400);
    assert_eq!(
        malformed.headers()["content-type"],
        "application/problem+json"
    );
    let p: Value = malformed.json().await.unwrap();
    assert!(
        p["detail"]
            .as_str()
            .unwrap()
            .starts_with("malformed JSON body")
    );

    let not_json = reqwest::Client::new()
        .post(format!("{base}/v/plain"))
        .header("content-type", "text/plain")
        .body("n=1")
        .send()
        .await
        .unwrap();
    assert_eq!(not_json.status().as_u16(), 415);

    let (status, body) = post(&base, "/v/plain", &json!({ "n": 5 })).await;
    assert_eq!((status, body), (200, json!({ "n": 5 })));
}

#[tokio::test]
async fn query_strings_are_validated() {
    let base = serve().await;
    let ok = reqwest::get(format!("{base}/v/search?q=rust&limit=10"))
        .await
        .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    let bad = reqwest::get(format!("{base}/v/search?q=r&limit=1000"))
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 422);
    let problem: Value = bad.json().await.unwrap();
    assert_eq!(
        fields(&problem),
        [("limit", "range"), ("q", "length")].map(|(a, b)| (a.to_string(), b.to_string()))
    );
}

#[test]
fn rules_appear_in_the_json_schema() {
    let schema = serde_json::to_value(schemars::schema_for!(NewUser)).unwrap();
    let props = &schema["properties"];
    assert_eq!(props["displayName"]["minLength"], 1);
    assert_eq!(props["displayName"]["maxLength"], 20);
    assert_eq!(props["email"]["format"], "email");
    assert_eq!(props["age"]["minimum"], 13);
}
