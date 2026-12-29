//! Data classification: `Debug` never prints classified values, the
//! metadata, and the `data` section of the self-report.

use phurax::data::{Classified as _, DataClass};
use phurax::prelude::*;
use serde::{Deserialize, Serialize};

const PASSWORD: &str = "hunter2-very-secret";
const EMAIL: &str = "ada@example.com";
const DIAGNOSIS: &str = "diabetes-type-1";

#[derive(Classified, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
#[data(purpose = "customer accounts", retention = "3y")]
struct Customer {
    #[data(subject)]
    customer_id: String,
    #[data(personal)]
    #[serde(rename = "mail")]
    email: String,
    #[data(sensitive, encrypted, purpose = "allergy warnings", retention = "6m")]
    diagnosis: String,
    #[data(secret)]
    password_hash: String,
    visits: u32,
}

#[derive(Classified, Serialize, Deserialize, schemars::JsonSchema)]
struct CustomerView {
    #[data(personal)]
    email: String,
}

#[derive(Classified, Serialize, Deserialize, schemars::JsonSchema)]
struct Login {
    user: String,
    #[data(secret)]
    password: String,
}

#[derive(Classified)]
#[allow(dead_code)]
struct Tagged<T>
where
    T: Copy,
{
    #[data(personal)]
    name: String,
    tag: T,
}

/// Only classified fields: no bounds to add.
#[derive(Classified)]
#[allow(dead_code)]
struct Only<T: Clone> {
    #[data(secret)]
    token: T,
}

fn customer() -> Customer {
    Customer {
        customer_id: "c-4711".into(),
        email: EMAIL.into(),
        diagnosis: DIAGNOSIS.into(),
        password_hash: PASSWORD.into(),
        visits: 42,
    }
}

#[test]
fn debug_never_prints_classified_values() {
    let c = customer();
    for out in [
        format!("{c:?}"),
        format!("{c:#?}"),
        format!("{:?}", vec![c.clone()]),
    ] {
        for value in [PASSWORD, EMAIL, DIAGNOSIS, "c-4711"] {
            assert!(!out.contains(value), "{value} in {out}");
        }
        assert!(
            out.contains("[secret]") && out.contains("[sensitive]"),
            "{out}"
        );
        assert!(
            out.contains("42"),
            "unclassified fields stay visible: {out}"
        );
    }
    assert_eq!(
        format!("{c:?}"),
        "Customer { customer_id: [personal], email: [personal], diagnosis: [sensitive], \
         password_hash: [secret], visits: 42 }"
    );
    let t = Tagged {
        name: "Grace".into(),
        tag: 7u8,
    };
    assert_eq!(
        format!(
            "{:?}",
            Only {
                token: String::from(PASSWORD)
            }
        ),
        "Only { token: [secret] }"
    );
    assert_eq!(format!("{t:?}"), "Tagged { name: [personal], tag: 7 }");
}

#[test]
fn metadata_follows_the_attributes() {
    let f = Customer::DATA_FIELDS;
    assert_eq!(f.len(), 4);
    assert_eq!((f[0].field, f[0].json), ("customer_id", "customerId"));
    assert_eq!(f[0].class, DataClass::Personal);
    assert!(f[0].subject);
    assert_eq!(f[1].json, "mail");
    assert_eq!(f[1].purpose, Some("customer accounts"));
    assert_eq!(f[1].retention, Some("3y"));
    assert_eq!(f[2].class, DataClass::Sensitive);
    assert!(f[2].encrypted);
    assert_eq!(f[2].purpose, Some("allergy warnings"));
    assert_eq!(f[2].retention, Some("6m"));
    assert_eq!(f[3].class, DataClass::Secret);
    assert_eq!(<Tagged<u8>>::DATA_FIELDS.len(), 1);
}

/// Credentials nested in other types.
#[derive(Classified, Serialize, Deserialize, schemars::JsonSchema)]
struct Credentials {
    login: String,
    #[data(secret)]
    api_key: String,
}

/// A classified type with credentials in an unclassified field: the data
/// map must see them, with or without a schema.
#[derive(Classified, Serialize, Deserialize)]
struct Holder {
    #[data(personal)]
    name: String,
    credentials: Option<Vec<Credentials>>,
}

/// The same field, never serialized: not returned.
#[derive(Classified, Serialize, Deserialize)]
struct SkippedHolder {
    #[data(personal)]
    name: String,
    #[serde(skip)]
    credentials: Option<Credentials>,
}

/// An unclassified wrapper: only its schema shows what it carries.
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
struct OrderView {
    id: u64,
    owner: Owner,
}

#[derive(Serialize, Deserialize, schemars::JsonSchema)]
struct Owner {
    credentials: Credentials,
}

#[service]
struct Accounts;

#[controller("/accounts")]
impl Accounts {
    #[post("/login")]
    #[permit_all]
    async fn login(&self, body: Json<Login>) -> Result<String> {
        Ok(body.0.user)
    }

    #[get("/me")]
    #[permit_all]
    async fn me(&self) -> Result<Vec<CustomerView>> {
        Ok(Vec::new())
    }

    #[get("/holder")]
    #[permit_all]
    async fn holder(&self) -> Result<Holder> {
        Err(Error::not_found("no holder"))
    }

    #[get("/skipped")]
    #[permit_all]
    async fn skipped(&self) -> Result<SkippedHolder> {
        Err(Error::not_found("no holder"))
    }

    #[get("/order")]
    #[permit_all]
    async fn order(&self) -> Result<OrderView> {
        Err(Error::not_found("no order"))
    }

    #[get("/plain")]
    #[permit_all]
    async fn plain(&self) -> Result<u32> {
        Ok(1)
    }
}

#[test]
fn the_report_lists_types_and_endpoints_without_values() {
    let report = phurax::data::report();
    let types = report["types"].as_array().unwrap();
    let entry = types.iter().find(|t| t["name"] == "Customer").unwrap();
    assert_eq!(entry["module"], "data_classification");
    assert!(entry["table"].is_null());
    assert_eq!(entry["fields"][3]["class"], "secret");
    assert_eq!(entry["fields"][2]["retention"], "6m");
    assert!(types.iter().any(|t| t["name"] == "Tagged"));

    let endpoints = report["endpoints"].as_array().unwrap();
    let login = endpoints
        .iter()
        .find(|e| e["path"] == "/accounts/login")
        .unwrap();
    assert_eq!(login["receives"], serde_json::json!(["Login"]));
    assert_eq!(login["returns"], serde_json::json!([]));
    let me = endpoints
        .iter()
        .find(|e| e["path"] == "/accounts/me")
        .unwrap();
    assert_eq!(me["returns"], serde_json::json!(["CustomerView"]));
    assert_eq!(me["access"], "public");
    assert!(!endpoints.iter().any(|e| e["path"] == "/accounts/plain"));

    // The report is metadata: no value ever reaches it, even while values
    // exist in the process.
    let _values = customer();
    let text = report.to_string();
    for value in [PASSWORD, EMAIL, DIAGNOSIS] {
        assert!(!text.contains(value), "{value}");
    }
}

fn returns(path: &str) -> serde_json::Value {
    let report = phurax::data::report();
    report["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == path)
        .map(|e| e["returns"].clone())
        .unwrap_or_default()
}

#[test]
fn nested_classified_types_are_returned_too() {
    // In an unclassified field of a classified type, through Option/Vec.
    assert_eq!(
        returns("/accounts/holder"),
        serde_json::json!(["Holder", "Credentials"])
    );
    // A field serde never writes is not returned.
    assert_eq!(
        returns("/accounts/skipped"),
        serde_json::json!(["SkippedHolder"])
    );
}

/// An unclassified wrapper is followed through its JSON schema, which needs
/// the `openapi` feature.
#[cfg(feature = "openapi")]
#[test]
fn nested_classified_types_are_found_through_the_schema() {
    assert_eq!(
        returns("/accounts/order"),
        serde_json::json!(["Credentials"])
    );
}

#[cfg(feature = "openapi")]
#[test]
fn openapi_marks_classified_properties() {
    let config = phurax::Config::from_toml_str("", phurax::Profile::Test).unwrap();
    let doc = phurax::openapi::build_document(&config, &phurax::web::routes()).unwrap();
    let login = &doc["paths"]["/accounts/login"]["post"]["requestBody"]["content"]["application/json"]
        ["schema"];
    assert_eq!(
        login["properties"]["password"]["x-data-classification"], "secret",
        "{login}"
    );
    assert!(
        login["properties"]["user"]
            .get("x-data-classification")
            .is_none()
    );
    let text = doc.to_string();
    assert!(
        text.contains("\"x-data-classification\":\"personal\""),
        "{text}"
    );
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod entity {
    use phurax::prelude::*;
    use serde::Serialize;

    #[derive(Entity, Classified, Serialize)]
    #[entity(table = "patients")]
    #[allow(dead_code)]
    pub struct Patient {
        #[data(subject)]
        id: String,
        #[data(sensitive)]
        diagnosis: String,
    }

    #[test]
    fn the_report_names_the_table() {
        let report = phurax::data::report();
        let patient = report["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "Patient")
            .unwrap();
        assert_eq!(patient["table"], "patients");
        assert_eq!(patient["module"], "data_classification::entity");
    }
}
