//! OpenAPI 3.1 document and Swagger UI, generated from the `#[controller]`
//! metadata. Types with `#[derive(schemars::JsonSchema)]` get full schemas;
//! all other types appear without a schema – no extra annotations needed.
//!
//! | Path             | Content                                             |
//! |------------------|-----------------------------------------------------|
//! | `/q/openapi`     | the OpenAPI document (JSON)                         |
//! | `/q/swagger-ui`  | Swagger UI (on by default in dev, off in prod)      |
//!
//! ```toml
//! [openapi]
//! title = "My API"
//! version = "1.0.0"
//! swagger_ui = true
//! public = true      # default outside prod; in prod the document needs a login
//! ```
//!
//! In prod the document lists every route and its access rule for
//! authenticated callers only (`401` without a login), unless
//! `openapi.public = true` publishes it.

use std::sync::Arc;

use async_trait::async_trait;
use phurax_core::{Access, Config, Container, Extension, Profile, Result};
use phurax_http::Router;
use phurax_http::response::{Html, IntoResponse};
use phurax_web::RouteInfo;
use serde_json::{Map, Value, json};

/// Schema detection without trait bounds on user types.
#[doc(hidden)]
pub mod probe {
    use std::marker::PhantomData;

    use schemars::{JsonSchema, SchemaGenerator, generate::SchemaSettings};

    pub struct Probe<T: ?Sized>(PhantomData<T>);

    impl<T: ?Sized> Probe<T> {
        #[allow(clippy::new_without_default)]
        pub fn new() -> Self {
            Self(PhantomData)
        }
    }

    /// Chosen when `T: JsonSchema`.
    pub trait ViaJsonSchema {
        fn schema(&self) -> Option<serde_json::Value>;
    }

    impl<T: JsonSchema + ?Sized> ViaJsonSchema for Probe<T> {
        fn schema(&self) -> Option<serde_json::Value> {
            let generator = SchemaGenerator::new(SchemaSettings::draft2020_12());
            serde_json::to_value(generator.into_root_schema_for::<T>()).ok()
        }
    }

    /// The schema of `phurax::Page<T>` from the schema of `T` (an item
    /// without a schema is any value); the definitions `T` refers to move
    /// up, so they still become components.
    pub fn page_schema(item: Option<serde_json::Value>) -> Option<serde_json::Value> {
        use serde_json::{Map, Value, json};
        let mut defs = Map::new();
        let mut items = item.unwrap_or_else(|| json!({}));
        if let Some(o) = items.as_object_mut() {
            if let Some(Value::Object(d)) = o.remove("$defs") {
                defs.extend(d);
            }
            o.remove("$schema");
        }
        let mut page = json!({
            "type": "object",
            "description": "One page; `next` is the cursor of the next page (`null` on the last), also sent as `Link: <…>; rel=\"next\"`",
            "properties": {
                "items": { "type": "array", "items": items },
                "next": { "type": ["string", "null"] }
            },
            "required": ["items", "next"]
        });
        if !defs.is_empty() {
            page["$defs"] = Value::Object(defs);
        }
        Some(page)
    }

    /// Fallback for all other types.
    pub trait NoSchema {
        fn schema(&self) -> Option<serde_json::Value>;
    }

    impl<T: ?Sized> NoSchema for &Probe<T> {
        fn schema(&self) -> Option<serde_json::Value> {
            None
        }
    }
}

/// The OpenAPI extension.
#[derive(Default)]
pub struct OpenApiExtension;

#[async_trait]
impl Extension for OpenApiExtension {
    fn name(&self) -> &'static str {
        "openapi"
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        let config = container.config();
        let spec = Arc::new(build_document(config, &phurax_web::routes())?);
        // The document maps every route and its access rule: in prod only
        // for callers who logged in, unless the operator publishes it.
        let public = config.get_or("openapi.public", config.profile() != Profile::Prod)?;
        let mut router = Router::new().route(
            "/q/openapi",
            phurax_http::routing::get(move |req: phurax_http::extract::Request| {
                let spec = spec.clone();
                async move {
                    if !public && req.extensions().get::<phurax_core::Principal>().is_none() {
                        return phurax_core::error::Problem::new(
                            phurax_http::http::StatusCode::UNAUTHORIZED,
                            Some(
                                "the OpenAPI document needs a login in prod \
                                 (openapi.public = true publishes it)"
                                    .into(),
                            ),
                        )
                        .into_response();
                    }
                    phurax_http::Json((*spec).clone()).into_response()
                }
            }),
        );
        let ui_default = config.profile() != Profile::Prod;
        if config.get_or("openapi.swagger_ui", ui_default)? {
            router = router
                .route(
                    "/q/swagger-ui",
                    phurax_http::routing::get(|| async {
                        (
                            [(
                                phurax_http::http::header::CONTENT_SECURITY_POLICY,
                                SWAGGER_CSP,
                            )],
                            Html(SWAGGER_UI),
                        )
                    }),
                )
                .route(
                    "/q/swagger-ui/init.js",
                    phurax_http::routing::get(|| async {
                        (
                            [(
                                phurax_http::http::header::CONTENT_TYPE,
                                "text/javascript; charset=utf-8",
                            )],
                            SWAGGER_INIT,
                        )
                    }),
                );
        }
        Ok(Some(router))
    }
}

// Swagger UI is loaded from a CDN at an exact version with Subresource
// Integrity, so a compromised or changed CDN file is refused by the browser.
// When bumping the version, recompute both hashes:
// `curl -s <url> | openssl dgst -sha384 -binary | openssl base64 -A`.
// No inline script: the page may only run the pinned Swagger UI bundle and
// its own init script.
const SWAGGER_CSP: &str = "default-src 'none'; \
    script-src 'self' https://unpkg.com/swagger-ui-dist@5.36.0/; \
    style-src 'unsafe-inline' https://unpkg.com/swagger-ui-dist@5.36.0/; \
    img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const SWAGGER_INIT: &str = r##"SwaggerUIBundle({ url: "/q/openapi", dom_id: "#ui" });"##;

const SWAGGER_UI: &str = r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Phurax · Swagger UI</title>
<link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.36.0/swagger-ui.css" integrity="sha384-z/AtSaOHGn5MJ5auAHXUypohywlIWLBZo1jeGmhdpVIbCnFhxAH92cwdV41oyINc" crossorigin="anonymous">
</head><body><div id="ui"></div>
<script src="https://unpkg.com/swagger-ui-dist@5.36.0/swagger-ui-bundle.js" integrity="sha384-fUpRgC19yPykTqzdrUbdAg8NTiu16NEKf9U12J+IJWCg8/1mEI8f2+PEIz60Wyd+" crossorigin="anonymous"></script>
<script src="/q/swagger-ui/init.js"></script>
</body></html>"##;

/// Moves `$defs` of a generated schema into `components.schemas` and rewrites
/// the references.
fn hoist(mut schema: Value, components: &mut Map<String, Value>) -> Value {
    if let Some(Value::Object(defs)) = schema.as_object_mut().and_then(|o| o.remove("$defs")) {
        for (name, mut def) in defs {
            rewrite_refs(&mut def);
            components.insert(name, def);
        }
    }
    if let Some(o) = schema.as_object_mut() {
        o.remove("$schema");
    }
    rewrite_refs(&mut schema);
    schema
}

fn rewrite_refs(v: &mut Value) {
    match v {
        Value::Object(o) => {
            if let Some(Value::String(r)) = o.get_mut("$ref")
                && let Some(name) = r.strip_prefix("#/$defs/")
            {
                *r = format!("#/components/schemas/{name}");
            }
            o.values_mut().for_each(rewrite_refs);
        }
        Value::Array(a) => a.iter_mut().for_each(rewrite_refs),
        _ => {}
    }
}

/// Marks the properties of `#[derive(Classified)]` types with
/// `x-data-classification` (`personal`, `sensitive`, `secret`): in
/// `components.schemas` by name, inline schemas by their `title`.
fn classify(doc: &mut Value, types: &[&'static phurax_core::data::ClassifiedType]) {
    fn mark(schema: &mut Map<String, Value>, t: &phurax_core::data::ClassifiedType) {
        let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) else {
            return;
        };
        for f in t.fields {
            if let Some(Value::Object(p)) = props.get_mut(f.json) {
                p.insert("x-data-classification".into(), json!(f.class.as_str()));
            }
        }
    }
    fn walk(v: &mut Value, types: &[&'static phurax_core::data::ClassifiedType]) {
        match v {
            Value::Object(o) => {
                if let Some(title) = o.get("title").and_then(Value::as_str)
                    && let Some(t) = types.iter().find(|t| t.name == title)
                {
                    mark(o, t);
                }
                o.values_mut().for_each(|v| walk(v, types));
            }
            Value::Array(a) => a.iter_mut().for_each(|v| walk(v, types)),
            _ => {}
        }
    }
    if types.is_empty() {
        return;
    }
    if let Some(schemas) = doc["components"]["schemas"].as_object_mut() {
        for (name, schema) in schemas.iter_mut() {
            if let Some(t) = types.iter().find(|t| t.name == name)
                && let Value::Object(o) = schema
            {
                mark(o, t);
            }
        }
    }
    walk(doc, types);
}

fn problem_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": { "application/problem+json": { "schema": { "$ref": "#/components/schemas/Problem" } } }
    })
}

/// Builds the OpenAPI document for a set of routes.
pub fn build_document(config: &Config, routes: &[RouteInfo]) -> Result<Value> {
    let title: String = config.get_or(
        "openapi.title",
        config.get_or("app.name", "Phurax application".to_string())?,
    )?;
    let version: String = config.get_or("openapi.version", "1.0.0".to_string())?;
    let mut components = Map::new();
    components.insert(
        "Problem".into(),
        json!({
            "type": "object",
            "description": "RFC 9457 problem details",
            "properties": {
                "type": { "type": "string" },
                "title": { "type": "string" },
                "status": { "type": "integer" },
                "detail": { "type": "string" },
                "error_id": { "type": "string" }
            },
            "required": ["type", "title", "status"]
        }),
    );
    let mut paths = Map::new();
    let mut any_secured = false;
    let mut any_signed = false;
    for r in routes {
        // gRPC methods are described by their `.proto` files.
        if r.method == "GRPC" {
            continue;
        }
        let mut op = Map::new();
        op.insert("operationId".into(), json!(r.handler.replace("::", "_")));
        op.insert("tags".into(), json!([r.tag]));
        if let Some(s) = r.summary {
            op.insert("summary".into(), json!(s));
        }
        if let Some(d) = r.description {
            op.insert("description".into(), json!(d));
        }
        let mut params = Vec::new();
        for p in &r.path_params {
            let schema = p
                .schema
                .and_then(|f| f())
                .map(|s| hoist(s, &mut components))
                .unwrap_or(json!({}));
            params
                .push(json!({ "name": p.name, "in": "path", "required": true, "schema": schema }));
        }
        if let Some(q) = r.query.and_then(|f| f()) {
            let q = hoist(q, &mut components);
            let required: Vec<String> = q["required"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(props) = q["properties"].as_object() {
                for (name, schema) in props {
                    params.push(json!({
                        "name": name, "in": "query",
                        "required": required.contains(name),
                        "schema": schema
                    }));
                }
            }
        }
        if let Some(idem) = r.idempotency {
            params.push(json!({
                "name": "Idempotency-Key", "in": "header",
                "required": idem.required,
                "description": format!(
                    "A unique value per operation (such as a UUID), sent again unchanged on retries: \
                     a retry gets the stored response for {} seconds (header `Idempotent-Replayed: true`)",
                    idem.ttl_secs
                ),
                "schema": { "type": "string", "minLength": 1, "maxLength": 255 }
            }));
        }
        if r.if_match {
            params.push(json!({
                "name": "If-Match", "in": "header", "required": false,
                "description": "the ETag of the resource as last read (from `ETag` of a GET)",
                "schema": { "type": "string" }
            }));
        }
        if r.paginated {
            let default: u64 = config.get_or("pagination.default_limit", 20u64)?;
            let max: u64 = config.get_or("pagination.max_limit", 100u64)?;
            params.push(json!({
                "name": "cursor", "in": "query", "required": false,
                "description": "The `next` cursor of the previous page; omit it for the first page",
                "schema": { "type": "string" }
            }));
            params.push(json!({
                "name": "limit", "in": "query", "required": false,
                "description": format!("Items per page; larger values are lowered to {max}"),
                "schema": { "type": "integer", "minimum": 1, "default": default }
            }));
        }
        if !params.is_empty() {
            op.insert("parameters".into(), Value::Array(params));
        }
        if let Some(b) = r.body.and_then(|f| f()) {
            let b = hoist(b, &mut components);
            op.insert(
                "requestBody".into(),
                json!({ "required": true, "content": { "application/json": { "schema": b } } }),
            );
        }
        let mut responses = Map::new();
        let mut ok = json!({ "description": "success" });
        if let Some(s) = r.response.and_then(|f| f()) {
            ok["content"] = json!({ "application/json": { "schema": hoist(s, &mut components) } });
        }
        if r.ai_disclosure {
            ok["headers"] = json!({ "AI-Disclosure": {
                "description": "Whether and how AI made this content: a structured-field \
                                dictionary (RFC 9651) with mode, model, provider, \
                                reviewed-by and date (draft-abaris-aicdh)",
                "schema": { "type": "string" },
                "example": "mode=machine-generated, model=\"claude-opus-5-5\", \
                            provider=\"Anthropic\", date=@1733900000"
            }});
        }
        responses.insert(r.status.to_string(), ok);
        if r.body.is_some() || r.query.is_some() || r.paginated || !r.path_params.is_empty() {
            responses.insert("400".into(), problem_response("bad request"));
        }
        match r.access {
            Access::Public => {
                op.insert("security".into(), json!([]));
            }
            Access::Authenticated => {
                any_secured = true;
                op.insert("security".into(), json!([{ "bearerAuth": [] }]));
                responses.insert("401".into(), problem_response("not authenticated"));
            }
            Access::Roles(roles) => {
                any_secured = true;
                op.insert("security".into(), json!([{ "bearerAuth": roles }]));
                responses.insert("401".into(), problem_response("not authenticated"));
                responses.insert("403".into(), problem_response("missing role"));
            }
            Access::Permissions(perms) => {
                any_secured = true;
                op.insert("security".into(), json!([{ "bearerAuth": perms }]));
                responses.insert("401".into(), problem_response("not authenticated"));
                responses.insert("403".into(), problem_response("missing permission"));
            }
            Access::SignedUrl => {
                any_signed = true;
                op.insert("security".into(), json!([{ "signedUrl": [] }]));
                responses.insert(
                    "403".into(),
                    problem_response("the link is invalid or has expired"),
                );
            }
        }
        op.insert("x-phurax-access".into(), json!(r.access.describe()));
        if let Some(limit) = r.rate_limit {
            op.insert("x-phurax-rate-limit".into(), json!(limit.to_string()));
            responses.insert(
                "429".into(),
                problem_response(&format!(
                    "more than {limit}: retry after `Retry-After` seconds"
                )),
            );
        }
        if r.idempotency.is_some() {
            op.insert("x-phurax-idempotent".into(), json!(true));
            responses.insert(
                "400".into(),
                problem_response("bad request (also an invalid or missing `Idempotency-Key`)"),
            );
            responses.insert(
                "409".into(),
                problem_response("a request with this `Idempotency-Key` is still running"),
            );
            responses.insert(
                "422".into(),
                problem_response("this `Idempotency-Key` was used for a different request"),
            );
        }
        if r.if_match {
            responses.insert(
                "412".into(),
                problem_response("the resource changed: `If-Match` does not match its ETag"),
            );
            responses.insert("428".into(), problem_response("`If-Match` is missing"));
        }
        if let Some(dep) = r.deprecation {
            op.insert("deprecated".into(), json!(true));
            op.insert("x-deprecated-since".into(), json!(dep.since));
            if let Some(sunset) = dep.sunset {
                op.insert("x-sunset".into(), json!(sunset));
                responses.insert(
                    "410".into(),
                    problem_response(&format!(
                        "gone: retired on {sunset} (with `[http.deprecation] enforce_sunset`)"
                    )),
                );
            }
            if let Some(link) = dep.link {
                op.insert(
                    "externalDocs".into(),
                    json!({ "description": "migration", "url": link }),
                );
            }
        }
        responses.insert("500".into(), problem_response("internal error"));
        op.insert("responses".into(), Value::Object(responses));
        let entry = paths.entry(r.path.to_string()).or_insert_with(|| json!({}));
        entry[r.method.to_ascii_lowercase()] = Value::Object(op);
    }
    let mut doc = json!({
        "openapi": "3.1.0",
        "info": { "title": title, "version": version },
        "paths": paths,
        "components": { "schemas": components }
    });
    classify(&mut doc, &phurax_core::data::types());
    let mut schemes = Map::new();
    if any_secured {
        schemes.insert(
            "bearerAuth".into(),
            json!({ "type": "http", "scheme": "bearer", "bearerFormat": "JWT" }),
        );
    }
    if any_signed {
        schemes.insert(
            "signedUrl".into(),
            json!({
                "type": "apiKey",
                "in": "query",
                "name": "sig",
                "description": "A time-limited link made by the application (SignedUrls::sign): \
                    the path with `exp`, `kid`, optionally `sub`, and `sig`, an HMAC-SHA256 over \
                    the path and the other query parameters. Use the link as it is."
            }),
        );
    }
    if !schemes.is_empty() {
        doc["components"]["securitySchemes"] = Value::Object(schemes);
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The status of `GET /q/openapi` with `toml` in `profile`, with or
    /// without a logged-in caller.
    async fn openapi_status(toml: &str, profile: Profile, login: bool) -> u16 {
        let config = Config::from_toml_str(toml, profile).unwrap();
        let container = Arc::new(Container::new(config));
        let router = OpenApiExtension.routes(&container).unwrap().unwrap();
        let mut req = phurax_http::http::Request::get("/q/openapi")
            .body(phurax_http::body::Body::empty())
            .unwrap();
        if login {
            req.extensions_mut()
                .insert(phurax_core::Principal::new("alice", ["user"]));
        }
        phurax_http::Router::oneshot(router, req)
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// In prod the document needs a login unless `openapi.public = true`;
    /// in dev and test it stays public.
    #[tokio::test]
    async fn the_document_needs_a_login_in_prod() {
        assert_eq!(openapi_status("", Profile::Prod, false).await, 401);
        assert_eq!(openapi_status("", Profile::Prod, true).await, 200);
        let public = "[openapi]\npublic = true\n";
        assert_eq!(openapi_status(public, Profile::Prod, false).await, 200);
        assert_eq!(openapi_status("", Profile::Dev, false).await, 200);
        assert_eq!(openapi_status("", Profile::Test, false).await, 200);
        let closed = "[openapi]\npublic = false\n";
        assert_eq!(openapi_status(closed, Profile::Dev, false).await, 401);
    }

    #[derive(schemars::JsonSchema)]
    #[allow(dead_code)]
    struct Inner {
        x: u32,
    }

    #[derive(schemars::JsonSchema)]
    #[allow(dead_code)]
    struct Outer {
        inner: Inner,
        list: Vec<Inner>,
    }

    struct NotSchema;

    #[test]
    fn probe_detects_json_schema() {
        #[allow(unused_imports)]
        use probe::{NoSchema as _, ViaJsonSchema as _};
        assert!(probe::Probe::<Outer>::new().schema().is_some());
        assert!((&probe::Probe::<NotSchema>::new()).schema().is_none());
    }

    #[test]
    fn classified_properties_are_marked() {
        static PASSWORD: phurax_core::data::DataField = phurax_core::data::DataField {
            field: "password_hash",
            json: "passwordHash",
            class: phurax_core::data::DataClass::Secret,
            purpose: None,
            retention: None,
            subject: false,
            encrypted: false,
        };
        static ACCOUNT: phurax_core::data::ClassifiedType = phurax_core::data::ClassifiedType {
            name: "Account",
            module: "shop",
            fields: std::slice::from_ref(&PASSWORD),
        };
        let mut doc = json!({
            "paths": { "/a": { "post": { "requestBody": { "content": { "application/json": {
                "schema": { "title": "Account", "properties": { "passwordHash": {"type": "string"}, "name": {"type": "string"} } }
            } } } } } },
            "components": { "schemas": {
                "Account": { "properties": { "passwordHash": {"type": "string"} } },
                "Other": { "properties": { "passwordHash": {"type": "string"} } }
            } }
        });
        classify(&mut doc, &[&ACCOUNT]);
        let inline =
            &doc["paths"]["/a"]["post"]["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(
            inline["properties"]["passwordHash"]["x-data-classification"],
            "secret"
        );
        assert!(
            inline["properties"]["name"]
                .get("x-data-classification")
                .is_none()
        );
        assert_eq!(
            doc["components"]["schemas"]["Account"]["properties"]["passwordHash"]["x-data-classification"],
            "secret"
        );
        assert!(
            doc["components"]["schemas"]["Other"]["properties"]["passwordHash"]
                .get("x-data-classification")
                .is_none()
        );
    }

    #[test]
    fn hoists_definitions() {
        #[allow(unused_imports)]
        use probe::{NoSchema as _, ViaJsonSchema as _};
        let mut components = Map::new();
        let s = hoist(
            probe::Probe::<Outer>::new().schema().unwrap(),
            &mut components,
        );
        assert!(components.contains_key("Inner"));
        assert_eq!(
            s["properties"]["inner"]["$ref"],
            "#/components/schemas/Inner"
        );
    }

    #[test]
    fn signed_url_endpoints_name_their_scheme() {
        let route = RouteInfo {
            method: "GET",
            path: "/files/{id}",
            handler: "Files::download",
            tag: "Files",
            access: Access::SignedUrl,
            audited: false,
            summary: None,
            description: None,
            path_params: Vec::new(),
            query: None,
            body: None,
            response: None,
            status: 200,
            ai_disclosure: false,
            rate_limit: None,
            idempotency: None,
            if_match: false,
            middleware: Vec::new(),
            inputs: Vec::new(),
            validated: false,
            deprecation: None,
            paginated: false,
            request_types: Vec::new(),
            response_type: None,
        };
        let config = Config::from_toml_str("", phurax_core::Profile::Test).unwrap();
        let doc = build_document(&config, &[route]).unwrap();
        let op = &doc["paths"]["/files/{id}"]["get"];
        assert_eq!(op["security"], json!([{ "signedUrl": [] }]));
        assert_eq!(op["x-phurax-access"], "signed URL");
        assert!(op["responses"]["403"].is_object());
        let scheme = &doc["components"]["securitySchemes"]["signedUrl"];
        assert_eq!(
            (&scheme["type"], &scheme["in"]),
            (&json!("apiKey"), &json!("query"))
        );
        assert!(doc["components"]["securitySchemes"]["bearerAuth"].is_null());
    }
}
