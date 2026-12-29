//! GraphQL end to end: a schema from Rust types, access rules on every root
//! field, limits, and no way around JSON requests.

use std::sync::Mutex;

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct Book {
    id: i64,
    title: String,
    page_count: i32,
    status: Status,
    author: Option<Author>,
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
struct Author {
    name: String,
}

#[derive(Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    Draft,
    Published,
}

#[derive(Deserialize, JsonSchema, Validate)]
#[serde(rename_all = "camelCase")]
struct NewBook {
    #[validate(length(min = 1, max = 100))]
    title: String,
    page_count: i32,
}

#[service]
#[derive(Default)]
struct Library {
    books: Mutex<Vec<Book>>,
}

#[graphql]
impl Library {
    /// All books, newest first.
    #[query]
    #[permit_all]
    async fn books(&self, first: Option<i32>) -> Result<Vec<Book>> {
        let books = self.books.lock().unwrap();
        let n = first.map_or(books.len(), |n| n.max(0) as usize);
        Ok(books.iter().rev().take(n).cloned().collect())
    }

    /// Who is asking.
    #[query]
    #[authenticated]
    async fn me(&self, user: Principal) -> Result<String> {
        Ok(user.subject.clone())
    }

    #[mutation(name = "addBook")]
    #[roles_allowed("librarian")]
    async fn add_book(&self, input: NewBook, user: Principal) -> Result<Book> {
        let mut books = self.books.lock().unwrap();
        let book = Book {
            id: books.len() as i64 + 1,
            title: input.title,
            page_count: input.page_count,
            status: Status::Draft,
            author: Some(Author {
                name: user.subject.clone(),
            }),
        };
        books.push(book.clone());
        Ok(book)
    }

    #[mutation]
    #[roles_allowed("librarian")]
    async fn fail(&self) -> Result<bool> {
        Err(Error::internal(std::io::Error::other(
            "db password=hunter2 rejected",
        )))
    }
}

async fn post(app: &TestApp, user: Option<&str>, body: Value) -> (u16, Value) {
    let mut req = reqwest::Client::new().post(app.url("/graphql")).json(&body);
    if let Some(user) = user {
        req = req.header(TEST_USER_HEADER, user);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(Value::Null))
}

fn code(response: &Value) -> &str {
    response["errors"][0]["extensions"]["code"]
        .as_str()
        .unwrap_or_default()
}

#[phurax::test]
async fn queries_and_mutations_with_access_rules() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    let add = json!({
        "query": "mutation($in: NewBookInput!) { addBook(input: $in) { id title pageCount status author { name } } }",
        "variables": { "in": { "title": "Dune", "pageCount": 412 } }
    });

    // Without the role: refused, nothing stored.
    let (status, r) = post(&app, None, add.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(code(&r), "UNAUTHENTICATED", "{r}");
    let (_, r) = post(&app, Some("bob; reader"), add.clone()).await;
    assert_eq!(code(&r), "FORBIDDEN", "{r}");
    assert!(r["data"]["addBook"].is_null(), "{r}");

    let (_, r) = post(&app, Some("alice; librarian"), add).await;
    assert_eq!(
        r["data"]["addBook"],
        json!({ "id": 1, "title": "Dune", "pageCount": 412, "status": "DRAFT", "author": { "name": "alice" } }),
        "{r}"
    );

    // Validation runs before the method.
    let (_, r) = post(
        &app,
        Some("alice; librarian"),
        json!({ "query": "mutation { addBook(input: { title: \"\", pageCount: 1 }) { id } }" }),
    )
    .await;
    assert_eq!(code(&r), "VALIDATION_FAILED", "{r}");

    // Public queries, selected fields only.
    let (_, r) = post(
        &app,
        None,
        json!({ "query": "{ books(first: 5) { title } }" }),
    )
    .await;
    assert_eq!(r["data"]["books"], json!([{ "title": "Dune" }]), "{r}");

    // One refused field does not hide the others.
    let (_, r) = post(&app, None, json!({ "query": "{ me books { id } }" })).await;
    assert_eq!(code(&r), "UNAUTHENTICATED", "{r}");
    assert_eq!(r["data"]["books"], json!([{ "id": 1 }]), "{r}");
    let (_, r) = post(&app, Some("carol"), json!({ "query": "{ me }" })).await;
    assert_eq!(r["data"]["me"], "carol", "{r}");

    // Server errors keep their cause in the log.
    let (_, r) = post(
        &app,
        Some("alice; librarian"),
        json!({ "query": "mutation { fail }" }),
    )
    .await;
    assert_eq!(code(&r), "INTERNAL_SERVER_ERROR", "{r}");
    assert!(!r.to_string().contains("hunter2"), "{r}");
    assert!(r["errors"][0]["extensions"]["errorId"].is_string(), "{r}");
}

#[phurax::test]
async fn requests_are_limited() {
    let app = TestApp::start_with(
        Phurax::builder()
            .extension(TestIdentity)
            .set("graphql.max_depth", 3)
            .set("graphql.max_query_bytes", 200),
    )
    .await;
    // Too deep.
    let (_, r) = post(
        &app,
        None,
        json!({ "query": "{ books { author { name } } }" }),
    )
    .await;
    assert_eq!(r["data"], json!({ "books": [] }), "depth 3 is fine: {r}");
    let (_, r) = post(
        &app,
        None,
        json!({ "query": "{ __schema { types { fields { type { name } } } } }" }),
    )
    .await;
    assert!(r["errors"].is_array(), "{r}");
    // Too long.
    let long = format!("{{ books {{ {} }} }}", "id ".repeat(100));
    let (status, _) = post(&app, None, json!({ "query": long })).await;
    assert_eq!(status, 413);
    // Batches and non-JSON requests (cross-site forms) are refused.
    let (status, _) = post(&app, None, json!([{ "query": "{ books { id } }" }])).await;
    assert_eq!(status, 400);
    let res = reqwest::Client::new()
        .post(app.url("/graphql"))
        .header("content-type", "text/plain")
        .body(r#"{"query":"mutation { fail }"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 415);
    let res = reqwest::get(app.url("/graphql?query={books{id}}"))
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 405);
}

/// Aliases run a root field once each: one HTTP request (one hit of the
/// rate limit) must not try hundreds of values.
#[phurax::test]
async fn aliases_cannot_multiply_root_fields() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    let aliases = |n: usize| -> String {
        (0..n)
            .map(|i| format!("a{i}: books(first: {i}) {{ id }} "))
            .collect()
    };
    let (status, r) = post(
        &app,
        None,
        json!({ "query": format!("{{ {} }}", aliases(20)) }),
    )
    .await;
    assert_eq!(status, 200, "{r}");
    assert!(r["data"]["a19"].is_array(), "{r}");
    let (status, r) = post(
        &app,
        None,
        json!({ "query": format!("{{ {} }}", aliases(21)) }),
    )
    .await;
    assert_eq!(status, 400, "{r}");
    assert!(
        r["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("graphql.max_root_fields"),
        "{r}"
    );
    // Mutations: 10 by default, the 11th refused before any runs.
    let mutations: String = (0..11)
        .map(|i| {
            format!("m{i}: addBook(input: {{ title: \"MARKER{i}\", pageCount: 1 }}) {{ id }} ")
        })
        .collect();
    let (status, r) = post(
        &app,
        Some("alice; librarian"),
        json!({ "query": format!("mutation {{ {mutations} }}") }),
    )
    .await;
    assert_eq!(status, 400, "{r}");
    let (_, r) = post(&app, None, json!({ "query": "{ books { title } }" })).await;
    assert!(!r.to_string().contains("MARKER"), "no mutation ran: {r}");
    // Fragments do not get around it.
    let q = format!("{{ ...F ...F }} fragment F on Query {{ {} }}", aliases(11));
    let (status, _) = post(&app, None, json!({ "query": q })).await;
    assert_eq!(status, 400);
}

#[phurax::test]
async fn no_introspection_in_prod_unless_enabled() {
    let app = TestApp::start_with(
        Phurax::builder()
            .extension(TestIdentity)
            .set("graphql.introspection", false),
    )
    .await;
    let (_, r) = post(
        &app,
        None,
        json!({ "query": "{ __schema { queryType { name } } }" }),
    )
    .await;
    assert!(r["errors"].is_array(), "{r}");
    // No "did you mean" hints that would reveal field names either.
    let (_, r) = post(&app, None, json!({ "query": "{ bookz { id } }" })).await;
    assert!(!r.to_string().contains("Did you mean"), "{r}");

    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    let (_, r) = post(
        &app,
        None,
        json!({ "query": "{ __type(name: \"Book\") { fields { name type { kind ofType { name } } } } }" }),
    )
    .await;
    let mut fields: Vec<&str> = r["data"]["__type"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    // The order follows serde_json's map (declaration order with
    // `preserve_order`, as under --all-features).
    fields.sort_unstable();
    assert_eq!(
        fields,
        ["author", "id", "pageCount", "status", "title"],
        "{r}"
    );
    let sdl = phurax::graphql::sdl(app.container()).unwrap();
    assert!(sdl.contains("id: Long!"), "{sdl}");
    assert!(sdl.contains("pageCount: Int!"), "{sdl}");
    assert!(
        sdl.contains("addBook(input: NewBookInput!): Book!"),
        "{sdl}"
    );
    assert!(sdl.contains("enum Status"), "{sdl}");
}

/// A chunked body (no Content-Length, so the hardening layer cannot refuse
/// it up front) larger than `http.max_body_bytes` gets 413, instead of being
/// buffered whole.
#[phurax::test]
async fn chunked_bodies_over_the_limit_are_refused() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = TestApp::start_with(
        Phurax::builder()
            .extension(TestIdentity)
            .set("http.max_body_bytes", 1024),
    )
    .await;
    let mut tcp = tokio::net::TcpStream::connect(app.addr()).await.unwrap();
    let head = "POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
                Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    tcp.write_all(head.as_bytes()).await.unwrap();
    // {"query":"{ books { id } }","x":"AAAA…"}: valid JSON, 8 KiB.
    let body = format!(
        "{{\"query\":\"{{ books {{ id }} }}\",\"x\":\"{}\"}}",
        "A".repeat(8 * 1024)
    );
    for chunk in body.as_bytes().chunks(512) {
        let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
        frame.extend_from_slice(chunk);
        frame.extend_from_slice(b"\r\n");
        if tcp.write_all(&frame).await.is_err() {
            break;
        }
    }
    let _ = tcp.write_all(b"0\r\n\r\n").await;
    let mut response = Vec::new();
    let _ = tcp.read_to_end(&mut response).await;
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");

    // Below the limit, the same way: served.
    let (status, r) = post(&app, None, json!({ "query": "{ books { id } }" })).await;
    assert_eq!((status, &r["data"]), (200, &json!({ "books": [] })), "{r}");
}

/// Counts `graphql.refused` audit events on this thread.
struct AuditCounter(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl tracing::Subscriber for AuditCounter {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Action(bool);
        impl tracing::field::Visit for Action {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "action" && value == "graphql.refused" {
                    self.0 = true;
                }
            }
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
        }
        if event.metadata().target() == "phurax::audit" {
            let mut action = Action(false);
            event.record(&mut action);
            if action.0 {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Aliases of one protected field: one audit event for the request, not
/// one per alias.
#[phurax::test]
async fn refusals_are_audited_once_per_request() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(AuditCounter(count.clone()));
    // Within graphql.max_root_fields (20).
    let aliases: String = (0..20).map(|i| format!("a{i}: me ")).collect();
    let (status, r) = post(&app, None, json!({ "query": format!("{{ {aliases} }}") })).await;
    assert_eq!(status, 200);
    assert_eq!(r["errors"].as_array().map(Vec::len), Some(20), "{r}");
    assert_eq!(code(&r), "UNAUTHENTICATED", "{r}");
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// `#[middleware(global)]` reaches this endpoint kind as it reaches
/// `#[controller]` endpoints: it records the paths it saw.
#[derive(Default)]
#[service]
struct GlobalProbe;

static GLOBAL_SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[middleware(global)]
impl Middleware for GlobalProbe {
    async fn handle(
        &self,
        req: phurax::middleware::Request,
        next: phurax::middleware::Next,
    ) -> Result<phurax::middleware::Response> {
        GLOBAL_SEEN
            .lock()
            .unwrap()
            .push(req.uri().path().to_string());
        Ok(next.run(req).await)
    }
}

fn global_middleware_saw(path: &str) -> bool {
    GLOBAL_SEEN.lock().unwrap().iter().any(|p| p == path)
}

#[phurax::test]
async fn global_middleware_runs_on_graphql() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    let (status, _) = post(&app, None, json!({ "query": "{ books { id } }" })).await;
    assert_eq!(status, 200);
    assert!(global_middleware_saw("/graphql"));
}
