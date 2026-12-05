//! gRPC services: the access rule runs before the message is read,
//! validation, limits, audit and error mapping behave as for REST endpoints,
//! and a stock gRPC client (tonic) can call them.

use std::time::Duration;

use phurax::grpc::{Code, Status};
use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::{Config, Profile};

/// Looks up one order.
#[grpc_message]
pub struct GetOrder {
    /// The order id.
    #[tag(1)]
    pub id: String,
}

#[grpc_message]
#[derive(Validate, Clone, PartialEq)]
pub struct NewOrder {
    #[tag(1)]
    #[validate(length(min = 1, max = 20))]
    pub sku: String,
    #[tag(2)]
    #[validate(range(min = 1, max = 100))]
    pub quantity: u32,
    #[tag(3)]
    pub note: Option<String>,
    #[tag(4)]
    pub tags: Vec<String>,
    #[tag(5)]
    pub address: Option<Address>,
}

#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct Address {
    #[tag(1)]
    pub city: String,
    #[tag(2)]
    pub geo: Vec<f64>,
}

#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct Order {
    #[tag(1)]
    pub id: String,
    #[tag(2)]
    pub owner: String,
    #[tag(3)]
    pub request: NewOrder,
    #[tag(4)]
    pub paid: bool,
    #[tag(5)]
    pub total_cents: i64,
    #[tag(6)]
    pub receipt: Vec<u8>,
}

#[grpc_message]
pub struct Empty {}

#[service]
struct Orders;

#[grpc("shop.v1.Orders")]
impl Orders {
    /// Returns one order.
    #[rpc]
    #[permit_all]
    async fn get_order(&self, request: GetOrder) -> Result<Order> {
        match request.id.as_str() {
            "missing" => Err(Error::not_found("no such order")),
            "boom" => Err(Error::internal(std::io::Error::other(
                "connection to db-internal-7 failed: password s3cr3t",
            ))),
            id => Ok(Order {
                id: id.to_string(),
                owner: "nobody".into(),
                ..Default::default()
            }),
        }
    }

    #[rpc]
    #[roles_allowed("admin")]
    #[audited]
    async fn create_order(&self, request: NewOrder, principal: Principal) -> Result<Order> {
        Ok(Order {
            id: "o-1".into(),
            owner: principal.subject,
            total_cents: i64::from(request.quantity) * -250,
            paid: true,
            receipt: vec![0, 159, 255],
            request,
        })
    }

    #[rpc("Me")]
    #[authenticated]
    async fn whoami(&self, _request: Empty, principal: Principal) -> Result<GetOrder> {
        Ok(GetOrder {
            id: principal.subject,
        })
    }

    #[rpc]
    #[permit_all]
    async fn slow(&self, _request: Empty) -> Result<Empty> {
        tokio::time::sleep(Duration::from_secs(5)).await;
        Ok(Empty {})
    }

    #[rpc]
    #[permit_all]
    #[rate_limit(per_minute = 2)]
    async fn limited(&self, _request: Empty) -> Result<Empty> {
        Ok(Empty {})
    }
}

async fn start(toml: &str) -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .config(Config::from_toml_str(toml, Profile::Test).unwrap())
            .extension(TestIdentity),
    )
    .await
}

fn new_order() -> NewOrder {
    NewOrder {
        sku: "sku-1".into(),
        quantity: 3,
        note: Some("für Ümit".into()),
        tags: vec!["a".into(), "b".into()],
        address: Some(Address {
            city: "Köln".into(),
            geo: vec![50.94, 6.96],
        }),
    }
}

#[phurax::test]
async fn calls_run_under_the_access_rules() {
    let app = start("").await;
    // Public.
    let order: Order = app
        .grpc("shop.v1.Orders/GetOrder")
        .call(&GetOrder { id: "o-7".into() })
        .await
        .unwrap();
    assert_eq!(order.id, "o-7");

    // Anonymous, and authenticated without the role.
    let call = || app.grpc("shop.v1.Orders/CreateOrder");
    let err = call().call::<_, Order>(&new_order()).await.unwrap_err();
    assert_eq!(err.code, Code::Unauthenticated);
    let err = call()
        .header(TEST_USER_HEADER, "bob; user")
        .call::<_, Order>(&new_order())
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);

    // With the role: every field type survives the round trip.
    let order: Order = call()
        .header(TEST_USER_HEADER, "alice; admin")
        .call(&new_order())
        .await
        .unwrap();
    assert_eq!(order.owner, "alice");
    assert_eq!(order.request, new_order());
    assert_eq!((order.paid, order.total_cents), (true, -750));
    assert_eq!(order.receipt, vec![0, 159, 255]);

    // `#[rpc("Me")]` names the method; extractors work.
    let me: GetOrder = app
        .grpc("shop.v1.Orders/Me")
        .header(TEST_USER_HEADER, "carol")
        .call(&Empty {})
        .await
        .unwrap();
    assert_eq!(me.id, "carol");
    let err = app
        .grpc("shop.v1.Orders/Whoami")
        .header(TEST_USER_HEADER, "carol")
        .call::<_, GetOrder>(&Empty {})
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::NotFound, "{err:?}");
}

#[phurax::test]
async fn the_access_rule_runs_before_the_message_is_read() {
    let app = start("[http]\nmax_body_bytes = 256\n").await;
    let call = || app.grpc("shop.v1.Orders/CreateOrder");
    // Anonymous callers learn nothing from broken or invalid messages: the answer is always UNAUTHENTICATED.
    let invalid = NewOrder {
        quantity: 0,
        ..new_order()
    };
    assert_eq!(
        call().call::<_, Order>(&invalid).await.unwrap_err().code,
        Code::Unauthenticated
    );
    let err = call().call_raw(&[0xff; 16]).await.unwrap_err();
    assert_eq!(err.code, Code::Unauthenticated, "{err:?}");
    // The same messages from an administrator are refused for what they are.
    let admin = || call().header(TEST_USER_HEADER, "alice; admin");
    let err = admin().call::<_, Order>(&invalid).await.unwrap_err();
    assert_eq!(err.code, Code::InvalidArgument);
    assert!(err.message.contains("quantity"), "{err:?}");
    let secret = b"\x0a\x7fs3cr3t-value".to_vec();
    let err = admin().call_raw(&secret).await.unwrap_err();
    assert_eq!(
        err,
        Status::new(
            Code::InvalidArgument,
            "the request message could not be decoded"
        )
    );
    // `http.max_body_bytes` limits messages as it limits request bodies.
    let err = admin().call_raw(&vec![0; 4096]).await.unwrap_err();
    assert_eq!(err.code, Code::ResourceExhausted, "{err:?}");
}

#[phurax::test]
async fn errors_keep_their_meaning_and_hide_internals() {
    let app = start("").await;
    let get = |id: &str| {
        let id = id.to_string();
        let call = app.grpc("shop.v1.Orders/GetOrder");
        async move { call.call::<_, Order>(&GetOrder { id }).await.unwrap_err() }
    };
    assert_eq!(
        get("missing").await,
        Status::new(Code::NotFound, "no such order")
    );
    let err = get("boom").await;
    assert_eq!(err.code, Code::Internal);
    assert!(
        err.message.starts_with("internal error (error id "),
        "{err:?}"
    );
    assert!(!err.message.contains("s3cr3t") && !err.message.contains("db-internal"));
}

#[phurax::test]
async fn only_grpc_over_http2_is_served() {
    let app = start("").await;
    let url = app.url("/shop.v1.Orders/GetOrder");
    let http = reqwest::Client::new();
    // A browser form or JSON client does not reach the method.
    for content_type in ["application/json", "text/plain", "application/grpc-web"] {
        let res = http
            .post(&url)
            .header("content-type", content_type)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 415, "{content_type}");
    }
    // gRPC needs HTTP/2.
    let res = http
        .post(&url)
        .header("content-type", "application/grpc")
        .body(vec![0u8; 5])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 505);
    assert_eq!(http.get(&url).send().await.unwrap().status(), 405);

    let call = || app.grpc("shop.v1.Orders/GetOrder");
    // Compressed messages, a second message, a missing frame.
    let err = call().send(vec![1, 0, 0, 0, 0]).await.unwrap_err();
    assert_eq!(err.code, Code::Unimplemented);
    let err = call()
        .header("grpc-encoding", "gzip")
        .call_raw(&[])
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::Unimplemented);
    let err = call()
        .send(vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::InvalidArgument);
    let err = call().send(vec![0, 0]).await.unwrap_err();
    assert_eq!(err.code, Code::InvalidArgument);
    // An unknown method of the service.
    let err = app
        .grpc("shop.v1.Orders/Nope")
        .call::<_, Empty>(&Empty {})
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::NotFound);
}

#[phurax::test]
async fn deadlines_and_rate_limits() {
    let app = start("").await;
    let started = std::time::Instant::now();
    let err = app
        .grpc("shop.v1.Orders/Slow")
        .header("grpc-timeout", "200m")
        .call::<_, Empty>(&Empty {})
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_secs(3));
    let err = app
        .grpc("shop.v1.Orders/Slow")
        .header("grpc-timeout", "soon")
        .call::<_, Empty>(&Empty {})
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::InvalidArgument);

    let limited = || {
        app.grpc("shop.v1.Orders/Limited")
            .call::<_, Empty>(&Empty {})
    };
    limited().await.unwrap();
    limited().await.unwrap();
    assert_eq!(limited().await.unwrap_err().code, Code::ResourceExhausted);
}

#[phurax::test]
async fn services_are_listed_and_described() {
    let routes: Vec<_> = phurax::web::routes()
        .into_iter()
        .filter(|r| r.method == "GRPC")
        .map(|r| (r.path, r.access.describe(), r.audited))
        .collect();
    assert!(
        routes.iter().any(
            |(path, access, audited)| *path == "/shop.v1.Orders/CreateOrder"
                && access.contains("admin")
                && *audited
        ),
        "{routes:?}"
    );
    assert_eq!(routes.len(), 5);

    let files = phurax::grpc::proto_files();
    let proto = &files["shop.v1.proto"];
    for needle in [
        "syntax = \"proto3\";",
        "package shop.v1;",
        "service Orders {",
        "  // Returns one order.\n",
        "  rpc GetOrder (GetOrder) returns (Order);",
        "  rpc Me (Empty) returns (GetOrder);",
        "// Looks up one order.\nmessage GetOrder {\n  // The order id.\n  string id = 1;\n}",
        "message Empty {\n}",
        "  uint32 quantity = 2;\n  optional string note = 3;\n  repeated string tags = 4;\n  optional Address address = 5;",
        "  repeated double geo = 2;",
        "  NewOrder request = 3;\n  bool paid = 4;\n  int64 total_cents = 5;\n  bytes receipt = 6;",
    ] {
        assert!(proto.contains(needle), "missing `{needle}` in:\n{proto}");
    }
    assert_eq!(proto.matches("message Address {").count(), 1);
}

/// A stock gRPC client understands the service.
#[phurax::test]
async fn a_tonic_client_can_call_the_service() {
    use axum::http::uri::PathAndQuery;
    let app = start("").await;
    let channel = tonic::transport::Endpoint::from_shared(app.url(""))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = tonic::client::Grpc::new(channel);
    let mut call = async |user: Option<&str>, request: NewOrder| {
        let mut request = tonic::Request::new(request);
        if let Some(user) = user {
            request
                .metadata_mut()
                .insert(TEST_USER_HEADER, user.parse().unwrap());
        }
        client.ready().await.unwrap();
        client
            .unary::<NewOrder, Order, _>(
                request,
                PathAndQuery::from_static("/shop.v1.Orders/CreateOrder"),
                tonic_prost::ProstCodec::default(),
            )
            .await
    };
    let order = call(Some("alice; admin"), new_order())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (order.owner.as_str(), &order.request),
        ("alice", &new_order())
    );

    let err = call(None, new_order()).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
    let err = call(Some("bob; user"), new_order()).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    let invalid = NewOrder {
        sku: "ä".repeat(30),
        ..new_order()
    };
    let err = call(Some("alice; admin"), invalid).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert!(
        err.message().contains("sku") && !err.message().contains('ä'),
        "{err:?}"
    );
}
