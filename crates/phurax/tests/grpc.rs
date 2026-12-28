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

#[grpc_message]
#[derive(Validate, Clone, PartialEq)]
pub struct Item {
    #[tag(1)]
    #[validate(length(min = 1, max = 8))]
    pub name: String,
    #[tag(2)]
    pub payload: Vec<u8>,
}

#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct Count {
    #[tag(1)]
    pub n: u32,
}

fn item(name: &str) -> Item {
    Item {
        name: name.into(),
        payload: Vec::new(),
    }
}

/// Set when the producer of an endless stream is dropped.
static ENDLESS_STOPPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Messages named `probe` that `Collect` has seen.
static COLLECTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

struct Stopped;

impl Drop for Stopped {
    fn drop(&mut self) {
        ENDLESS_STOPPED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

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

    #[rpc]
    #[authenticated]
    #[rate_limit(per_minute = 1)]
    async fn limited_own(&self, _request: Empty) -> Result<Empty> {
        Ok(Empty {})
    }

    /// Counts up to `n`.
    #[rpc]
    #[authenticated]
    async fn count(&self, request: Count, principal: Principal) -> Result<ResponseStream<Item>> {
        if request.n == 0 {
            return Err(Error::bad_request("n must be positive"));
        }
        Ok(ResponseStream::new(move |out| async move {
            if request.n >= 1000 {
                // Never ends on its own. 1001 reports when it is dropped.
                let _stopped = (request.n == 1001).then(|| Stopped);
                loop {
                    out.send(item("tick")).await?;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            for i in 1..=request.n {
                if i == 3 && request.n == 99 {
                    return Err(Error::internal(std::io::Error::other(
                        "connection to db-internal-7 failed: password s3cr3t",
                    )));
                }
                out.send(item(&format!("{}-{i}", principal.subject)))
                    .await?;
            }
            Ok(())
        }))
    }

    #[rpc]
    #[permit_all]
    async fn fixed(&self, request: Count) -> Result<ResponseStream<Item>> {
        if request.n == 0 {
            return Ok(ResponseStream::from_messages([item("a"), item("b")]));
        }
        Ok(ResponseStream::from_stream(futures_util::stream::iter([
            Ok(item("a")),
            Err(Error::not_found("no more items")),
            Ok(item("never sent")),
        ])))
    }

    #[rpc]
    #[roles_allowed("admin")]
    async fn collect(&self, mut request: Streaming<Item>) -> Result<Count> {
        let mut n = 0;
        while let Some(item) = request.message().await? {
            if item.name == "probe" {
                COLLECTED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            n += 1;
        }
        Ok(Count { n })
    }

    #[rpc]
    #[authenticated]
    async fn echo(&self, mut request: Streaming<Item>) -> Result<ResponseStream<Item>> {
        Ok(ResponseStream::new(move |out| async move {
            while let Some(item) = request.message().await? {
                out.send(item).await?;
            }
            Ok(())
        }))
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
    for content_type in [
        "application/json",
        "text/plain",
        "application/grpc-web-text",
    ] {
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
    // A compressed frame without grpc-encoding, an unknown encoding, a
    // second message, a missing frame.
    let err = call().send(vec![1, 0, 0, 0, 0]).await.unwrap_err();
    assert_eq!(err.code, Code::Internal);
    let err = call()
        .header("grpc-encoding", "br")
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

/// F-005: calls an account's own limit refuses do not spend the budget it
/// shares with the other accounts at its address, so one account cannot
/// lock them out.
#[phurax::test]
async fn one_account_cannot_exhaust_its_address() {
    let app = start("").await;
    let own = |user: &str| {
        app.grpc("shop.v1.Orders/LimitedOwn")
            .header(TEST_USER_HEADER, user)
            .call::<_, Empty>(&Empty {})
    };
    own("mallory-grpc").await.unwrap();
    // More refused calls than the shared budget (10 times the limit).
    for _ in 0..15 {
        assert_eq!(
            own("mallory-grpc").await.unwrap_err().code,
            Code::ResourceExhausted
        );
    }
    own("victim-grpc").await.unwrap();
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
    assert_eq!(routes.len(), 10);

    let files = phurax::grpc::proto_files();
    let proto = &files["shop.v1.proto"];
    for needle in [
        "syntax = \"proto3\";",
        "package shop.v1;",
        "service Orders {",
        "  // Returns one order.\n",
        "  rpc GetOrder (GetOrder) returns (Order);",
        "  rpc Me (Empty) returns (GetOrder);",
        "  // Counts up to `n`.\n  // Access: authenticated\n  rpc Count (Count) returns (stream Item);",
        "  rpc Collect (stream Item) returns (Count);",
        "  rpc Echo (stream Item) returns (stream Item);",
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

fn frame(message: &impl phurax::grpc::ProtoMessage) -> Vec<u8> {
    let bytes = message.encode_to_vec();
    let mut out = vec![0u8];
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&bytes);
    out
}

#[phurax::test]
async fn response_streams() {
    let app = start("").await;
    let count = async |n: u32| {
        app.grpc("shop.v1.Orders/Count")
            .header(TEST_USER_HEADER, "alice; user")
            .stream::<_, Item>(&[Count { n }])
            .await
    };
    let (items, status) = count(3).await;
    assert_eq!(status.code, Code::Ok, "{status:?}");
    assert_eq!(items, [item("alice-1"), item("alice-2"), item("alice-3")]);

    // The access rule: no stream for anonymous callers.
    let (items, status) = app
        .grpc("shop.v1.Orders/Count")
        .stream::<_, Item>(&[Count { n: 3 }])
        .await;
    assert_eq!((items.len(), status.code), (0, Code::Unauthenticated));

    // An error before the stream starts.
    let (items, status) = count(0).await;
    assert_eq!((items.len(), status.code), (0, Code::InvalidArgument));

    // An error inside the stream ends it; internals stay in the log.
    let (items, status) = count(99).await;
    assert_eq!(items, [item("alice-1"), item("alice-2")]);
    assert_eq!(status.code, Code::Internal);
    assert!(
        status.message.starts_with("internal error (error id ")
            && !status.message.contains("s3cr3t"),
        "{status:?}"
    );
    let (items, status) = app
        .grpc("shop.v1.Orders/Fixed")
        .stream::<_, Item>(&[Count { n: 1 }])
        .await;
    assert_eq!(items, [item("a")]);
    assert_eq!(status, Status::new(Code::NotFound, "no more items"));
    let (items, status) = app
        .grpc("shop.v1.Orders/Fixed")
        .stream::<_, Item>(&[Count { n: 0 }])
        .await;
    assert_eq!((items.len(), status.code), (2, Code::Ok));

    // The deadline of the caller ends a stream that would never end.
    let started = std::time::Instant::now();
    let (items, status) = app
        .grpc("shop.v1.Orders/Count")
        .header(TEST_USER_HEADER, "alice; user")
        .header("grpc-timeout", "300m")
        .stream::<_, Item>(&[Count { n: 1000 }])
        .await;
    assert_eq!(status.code, Code::DeadlineExceeded, "{status:?}");
    assert!(!items.is_empty() && started.elapsed() < Duration::from_secs(3));

    // A method with one request message takes exactly one.
    let (_, status) = app
        .grpc("shop.v1.Orders/Count")
        .header(TEST_USER_HEADER, "alice; user")
        .stream::<_, Item>(&[Count { n: 1 }, Count { n: 2 }])
        .await;
    assert_eq!(status.code, Code::InvalidArgument, "{status:?}");
}

#[phurax::test]
async fn request_streams_are_guarded_message_by_message() {
    use std::sync::atomic::Ordering;
    let app = start("[http]\nmax_body_bytes = 2048\n").await;
    let collect = || app.grpc("shop.v1.Orders/Collect");
    let admin = || collect().header(TEST_USER_HEADER, "alice; admin");
    let items = [item("a"), item("b"), item("c")];

    // Nothing of a stream is read for callers who may not call the method.
    let probes = [item("probe"), item("probe")];
    let (_, status) = collect().stream::<_, Count>(&probes).await;
    assert_eq!(status.code, Code::Unauthenticated);
    let err = collect().send(vec![0xff; 64]).await.unwrap_err();
    assert_eq!(err.code, Code::Unauthenticated);
    let (_, status) = collect()
        .header(TEST_USER_HEADER, "bob; user")
        .stream::<_, Count>(&probes)
        .await;
    assert_eq!(status.code, Code::PermissionDenied);
    assert_eq!(COLLECTED.load(Ordering::SeqCst), 0);
    let (reply, _) = admin().stream::<_, Count>(&probes).await;
    assert_eq!(reply, [Count { n: 2 }]);
    assert_eq!(COLLECTED.load(Ordering::SeqCst), 2);

    let (reply, status) = admin().stream::<_, Count>(&items).await;
    assert_eq!((reply, status.code), (vec![Count { n: 3 }], Code::Ok));
    let (reply, status) = admin().stream::<Item, Count>(&[]).await;
    assert_eq!((reply, status.code), (vec![Count { n: 0 }], Code::Ok));

    // Every message is validated; the value is not echoed.
    let (reply, status) = admin()
        .stream::<_, Count>(&[item("a"), item(&"ä".repeat(30))])
        .await;
    assert_eq!((reply.len(), status.code), (0, Code::InvalidArgument));
    assert!(
        status.message.contains("name") && !status.message.contains('ä'),
        "{status:?}"
    );

    // A message that announces more than `http.max_body_bytes` is refused
    // at its header, before it is buffered.
    let mut body = frame(&item("a"));
    body.extend_from_slice(&[0, 0x7f, 0xff, 0xff, 0xff, 1, 2, 3]);
    let err = admin().send(body).await.unwrap_err();
    assert_eq!(err.code, Code::ResourceExhausted, "{err:?}");
    assert!(err.message.contains("2048"), "{err:?}");

    // Broken streams: undecodable, cut off, compressed.
    let mut body = frame(&item("a"));
    body.extend_from_slice(&[0, 0, 0, 0, 14]);
    body.extend_from_slice(b"\x0a\x7fs3cr3t-value");
    let err = admin().send(body).await.unwrap_err();
    assert_eq!(
        err,
        Status::new(
            Code::InvalidArgument,
            "a message of the request stream could not be decoded"
        )
    );
    let mut body = frame(&item("a"));
    body.extend_from_slice(&[0, 0, 0, 0, 10, 1, 2]);
    let err = admin().send(body).await.unwrap_err();
    assert_eq!(err.code, Code::InvalidArgument, "{err:?}");
    let mut body = frame(&item("a"));
    body[0] = 1;
    let err = admin().send(body).await.unwrap_err();
    assert_eq!(err.code, Code::InvalidArgument, "{err:?}");
    let err = admin()
        .header("grpc-encoding", "br")
        .send(frame(&item("a")))
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::Unimplemented, "{err:?}");
    // Compressed stream messages are limited after decompression too.
    let mut bomb = vec![0x0a, 0x80, 0x80, 0x40];
    bomb.extend(std::iter::repeat_n(b'a', 1 << 20));
    let err = admin()
        .header("grpc-encoding", "gzip")
        .send(raw_frame(1, &gzip(&bomb)))
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::ResourceExhausted, "{err:?}");
}

/// A stock gRPC client streams in both directions, message by message.
#[phurax::test]
async fn a_tonic_client_can_stream() {
    use phurax_http::http::uri::PathAndQuery;
    use std::sync::atomic::Ordering;
    let app = start("[http]\nmax_body_bytes = 2048\n").await;
    let channel = tonic::transport::Endpoint::from_shared(app.url(""))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = tonic::client::Grpc::new(channel);
    fn as_user<T>(user: &str, request: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(request);
        request
            .metadata_mut()
            .insert(TEST_USER_HEADER, user.parse().unwrap());
        request
    }
    let codec = tonic_prost::ProstCodec::<Item, Item>::default;

    // Bidirectional: every message is answered before the next is sent.
    let (tx, rx) = tokio::sync::mpsc::channel::<Item>(1);
    let outgoing = futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    });
    client.ready().await.unwrap();
    let mut replies = client
        .streaming(
            as_user("alice; user", outgoing),
            PathAndQuery::from_static("/shop.v1.Orders/Echo"),
            codec(),
        )
        .await
        .unwrap()
        .into_inner();
    for name in ["one", "two", "three"] {
        tx.send(item(name)).await.unwrap();
        assert_eq!(replies.message().await.unwrap(), Some(item(name)));
    }
    // An invalid message ends the call with its status.
    tx.send(item("far too long a name")).await.unwrap();
    let err = replies.message().await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err:?}");
    drop(tx);

    // Client streaming, without a content length: the limit holds for
    // every message.
    client.ready().await.unwrap();
    let count = client
        .client_streaming::<_, Item, Count, _>(
            as_user(
                "alice; admin",
                futures_util::stream::iter([item("a"), item("b")]),
            ),
            PathAndQuery::from_static("/shop.v1.Orders/Collect"),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(count, Count { n: 2 });
    let large = Item {
        name: "large".into(),
        payload: vec![7; 4096],
    };
    client.ready().await.unwrap();
    let err = client
        .client_streaming::<_, Item, Count, _>(
            as_user(
                "alice; admin",
                futures_util::stream::iter([item("a"), large]),
            ),
            PathAndQuery::from_static("/shop.v1.Orders/Collect"),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted, "{err:?}");

    // Server streaming; a caller that goes away stops the method.
    client.ready().await.unwrap();
    let mut ticks = client
        .server_streaming::<Count, Item, _>(
            as_user("alice; user", Count { n: 1001 }),
            PathAndQuery::from_static("/shop.v1.Orders/Count"),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ticks.message().await.unwrap(), Some(item("tick")));
    assert!(!ENDLESS_STOPPED.load(Ordering::SeqCst));
    drop(ticks);
    let stopped = async {
        while !ENDLESS_STOPPED.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), stopped)
        .await
        .expect("the method keeps running after the caller went away");
}

/// A stock gRPC client understands the service.
#[phurax::test]
async fn a_tonic_client_can_call_the_service() {
    use phurax_http::http::uri::PathAndQuery;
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

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn raw_frame(flag: u8, message: &[u8]) -> Vec<u8> {
    let mut f = vec![flag];
    f.extend_from_slice(&(message.len() as u32).to_be_bytes());
    f.extend_from_slice(message);
    f
}

#[phurax::test]
async fn gzip_requests_are_limited_after_decompression() {
    let app = start("[http]\nmax_body_bytes = 4096\n").await;
    let message = prost::Message::encode_to_vec(&GetOrder { id: "o-gz".into() });
    let reply = app
        .grpc("shop.v1.Orders/GetOrder")
        .header("grpc-encoding", "gzip")
        .send(raw_frame(1, &gzip(&message)))
        .await
        .unwrap();
    let order: Order = prost::Message::decode(reply.as_slice()).unwrap();
    assert_eq!(order.id, "o-gz");
    // A bomb: a few hundred compressed bytes that expand to 1 MB.
    let mut bomb = vec![0x0a, 0x80, 0x80, 0x40];
    bomb.extend(std::iter::repeat_n(b'a', 1 << 20));
    let packed = gzip(&bomb);
    assert!(packed.len() < 4096);
    let err = app
        .grpc("shop.v1.Orders/GetOrder")
        .header("grpc-encoding", "gzip")
        .send(raw_frame(1, &packed))
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::ResourceExhausted, "{err:?}");

    // tonic with gzip.
    let channel = tonic::transport::Endpoint::from_shared(app.url(""))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        tonic::client::Grpc::new(channel).send_compressed(tonic::codec::CompressionEncoding::Gzip);
    client.ready().await.unwrap();
    let order: Order = client
        .unary::<GetOrder, Order, _>(
            tonic::Request::new(GetOrder {
                id: "o-tonic".into(),
            }),
            phurax_http::http::uri::PathAndQuery::from_static("/shop.v1.Orders/GetOrder"),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(order.id, "o-tonic");
}

/// Splits a gRPC-Web body into its frames: `(flag, bytes)`.
fn web_frames(mut body: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while body.len() >= 5 {
        let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        out.push((body[0], body[5..5 + len].to_vec()));
        body = &body[5 + len..];
    }
    assert!(body.is_empty());
    out
}

#[phurax::test]
async fn grpc_web_from_browsers() {
    let app = start("").await;
    let http = reqwest::Client::new();
    let post = |path: &str, body: Vec<u8>, user: Option<&str>| {
        let mut req = http
            .post(app.url(path))
            .header("content-type", "application/grpc-web+proto")
            .header("x-grpc-web", "1")
            .body(body);
        if let Some(u) = user {
            req = req.header(TEST_USER_HEADER, u);
        }
        req.send()
    };
    // HTTP/1.1, as browsers send it.
    let message = prost::Message::encode_to_vec(&GetOrder { id: "o-web".into() });
    let res = post("/shop.v1.Orders/GetOrder", raw_frame(0, &message), None)
        .await
        .unwrap();
    assert_eq!(res.version(), reqwest::Version::HTTP_11);
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "application/grpc-web+proto");
    let frames = web_frames(&res.bytes().await.unwrap());
    assert_eq!(frames.len(), 2, "{frames:?}");
    let order: Order = prost::Message::decode(frames[0].1.as_slice()).unwrap();
    assert_eq!(order.id, "o-web");
    assert_eq!(frames[1].0, 0x80);
    let trailers = String::from_utf8(frames[1].1.clone()).unwrap();
    assert!(trailers.contains("grpc-status: 0\r\n"), "{trailers}");

    // Errors and access rules as for gRPC: the status in the headers.
    let missing = prost::Message::encode_to_vec(&GetOrder {
        id: "missing".into(),
    });
    let res = post("/shop.v1.Orders/GetOrder", raw_frame(0, &missing), None)
        .await
        .unwrap();
    assert_eq!(res.headers()["grpc-status"], "5");
    let res = post("/shop.v1.Orders/CreateOrder", raw_frame(0, &[]), None)
        .await
        .unwrap();
    assert_eq!(res.headers()["grpc-status"], "16");
    let internal = prost::Message::encode_to_vec(&GetOrder { id: "boom".into() });
    let res = post("/shop.v1.Orders/GetOrder", raw_frame(0, &internal), None)
        .await
        .unwrap();
    assert_eq!(res.headers()["grpc-status"], "13");
    let text =
        format!("{:?}", res.headers()) + &String::from_utf8_lossy(&res.bytes().await.unwrap());
    assert!(!text.contains("s3cr3t"), "{text}");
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
async fn global_middleware_runs_on_rpcs() {
    let app = start("").await;
    let order: Order = app
        .grpc("shop.v1.Orders/GetOrder")
        .call(&GetOrder { id: "o-8".into() })
        .await
        .unwrap();
    assert_eq!(order.id, "o-8");
    assert!(global_middleware_saw("/shop.v1.Orders/GetOrder"));
}
