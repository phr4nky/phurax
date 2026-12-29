//! The standard gRPC services: `grpc.health.v1.Health` reports the
//! readiness checks to probes, and server reflection describes the services
//! to tools, only where `[grpc] reflection` allows it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use phurax::core::{Container, Extension, HealthCheck};
use phurax::grpc::Code;
use phurax::grpc_std::{
    HealthCheckRequest, HealthCheckResponse, ServerReflectionRequest, ServerReflectionResponse,
    ServingStatus,
};
use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::{Config, Profile};
use prost_reflect::DescriptorPool;

/// A thing in stock.
#[grpc_enum]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Unspecified = 0,
    Tool = 1,
}

#[grpc_message]
pub struct Find {
    #[tag(1)]
    pub name: String,
    #[tag(2)]
    pub kind: Option<Kind>,
}

#[grpc_message]
pub struct Thing {
    #[tag(1)]
    pub name: String,
    #[tag(2)]
    pub kind: Kind,
    #[tag(3)]
    pub stock: std::collections::BTreeMap<String, u32>,
    #[tag(4)]
    pub parts: Vec<Find>,
}

#[service]
struct Things;

#[grpc("demo.v1.Things")]
impl Things {
    #[rpc]
    #[authenticated]
    async fn find(&self, request: Find) -> Result<Thing> {
        Ok(Thing {
            name: request.name,
            ..Default::default()
        })
    }
}

/// A readiness check the test switches: one per app, so tests running at
/// the same time do not see each other's switch.
struct Switch(Arc<AtomicBool>);

#[async_trait::async_trait]
impl HealthCheck for Switch {
    fn name(&self) -> &str {
        "switch"
    }
    async fn check(&self) -> std::result::Result<(), String> {
        if self.0.load(Ordering::SeqCst) {
            Err("db password s3cr3t rejected".into())
        } else {
            Ok(())
        }
    }
}

struct Checks(Arc<AtomicBool>);

#[async_trait::async_trait]
impl Extension for Checks {
    fn name(&self) -> &'static str {
        "checks"
    }
    async fn register(&self, container: &Arc<Container>) -> phurax::Result<()> {
        container.add_health_check(Arc::new(Switch(self.0.clone())));
        Ok(())
    }
}

async fn start(toml: &str, profile: Profile) -> TestApp {
    start_switched(toml, profile).await.0
}

/// The app and the switch of its readiness check.
async fn start_switched(toml: &str, profile: Profile) -> (TestApp, Arc<AtomicBool>) {
    let down = Arc::new(AtomicBool::new(false));
    let mut builder = Phurax::builder()
        .config(Config::from_toml_str(toml, profile).unwrap())
        .extension(Checks(down.clone()));
    if profile == Profile::Test {
        builder = builder.extension(TestIdentity);
    }
    (TestApp::start_with(builder).await, down)
}

fn health(service: &str) -> HealthCheckRequest {
    HealthCheckRequest {
        service: service.into(),
    }
}

#[phurax::test]
async fn health_reports_the_readiness_checks() {
    let (app, down) = start_switched("", Profile::Test).await;
    let check = async |service: &str| {
        app.grpc("grpc.health.v1.Health/Check")
            .call::<_, HealthCheckResponse>(&health(service))
            .await
    };
    // Public, without credentials, like /q/health.
    assert_eq!(check("").await.unwrap().status, ServingStatus::Serving);
    assert_eq!(
        check("demo.v1.Things").await.unwrap().status,
        ServingStatus::Serving
    );
    assert_eq!(
        check("demo.v1.Nope").await.unwrap_err().code,
        Code::NotFound
    );

    // Results are shared for about a second (READINESS_CACHE): a flood of
    // probes runs the checks once.
    let wait = || tokio::time::sleep(phurax::core::READINESS_CACHE + Duration::from_millis(100));
    down.store(true, Ordering::SeqCst);
    wait().await;
    let answer = check("").await.unwrap();
    down.store(false, Ordering::SeqCst);
    assert_eq!(answer.status, ServingStatus::NotServing);
    wait().await;

    // A stock client (tonic) watches: the first message is the current status.
    use phurax_http::http::uri::PathAndQuery;
    let channel = tonic::transport::Endpoint::from_shared(app.url(""))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = tonic::client::Grpc::new(channel);
    client.ready().await.unwrap();
    let mut stream = client
        .server_streaming::<HealthCheckRequest, HealthCheckResponse, _>(
            tonic::Request::new(health("")),
            PathAndQuery::from_static("/grpc.health.v1.Health/Watch"),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap()
        .into_inner();
    let first = stream.message().await.unwrap().unwrap();
    assert_eq!(first.status, ServingStatus::Serving);
    client.ready().await.unwrap();
    let mut unknown = client
        .server_streaming::<HealthCheckRequest, HealthCheckResponse, _>(
            tonic::Request::new(health("demo.v1.Nope")),
            PathAndQuery::from_static("/grpc.health.v1.Health/Watch"),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        unknown.message().await.unwrap().unwrap().status,
        ServingStatus::ServiceUnknown
    );
}

#[phurax::test]
async fn health_can_be_turned_off() {
    let app = start("[grpc]\nhealth = false", Profile::Test).await;
    let err = app
        .grpc("grpc.health.v1.Health/Check")
        .call::<_, HealthCheckResponse>(&health(""))
        .await
        .unwrap_err();
    assert_ne!(err.code, Code::Ok);
}

fn ask(f: impl FnOnce(&mut ServerReflectionRequest)) -> ServerReflectionRequest {
    let mut r = ServerReflectionRequest {
        host: "localhost".into(),
        ..Default::default()
    };
    f(&mut r);
    r
}

#[phurax::test]
async fn reflection_describes_the_services_to_tools() {
    let app = start("", Profile::Test).await;
    let (answers, status) = app
        .grpc("grpc.reflection.v1.ServerReflection/ServerReflectionInfo")
        .stream::<_, ServerReflectionResponse>(&[
            ask(|r| r.list_services = Some(String::new())),
            ask(|r| r.file_containing_symbol = Some("demo.v1.Things.Find".into())),
            ask(|r| r.file_by_filename = Some("grpc.health.v1.proto".into())),
            ask(|r| r.file_containing_symbol = Some("demo.v1.Secret".into())),
        ])
        .await;
    assert_eq!(status.code, Code::Ok, "{status:?}");
    assert_eq!(answers.len(), 4);

    let names: Vec<_> = answers[0]
        .list_services_response
        .as_ref()
        .unwrap()
        .service
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    for name in [
        "demo.v1.Things",
        "grpc.health.v1.Health",
        "grpc.reflection.v1.ServerReflection",
    ] {
        assert!(names.contains(&name), "{names:?}");
    }
    assert_eq!(answers[0].valid_host, "localhost");
    assert!(answers[0].original_request.is_some());

    // The descriptors are valid for an independent implementation: every
    // type resolves, maps are map entries, optional fields are proto3
    // optional.
    let mut pool = DescriptorPool::new();
    for answer in &answers[1..3] {
        for file in &answer
            .file_descriptor_response
            .as_ref()
            .unwrap()
            .file_descriptor_proto
        {
            pool.decode_file_descriptor_proto(file.as_slice()).unwrap();
        }
    }
    let service = pool.get_service_by_name("demo.v1.Things").unwrap();
    let find = service.methods().next().unwrap();
    assert_eq!(find.input().full_name(), "demo.v1.Find");
    assert_eq!(find.output().full_name(), "demo.v1.Thing");
    let thing = pool.get_message_by_name("demo.v1.Thing").unwrap();
    assert!(thing.get_field_by_name("stock").unwrap().is_map());
    assert!(thing.get_field_by_name("parts").unwrap().is_list());
    assert_eq!(
        thing
            .get_field_by_name("kind")
            .unwrap()
            .kind()
            .as_enum()
            .unwrap()
            .full_name(),
        "demo.v1.Kind"
    );
    let find_msg = pool.get_message_by_name("demo.v1.Find").unwrap();
    assert!(
        find_msg
            .get_field_by_name("kind")
            .unwrap()
            .supports_presence()
    );
    assert!(pool.get_service_by_name("grpc.health.v1.Health").is_some());

    let error = answers[3].error_response.as_ref().unwrap();
    assert_eq!(error.error_code, Code::NotFound as i32);
}

#[phurax::test]
async fn reflection_can_be_off_or_require_a_login() {
    let reflect = async |app: &TestApp, user: Option<&str>| {
        let mut call = app.grpc("grpc.reflection.v1.ServerReflection/ServerReflectionInfo");
        if let Some(user) = user {
            call = call.header(TEST_USER_HEADER, user);
        }
        call.stream::<_, ServerReflectionResponse>(&[ask(|r| {
            r.list_services = Some(String::new())
        })])
        .await
    };
    // Off (the default in prod, see the unit test): no answer at all.
    let off = start("[grpc]\nreflection = \"off\"", Profile::Test).await;
    let (answers, status) = reflect(&off, Some("alice")).await;
    assert!(answers.is_empty());
    assert_ne!(status.code, Code::Ok);
    // Health stays on, for the whole server only: it does not tell which
    // services exist either (K73).
    let up = off
        .grpc("grpc.health.v1.Health/Check")
        .call::<_, HealthCheckResponse>(&health(""))
        .await
        .unwrap();
    assert_eq!(up.status, ServingStatus::Serving);
    for service in ["demo.v1.Things", "demo.v1.Nope"] {
        let e = off
            .grpc("grpc.health.v1.Health/Check")
            .call::<_, HealthCheckResponse>(&health(service))
            .await
            .unwrap_err();
        assert_eq!(e.code, Code::NotFound, "{service}");
    }
    let named = start(
        "[grpc]\nreflection = \"off\"\nhealth_by_service = true",
        Profile::Test,
    )
    .await;
    let up = named
        .grpc("grpc.health.v1.Health/Check")
        .call::<_, HealthCheckResponse>(&health("demo.v1.Things"))
        .await
        .unwrap();
    assert_eq!(up.status, ServingStatus::Serving);

    let guarded = start("[grpc]\nreflection = \"authenticated\"", Profile::Test).await;
    let (answers, status) = reflect(&guarded, None).await;
    assert!(answers.is_empty());
    assert_eq!(status.code, Code::Unauthenticated);
    let (answers, status) = reflect(&guarded, Some("alice")).await;
    assert_eq!(status.code, Code::Ok);
    assert_eq!(answers.len(), 1);
}

#[phurax::test]
async fn standard_services_stay_out_of_the_proto_files() {
    let files = phurax::grpc::proto_files();
    assert!(files.contains_key("demo.v1.proto"));
    assert!(files.keys().all(|f| !f.starts_with("grpc.")), "{files:?}");
}
