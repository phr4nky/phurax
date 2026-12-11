//! The standard gRPC services every Phurax gRPC server offers:
//!
//! - `grpc.health.v1.Health` (`Check`, `Watch`): the readiness checks of
//!   `/q/health/ready`, for Kubernetes gRPC probes, load balancers and
//!   service meshes. Public, like `/q/health`; `[grpc] health = false`
//!   turns it off. The checks run at most about once a second for all
//!   callers together (the result is shared with `/q/health/ready`), and at
//!   most `max_health_watchers` `Watch` streams are open at once (default
//!   100; more get `RESOURCE_EXHAUSTED`).
//! - `grpc.reflection.v1.ServerReflection` (and `v1alpha`): the services
//!   and messages of the application, for grpcurl, Postman and other
//!   tools. `[grpc] reflection = "off" | "public" | "authenticated"`; the
//!   default is `public` in dev and test and `off` in prod, because the
//!   schema tells a caller what to try.
//!
//! ```toml
//! [grpc]
//! health = true                 # default
//! max_health_watchers = 100     # default: open Health/Watch streams at most
//! reflection = "authenticated"  # default: "public" in dev/test, "off" in prod
//! ```

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{Next, from_fn};
use axum::routing::post;
use phurax_core::{Access, Config, Container, Error, Profile, Result};
use phurax_web::grpc::{
    __call, __gate, __guard, Code, Descriptors, GrpcService, ResponseStream, Rpc, RpcInfo, Status,
    Streaming,
};
use serde::Deserialize;

use crate::prelude::*;

// ---------------------------------------------------------------- health

/// `grpc.health.v1.HealthCheckRequest`.
#[grpc_message]
pub struct HealthCheckRequest {
    /// A full service name, or empty for the whole server.
    #[tag(1)]
    pub service: String,
}

/// `grpc.health.v1.HealthCheckResponse.ServingStatus`.
#[grpc_enum]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ServingStatus {
    Unknown = 0,
    Serving = 1,
    NotServing = 2,
    /// Only in `Watch`: the service is not offered.
    ServiceUnknown = 3,
}

/// `grpc.health.v1.HealthCheckResponse`.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct HealthCheckResponse {
    #[tag(1)]
    pub status: ServingStatus,
}

// ------------------------------------------------------------ reflection

/// `grpc.reflection.v1.ServerReflectionRequest`. The `message_request`
/// oneof is a set of optional fields: the same bytes on the wire.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct ServerReflectionRequest {
    #[tag(1)]
    pub host: String,
    #[tag(3)]
    pub file_by_filename: Option<String>,
    #[tag(4)]
    pub file_containing_symbol: Option<String>,
    #[tag(5)]
    pub file_containing_extension: Option<ExtensionRequest>,
    #[tag(6)]
    pub all_extension_numbers_of_type: Option<String>,
    #[tag(7)]
    pub list_services: Option<String>,
}

/// `grpc.reflection.v1.ExtensionRequest`.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct ExtensionRequest {
    #[tag(1)]
    pub containing_type: String,
    #[tag(2)]
    pub extension_number: i32,
}

/// `grpc.reflection.v1.ServerReflectionResponse`.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct ServerReflectionResponse {
    #[tag(1)]
    pub valid_host: String,
    #[tag(2)]
    pub original_request: Option<ServerReflectionRequest>,
    #[tag(4)]
    pub file_descriptor_response: Option<FileDescriptorResponse>,
    #[tag(5)]
    pub all_extension_numbers_response: Option<ExtensionNumberResponse>,
    #[tag(6)]
    pub list_services_response: Option<ListServiceResponse>,
    #[tag(7)]
    pub error_response: Option<ErrorResponse>,
}

/// `grpc.reflection.v1.FileDescriptorResponse`: encoded
/// `google.protobuf.FileDescriptorProto`s.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct FileDescriptorResponse {
    #[tag(1)]
    pub file_descriptor_proto: Vec<Vec<u8>>,
}

/// `grpc.reflection.v1.ExtensionNumberResponse`.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct ExtensionNumberResponse {
    #[tag(1)]
    pub base_type_name: String,
    #[tag(2)]
    pub extension_number: Vec<i32>,
}

/// `grpc.reflection.v1.ListServiceResponse`.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct ListServiceResponse {
    #[tag(1)]
    pub service: Vec<ServiceResponse>,
}

/// `grpc.reflection.v1.ServiceResponse`.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct ServiceResponse {
    #[tag(1)]
    pub name: String,
}

/// `grpc.reflection.v1.ErrorResponse`.
#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct ErrorResponse {
    #[tag(1)]
    pub error_code: i32,
    #[tag(2)]
    pub error_message: String,
}

// ------------------------------------------------------------ registry

const HEALTH: &str = "grpc.health.v1.Health";
const REFLECTION: [&str; 2] = [
    "grpc.reflection.v1.ServerReflection",
    "grpc.reflection.v1alpha.ServerReflection",
];

fn health_rpcs() -> Vec<RpcInfo> {
    let rpc = |name, server_streaming| RpcInfo {
        name,
        handler: "phurax::grpc_std::health",
        doc: None,
        access: Access::Public,
        request: <HealthCheckRequest as phurax_web::grpc::ProtoMessage>::proto_schema,
        response: <HealthCheckResponse as phurax_web::grpc::ProtoMessage>::proto_schema,
        client_streaming: false,
        server_streaming,
    };
    vec![rpc("Check", false), rpc("Watch", true)]
}

fn reflection_rpcs() -> Vec<RpcInfo> {
    vec![RpcInfo {
        name: "ServerReflectionInfo",
        handler: "phurax::grpc_std::reflection",
        doc: None,
        access: Access::Public,
        request: <ServerReflectionRequest as phurax_web::grpc::ProtoMessage>::proto_schema,
        response: <ServerReflectionResponse as phurax_web::grpc::ProtoMessage>::proto_schema,
        client_streaming: true,
        server_streaming: true,
    }]
}

crate::__private::inventory::submit! {
    GrpcService { name: HEALTH, rpcs: health_rpcs }
}
crate::__private::inventory::submit! {
    GrpcService { name: REFLECTION[0], rpcs: reflection_rpcs }
}
crate::__private::inventory::submit! {
    GrpcService { name: REFLECTION[1], rpcs: reflection_rpcs }
}

// --------------------------------------------------------------- config

/// `[grpc] reflection`.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Reflection {
    Off,
    Public,
    Authenticated,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GrpcConfig {
    health: bool,
    reflection: Option<Reflection>,
    max_health_watchers: usize,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            health: true,
            reflection: None,
            max_health_watchers: 100,
        }
    }
}

// --------------------------------------------------------------- routes

static CHECK: Rpc = Rpc {
    service: HEALTH,
    method: "Check",
    path: "/grpc.health.v1.Health/Check",
    handler: "phurax::grpc_std::health",
    access: Access::Public,
};
static WATCH: Rpc = Rpc {
    service: HEALTH,
    method: "Watch",
    path: "/grpc.health.v1.Health/Watch",
    handler: "phurax::grpc_std::health",
    access: Access::Public,
};
static REFLECT_PUBLIC: [Rpc; 2] = [
    Rpc {
        service: REFLECTION[0],
        method: "ServerReflectionInfo",
        path: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        handler: "phurax::grpc_std::reflection",
        access: Access::Public,
    },
    Rpc {
        service: REFLECTION[1],
        method: "ServerReflectionInfo",
        path: "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
        handler: "phurax::grpc_std::reflection",
        access: Access::Public,
    },
];
static REFLECT_AUTHENTICATED: [Rpc; 2] = [
    Rpc {
        access: Access::Authenticated,
        ..REFLECT_PUBLIC[0]
    },
    Rpc {
        access: Access::Authenticated,
        ..REFLECT_PUBLIC[1]
    },
];

/// Every gRPC answer passes the same layers as a generated RPC: only gRPC
/// over HTTP/2 (`__gate`), then the access rule before anything is read.
fn layered(router: Router, rpc: &'static Rpc) -> Router {
    router
        .route_layer(from_fn(move |req: Request, next: Next| {
            __guard(rpc, false, req, next)
        }))
        .route_layer(from_fn(__gate))
}

/// The routes of the standard services, by `[grpc]`.
pub(crate) fn router(container: &Arc<Container>, config: &Config) -> Result<Router> {
    let cfg: GrpcConfig = config.get_section("grpc")?;
    let mut router = Router::new();
    if cfg.health {
        router = router.merge(health_routes(container, cfg.max_health_watchers));
    }
    for rpc in reflection_rpcs_for(reflection(&cfg, config.profile()))? {
        router = router.merge(reflection_route(rpc));
    }
    Ok(router)
}

fn health_routes(container: &Arc<Container>, max_watchers: usize) -> Router {
    let watchers = Arc::new(tokio::sync::Semaphore::new(max_watchers));
    let c = Arc::clone(container);
    let check = Router::new().route(
        CHECK.path,
        post(move |req: Request| {
            let c = Arc::clone(&c);
            async move { __call(&CHECK, req, move |_, request| check(c, request)).await }
        }),
    );
    let c = Arc::clone(container);
    let watch = Router::new().route(
        WATCH.path,
        post(move |req: Request| {
            let c = Arc::clone(&c);
            let watchers = Arc::clone(&watchers);
            async move { __call(&WATCH, req, move |_, request| watch(c, watchers, request)).await }
        }),
    );
    layered(check, &CHECK).merge(layered(watch, &WATCH))
}

/// `Health/Check`: the status now, `NOT_FOUND` for a service this server
/// does not offer.
async fn check(
    container: Arc<Container>,
    request: HealthCheckRequest,
) -> std::result::Result<HealthCheckResponse, Status> {
    if !known(&request.service) {
        return Err(Status::new(Code::NotFound, "unknown service"));
    }
    Ok(HealthCheckResponse {
        status: status(&container).await,
    })
}

/// `Health/Watch`: the status now, then every change. At most as many
/// streams as `watchers` has permits are open at once.
async fn watch(
    container: Arc<Container>,
    watchers: Arc<tokio::sync::Semaphore>,
    request: HealthCheckRequest,
) -> std::result::Result<ResponseStream<HealthCheckResponse>, Status> {
    let Ok(permit) = watchers.try_acquire_owned() else {
        return Err(Status::new(
            Code::ResourceExhausted,
            "too many Health/Watch streams are open: use Health/Check or retry later",
        ));
    };
    Ok(ResponseStream::new(move |out| async move {
        // Held while the stream is open: dropped with it.
        let _permit = permit;
        let mut last = None;
        loop {
            let now = if known(&request.service) {
                status(&container).await
            } else {
                ServingStatus::ServiceUnknown
            };
            if last != Some(now) {
                out.send(HealthCheckResponse { status: now }).await?;
                last = Some(now);
            }
            tokio::time::sleep(WATCH_INTERVAL).await;
        }
    }))
}

/// The reflection routes a mode serves: none when off.
fn reflection_rpcs_for(mode: Reflection) -> Result<&'static [Rpc]> {
    match mode {
        Reflection::Off => Ok(&[]),
        Reflection::Public => Ok(&REFLECT_PUBLIC),
        Reflection::Authenticated if cfg!(feature = "security") => Ok(&REFLECT_AUTHENTICATED),
        Reflection::Authenticated => Err(Error::config(
            "grpc.reflection = \"authenticated\" needs authentication: enable the \
             `oidc` feature (or `security` with API keys), or use \"off\"",
        )),
    }
}

fn reflection_route(rpc: &'static Rpc) -> Router {
    let route = Router::new().route(
        rpc.path,
        post(move |req: Request| async move {
            __call(
                rpc,
                req,
                move |_, requests: Streaming<ServerReflectionRequest>| async move {
                    Ok(reflect(requests))
                },
            )
            .await
        }),
    );
    layered(route, rpc)
}

/// The schema tells a caller what to try: off in prod unless configured.
fn reflection(cfg: &GrpcConfig, profile: Profile) -> Reflection {
    cfg.reflection.unwrap_or(match profile {
        Profile::Prod => Reflection::Off,
        _ => Reflection::Public,
    })
}

const WATCH_INTERVAL: Duration = Duration::from_secs(5);

/// `""` (the whole server) or a service of this server.
fn known(service: &str) -> bool {
    service.is_empty()
        || phurax_web::grpc::services()
            .iter()
            .any(|s| s.name == service)
}

/// The readiness checks, as `/q/health/ready` runs them (one shared run,
/// reused for about a second). Failures are not returned (the service is
/// public); they are logged.
async fn status(container: &Container) -> ServingStatus {
    if container
        .readiness()
        .await
        .iter()
        .all(|c| c.error.is_none())
    {
        ServingStatus::Serving
    } else {
        ServingStatus::NotServing
    }
}

/// Answers each reflection request in turn.
fn reflect(
    mut requests: Streaming<ServerReflectionRequest>,
) -> ResponseStream<ServerReflectionResponse> {
    ResponseStream::new(move |out| async move {
        let descriptors = phurax_web::grpc::descriptors();
        while let Some(request) = requests.message().await? {
            out.send(answer(&descriptors, request)).await?;
        }
        Ok(())
    })
}

fn answer(descriptors: &Descriptors, request: ServerReflectionRequest) -> ServerReflectionResponse {
    let mut response = ServerReflectionResponse {
        valid_host: request.host.clone(),
        ..Default::default()
    };
    match lookup(descriptors, &request) {
        Ok(Found::Services(list)) => response.list_services_response = Some(list),
        Ok(Found::File(file)) => response.file_descriptor_response = Some(file),
        Err(error) => response.error_response = Some(error),
    }
    response.original_request = Some(request);
    response
}

/// What a reflection request asks for, when it is there.
enum Found {
    Services(ListServiceResponse),
    File(FileDescriptorResponse),
}

fn lookup(
    d: &Descriptors,
    request: &ServerReflectionRequest,
) -> std::result::Result<Found, ErrorResponse> {
    let file = |name: Option<&String>| {
        name.and_then(|n| d.files.get(n))
            .map(|bytes| {
                Found::File(FileDescriptorResponse {
                    file_descriptor_proto: vec![bytes.clone()],
                })
            })
            .ok_or_else(|| reflection_error(Code::NotFound, "not found"))
    };
    if request.list_services.is_some() {
        let service = d
            .services
            .iter()
            .map(|name| ServiceResponse { name: name.clone() })
            .collect();
        Ok(Found::Services(ListServiceResponse { service }))
    } else if let Some(name) = &request.file_by_filename {
        file(Some(name))
    } else if let Some(symbol) = &request.file_containing_symbol {
        file(d.symbols.get(symbol.trim_start_matches('.')))
    } else if request.file_containing_extension.is_some()
        || request.all_extension_numbers_of_type.is_some()
    {
        Err(reflection_error(
            Code::NotFound,
            "this server declares no extensions",
        ))
    } else {
        Err(reflection_error(Code::InvalidArgument, "empty request"))
    }
}

fn reflection_error(code: Code, message: &str) -> ErrorResponse {
    ErrorResponse {
        error_code: code as i32,
        error_message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(toml: &str, profile: Profile) -> (GrpcConfig, Profile) {
        let config = Config::from_toml_str(toml, profile).unwrap();
        (config.get_section("grpc").unwrap(), profile)
    }

    #[test]
    fn reflection_is_off_in_prod_by_default() {
        let mode = |toml: &str, profile| {
            let (c, p) = cfg(toml, profile);
            reflection(&c, p)
        };
        assert_eq!(mode("", Profile::Prod), Reflection::Off);
        assert_eq!(mode("", Profile::Dev), Reflection::Public);
        assert_eq!(mode("", Profile::Test), Reflection::Public);
        assert_eq!(
            mode("[grpc]\nreflection = \"authenticated\"", Profile::Prod),
            Reflection::Authenticated
        );
        assert!(cfg("[grpc]\nhealth = true", Profile::Prod).0.health);
        let err = Config::from_toml_str("[grpc]\nreflection = \"yes\"", Profile::Prod)
            .unwrap()
            .get_section::<GrpcConfig>("grpc")
            .err()
            .unwrap();
        assert!(err.to_string().contains("reflection"), "{err}");
    }

    #[tokio::test]
    async fn health_watch_streams_are_capped() {
        let container = Arc::new(Container::new(
            Config::from_toml_str("", Profile::Test).unwrap(),
        ));
        let watchers = Arc::new(tokio::sync::Semaphore::new(2));
        let request = || HealthCheckRequest {
            service: String::new(),
        };
        let a = watch(container.clone(), watchers.clone(), request())
            .await
            .unwrap();
        let b = watch(container.clone(), watchers.clone(), request())
            .await
            .unwrap();
        let refused = watch(container.clone(), watchers.clone(), request())
            .await
            .unwrap_err();
        assert_eq!(refused.code, Code::ResourceExhausted);
        // A closed stream frees its place.
        drop(a);
        assert!(
            watch(container.clone(), watchers.clone(), request())
                .await
                .is_ok()
        );
        drop(b);
    }
}
