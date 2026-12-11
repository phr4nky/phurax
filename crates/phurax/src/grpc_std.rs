//! The standard gRPC services every Phurax gRPC server offers:
//!
//! - `grpc.health.v1.Health` (`Check`, `Watch`): the readiness checks of
//!   `/q/health/ready`, for Kubernetes gRPC probes, load balancers and
//!   service meshes. Public, like `/q/health`; `[grpc] health = false`
//!   turns it off. The checks run at most about once a second for all
//!   callers together (the result is shared with `/q/health/ready`). At
//!   most `max_health_watchers` `Watch` streams are open at once (default
//!   100), and one client (address, IPv6 `/64`) holds at most
//!   `max_health_watchers_per_client` of them (default a tenth): its oldest
//!   stream ends when it opens one more. When all are taken, a new client's
//!   stream ends the oldest stream of the client holding the most only if
//!   that client holds at least two more than the new one and the stream
//!   has been open for a minute. Else clients are grouped by network (an
//!   IPv6 `/48`, an IPv4 `/24`): the network holding the most streams loses
//!   its oldest stream that has been open for a minute, if it holds at
//!   least two more than the new stream's network. Else the
//!   oldest stream of all ends once it has been open for ten minutes.
//!   Otherwise the new stream is refused with `RESOURCE_EXHAUSTED` and
//!   established streams keep running. An ended stream gets `UNAVAILABLE`,
//!   and the caller watches again. So one client cannot hold every slot,
//!   many clients of one network cannot either, many clients with one
//!   stream each cannot keep ending other clients' streams (every stream
//!   runs for at least a minute, and ten unless its network holds the
//!   most), and no set of streams holds every place for longer than ten
//!   minutes.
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
//! max_health_watchers_per_client = 10  # default: a tenth of max_health_watchers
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
    max_health_watchers_per_client: Option<usize>,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            health: true,
            reflection: None,
            max_health_watchers: 100,
            max_health_watchers_per_client: None,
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
        if cfg.max_health_watchers == 0 || cfg.max_health_watchers_per_client == Some(0) {
            return Err(Error::config(
                "grpc.max_health_watchers and max_health_watchers_per_client must be at least 1 \
                 (defaults 100 and a tenth of it); turn Health off with [grpc] health = false",
            ));
        }
        let per_client = cfg
            .max_health_watchers_per_client
            .unwrap_or(cfg.max_health_watchers / 10);
        let watchers = Watchers::new(cfg.max_health_watchers, per_client);
        router = router.merge(health_routes(container, watchers));
    }
    for rpc in reflection_rpcs_for(reflection(&cfg, config.profile()))? {
        router = router.merge(reflection_route(rpc));
    }
    Ok(router)
}

fn health_routes(container: &Arc<Container>, watchers: Arc<Watchers>) -> Router {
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
            async move {
                __call(&WATCH, req, move |parts, request| {
                    let client = watch_client(&parts);
                    watch(c, watchers, client, request)
                })
                .await
            }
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

/// Who holds a `Health/Watch` stream: the client address (an IPv6 client
/// by its `/64`, so one host cannot count as many clients).
fn watch_client(parts: &axum::http::request::Parts) -> String {
    use std::net::IpAddr;
    match parts
        .extensions
        .get::<phurax_web::hardening::ClientIp>()
        .map(|ip| ip.0.to_canonical())
    {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let net = std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64));
            format!("{net}/64")
        }
        None => String::new(),
    }
}

/// The open `Health/Watch` streams: at most `max`, at most `per_client`
/// of one client. See [`Watchers::open`] for what a stream over a limit
/// does.
struct Watchers {
    max: usize,
    per_client: usize,
    /// How long a stream runs before another client (or another client of
    /// the network holding the most) may end it.
    min_lifetime: Duration,
    /// How long a stream runs before any new client may end it when no
    /// other rule frees a place.
    hold: Duration,
    state: std::sync::Mutex<WatchState>,
}

/// A stream another client may end once it has run this long.
const WATCH_MIN_LIFETIME: Duration = Duration::from_secs(60);

/// The oldest stream ends for a new client once it has run this long, when
/// every place is taken by clients and networks with one stream each.
const WATCH_HOLD: Duration = Duration::from_secs(600);

/// The network a `Health/Watch` client (see [`watch_client`]) belongs to:
/// an IPv6 `/64` by its `/48`, an IPv4 address by its `/24`; anything else
/// is its own network.
fn watch_network(client: &str) -> String {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if let Some(net) = client
        .strip_suffix("/64")
        .and_then(|n| n.parse::<Ipv6Addr>().ok())
    {
        let net = Ipv6Addr::from(u128::from(net) & (u128::MAX << 80));
        return format!("{net}/48");
    }
    if let Ok(v4) = client.parse::<Ipv4Addr>() {
        let net = Ipv4Addr::from(u32::from(v4) & 0xffff_ff00);
        return format!("{net}/24");
    }
    client.to_string()
}

#[derive(Default)]
struct WatchState {
    next: u64,
    open: usize,
    /// Per client: its streams, oldest first, each with when it opened and
    /// the signal that ends it.
    clients: std::collections::HashMap<
        String,
        std::collections::BTreeMap<u64, (std::time::Instant, tokio::sync::oneshot::Sender<()>)>,
    >,
}

/// A place among the open streams, given back when the stream ends.
struct WatchSlot {
    watchers: Arc<Watchers>,
    client: String,
    id: u64,
}

impl Drop for WatchSlot {
    fn drop(&mut self) {
        let mut state = self.watchers.lock();
        let gone = state
            .clients
            .get_mut(&self.client)
            .is_some_and(|streams| streams.remove(&self.id).is_some());
        if gone {
            state.open -= 1;
        }
        if state
            .clients
            .get(&self.client)
            .is_some_and(|s| s.is_empty())
        {
            state.clients.remove(&self.client);
        }
    }
}

impl Watchers {
    fn new(max: usize, per_client: usize) -> Arc<Self> {
        Self::with_min_lifetime(max, per_client, WATCH_MIN_LIFETIME)
    }

    fn with_min_lifetime(max: usize, per_client: usize, min_lifetime: Duration) -> Arc<Self> {
        Self::with_lifetimes(max, per_client, min_lifetime, WATCH_HOLD.max(min_lifetime))
    }

    fn with_lifetimes(
        max: usize,
        per_client: usize,
        min_lifetime: Duration,
        hold: Duration,
    ) -> Arc<Self> {
        let max = max.max(1);
        Arc::new(Self {
            max,
            per_client: per_client.clamp(1, max),
            min_lifetime,
            hold,
            state: std::sync::Mutex::new(WatchState::default()),
        })
    }

    /// The client whose oldest stream ends for a new stream of `client`
    /// when every place is taken and neither a heavier client nor `client`
    /// itself gives one up: the client with the oldest stream (open for
    /// `min_lifetime`) of the network holding the most streams, if that
    /// network is not `client`'s and holds at least two more; else the
    /// client with the oldest stream of all once it has run for `hold`.
    /// O(open streams), only when all places are taken.
    fn by_network(
        &self,
        state: &WatchState,
        client: &str,
        now: std::time::Instant,
    ) -> Option<String> {
        use std::collections::HashMap;
        let mine = watch_network(client);
        // Per network: its streams, and its client with the oldest stream
        // (by id: ids grow in opening order) that may end.
        type Oldest<'a> = Option<(u64, std::time::Instant, &'a String)>;
        let mut networks: HashMap<String, (usize, Oldest<'_>)> = HashMap::new();
        let mut oldest: Oldest<'_> = None;
        for (who, streams) in &state.clients {
            let Some((id, (opened, _))) = streams.first_key_value() else {
                continue;
            };
            if oldest.is_none_or(|(i, _, _)| *id < i) {
                oldest = Some((*id, *opened, who));
            }
            let entry = networks.entry(watch_network(who)).or_default();
            entry.0 += streams.len();
            if now.duration_since(*opened) >= self.min_lifetime
                && entry.1.is_none_or(|(i, _, _)| *id < i)
            {
                entry.1 = Some((*id, *opened, who));
            }
        }
        let own = networks.get(&mine).map_or(0, |n| n.0);
        let heaviest = networks
            .iter()
            .filter(|(net, (held, _))| **net != mine && *held > own + 1)
            .filter_map(|(_, (held, old))| {
                old.map(|(id, _, who)| (*held, std::cmp::Reverse(id), who))
            })
            .max();
        if let Some((_, _, who)) = heaviest {
            return Some(who.clone());
        }
        oldest
            .filter(|(_, t, _)| now.duration_since(*t) >= self.hold)
            .map(|(_, _, who)| who.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WatchState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A place for one more stream of `client`, and the signal that ends
    /// it early. Over the client's share its own oldest stream ends. When
    /// all places are taken: the oldest stream of the client holding the
    /// most ends if that client holds at least two more than `client` and
    /// the stream has run for `min_lifetime`; else `client`'s own oldest
    /// ends if it has one; else a stream chosen by network (see
    /// [`by_network`](Self::by_network)); else the new stream is refused
    /// (`None`).
    fn open(
        self: &Arc<Self>,
        client: &str,
    ) -> Option<(WatchSlot, tokio::sync::oneshot::Receiver<()>)> {
        let now = std::time::Instant::now();
        let mut state = self.lock();
        let own = state.clients.get(client).map_or(0, |s| s.len());
        let evict = if own >= self.per_client {
            Some(client.to_string())
        } else if state.open >= self.max {
            let heavier = state
                .clients
                .iter()
                .filter(|(who, streams)| {
                    who.as_str() != client
                        && streams.len() > own + 1
                        && streams.first_key_value().is_some_and(|(_, (opened, _))| {
                            now.duration_since(*opened) >= self.min_lifetime
                        })
                })
                .max_by_key(|(_, streams)| streams.len())
                .map(|(who, _)| who.clone());
            match heavier {
                Some(who) => Some(who),
                None if own > 0 => Some(client.to_string()),
                None => Some(self.by_network(&state, client, now)?),
            }
        } else {
            None
        };
        if let Some(who) = evict {
            let state = &mut *state;
            if let Some(streams) = state.clients.get_mut(&who)
                && let Some((_, (_, end))) = streams.pop_first()
            {
                // The stream ends at its next poll; its place is free now.
                let _ = end.send(());
                state.open -= 1;
                if streams.is_empty() {
                    state.clients.remove(&who);
                }
            }
        }
        state.next += 1;
        let id = state.next;
        let (end, ended) = tokio::sync::oneshot::channel();
        state
            .clients
            .entry(client.to_string())
            .or_default()
            .insert(id, (now, end));
        state.open += 1;
        Some((
            WatchSlot {
                watchers: Arc::clone(self),
                client: client.to_string(),
                id,
            },
            ended,
        ))
    }
}

/// `Health/Watch`: the status now, then every change. At most
/// `watchers.max` streams are open at once, `watchers.per_client` of one
/// client; an older stream ended to make room gets `UNAVAILABLE`, a new
/// stream that finds no place `RESOURCE_EXHAUSTED`.
async fn watch(
    container: Arc<Container>,
    watchers: Arc<Watchers>,
    client: String,
    request: HealthCheckRequest,
) -> std::result::Result<ResponseStream<HealthCheckResponse>, Status> {
    let Some((slot, mut ended)) = watchers.open(&client) else {
        metrics::counter!("grpc_health_watch_refused_total").increment(1);
        tracing::debug!(
            max = watchers.max,
            "Health/Watch refused: every place is taken by established streams"
        );
        return Err(Status::new(
            Code::ResourceExhausted,
            "too many Health/Watch streams are open: retry later, or use Health/Check",
        ));
    };
    Ok(ResponseStream::new(move |out| async move {
        // Held while the stream is open: dropped with it.
        let _slot = slot;
        let mut last = None;
        loop {
            if ended.try_recv().is_ok() {
                return Err(Error::unavailable(
                    "Health/Watch stream closed to make room for other watchers: watch again",
                ));
            }
            let now = if known(&request.service) {
                status(&container).await
            } else {
                ServingStatus::ServiceUnknown
            };
            if last != Some(now) {
                out.send(HealthCheckResponse { status: now }).await?;
                last = Some(now);
            }
            tokio::select! {
                _ = tokio::time::sleep(WATCH_INTERVAL) => {}
                _ = &mut ended => {
                    return Err(Error::unavailable(
                        "Health/Watch stream closed to make room for other watchers: watch again",
                    ));
                }
            }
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
    async fn health_watch_streams_are_shared_fairly() {
        let container = Arc::new(Container::new(
            Config::from_toml_str("", Profile::Test).unwrap(),
        ));
        // Without a minimum lifetime here; see the next test for it.
        let watchers = Watchers::with_min_lifetime(4, 3, Duration::ZERO);
        let request = || HealthCheckRequest {
            service: String::new(),
        };
        let open = |who: &str| {
            let (c, w, who) = (container.clone(), watchers.clone(), who.to_string());
            async move { watch(c, w, who, request()).await.unwrap() }
        };
        let streams = |w: &Arc<Watchers>| {
            let s = w.lock();
            let mut v: Vec<(String, usize)> = s
                .clients
                .iter()
                .map(|(k, v)| (k.clone(), v.len()))
                .collect();
            v.sort();
            (s.open, v)
        };
        // One client takes its share (3); a fourth stream of its own ends
        // its oldest instead of taking another place.
        let (_m1, mut m1_ended) = watchers.open("mallory").unwrap();
        let _m2 = open("mallory").await;
        let _m3 = open("mallory").await;
        assert!(m1_ended.try_recv().is_err());
        let _m4 = open("mallory").await;
        assert_eq!(streams(&watchers), (3, vec![("mallory".into(), 3)]));
        // The oldest stream was told to end (it answers UNAVAILABLE).
        assert!(m1_ended.try_recv().is_ok());
        // Other clients are never refused: when all places are taken, the
        // heaviest client's oldest stream makes room.
        let _a = open("alice").await;
        assert_eq!(
            streams(&watchers),
            (4, vec![("alice".into(), 1), ("mallory".into(), 3)])
        );
        let _b = open("bob").await;
        assert_eq!(
            streams(&watchers),
            (
                4,
                vec![
                    ("alice".into(), 1),
                    ("bob".into(), 1),
                    ("mallory".into(), 2)
                ]
            )
        );
        let _c = open("carol").await;
        let (open_now, list) = streams(&watchers);
        assert_eq!(open_now, 4);
        assert!(list.contains(&("carol".into(), 1)), "{list:?}");
        assert!(list.contains(&("alice".into(), 1)), "{list:?}");
        // Everyone holds one: a new client is refused, nobody's stream ends.
        let refused = watch(
            container.clone(),
            watchers.clone(),
            "dave".into(),
            request(),
        )
        .await;
        assert_eq!(refused.err().map(|s| s.code), Some(Code::ResourceExhausted));
        assert_eq!(streams(&watchers).0, 4);
        // A closed stream frees its place.
        drop(_a);
        assert_eq!(streams(&watchers).0, 3);
    }

    #[test]
    fn many_clients_cannot_keep_ending_established_watchers() {
        let watchers = Watchers::new(4, 2);
        let (_lb, mut lb_ended) = watchers.open("load-balancer").unwrap();
        let (_mesh1, mut mesh1_ended) = watchers.open("mesh").unwrap();
        let (_mesh2, mut mesh2_ended) = watchers.open("mesh").unwrap();
        // Streams from 1000 IPv6 /64s: one more place, then refusals.
        let mut kept = Vec::new();
        let mut refused = 0;
        for i in 0..1000 {
            match watchers.open(&format!("2001:db8:{i:x}::/64")) {
                Some(slot) => kept.push(slot),
                None => refused += 1,
            }
        }
        assert_eq!((kept.len(), refused), (1, 999));
        // The established streams keep running (`mesh` holds two, but its
        // streams have not run for the minimum lifetime yet).
        assert!(lb_ended.try_recv().is_err());
        assert!(mesh1_ended.try_recv().is_err());
        assert!(mesh2_ended.try_recv().is_err());
        assert_eq!(watchers.lock().open, 4);
    }

    #[test]
    fn many_streams_of_one_network_give_way_to_a_new_watcher() {
        // Without the minimum lifetime, with the default hold.
        let watchers = Watchers::with_lifetimes(100, 10, Duration::ZERO, WATCH_HOLD);
        // One stream from each of 100 /64s of one /48 takes every place.
        let mut flood: Vec<_> = (0..100)
            .map(|i| watchers.open(&format!("2001:db8:1:{i:x}::/64")).unwrap())
            .collect();
        // A watcher from another network still gets one: the flooding
        // network's oldest stream ends.
        let lb = watchers.open("2001:db8:2:1::/64");
        assert!(lb.is_some());
        assert!(flood[0].1.try_recv().is_ok());
        assert!(flood[1..].iter_mut().all(|(_, e)| e.try_recv().is_err()));
        assert_eq!(watchers.lock().open, 100);
        // The flooding network cannot take that place back: its new stream
        // is refused (its own network never gives way to it, and no stream
        // has been open for the hold time).
        assert!(watchers.open("2001:db8:1:ffff::/64").is_none());
        let (_, mut lb_ended) = lb.unwrap();
        assert!(lb_ended.try_recv().is_err());
        // The same for IPv4, by /24.
        let v4 = Watchers::with_lifetimes(10, 2, Duration::ZERO, WATCH_HOLD);
        let mut flood: Vec<_> = (0..10)
            .map(|i| v4.open(&format!("203.0.113.{i}")).unwrap())
            .collect();
        let other = v4.open("198.51.100.7");
        assert!(other.is_some());
        assert!(flood[0].1.try_recv().is_ok());
        assert!(v4.open("203.0.113.200").is_none());
    }

    #[test]
    fn streams_of_many_networks_give_way_after_the_hold_time() {
        // One stream each from four /48s: a fifth network is refused while
        // they are young, so they are not churned ...
        let young = Watchers::with_lifetimes(4, 1, Duration::ZERO, WATCH_HOLD);
        let _held: Vec<_> = (0..4)
            .map(|i| young.open(&format!("2001:db8:{i:x}:1::/64")).unwrap())
            .collect();
        assert!(young.open("2001:db8:ff:1::/64").is_none());
        // ... but once the oldest has run for the hold time, it gives way.
        let held = Watchers::with_lifetimes(4, 1, Duration::ZERO, Duration::ZERO);
        let mut streams: Vec<_> = (0..4)
            .map(|i| held.open(&format!("2001:db8:{i:x}:1::/64")).unwrap())
            .collect();
        let newcomer = held.open("2001:db8:ff:1::/64");
        assert!(newcomer.is_some());
        assert!(streams[0].1.try_recv().is_ok());
        assert!(streams[1..].iter_mut().all(|(_, e)| e.try_recv().is_err()));
        assert_eq!(held.lock().open, 4);
    }

    #[test]
    fn watch_networks() {
        assert_eq!(watch_network("2001:db8:1:2::/64"), "2001:db8:1::/48");
        assert_eq!(watch_network("203.0.113.9"), "203.0.113.0/24");
        assert_eq!(watch_network(""), "");
        assert_eq!(watch_network("mesh"), "mesh");
    }
}
