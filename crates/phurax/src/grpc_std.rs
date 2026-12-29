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
//!   stream ends when it opens one more. When all are taken, clients are
//!   grouped by network (an IPv6 `/48`, an IPv4 `/24`), and only a stream
//!   of a network over its share (more than the average of the networks
//!   with streams and the new one's) that has been open for a minute may
//!   end for a new client: the oldest stream of the client holding the
//!   most, if that client holds at least two more than the new one; else
//!   of the network holding the most, if it holds at least two more than
//!   the new stream's network. Else the new client's own oldest stream
//!   ends if it has one. Otherwise the new stream is refused with
//!   `RESOURCE_EXHAUSTED` and established streams keep running. An ended
//!   stream gets `UNAVAILABLE`, and the caller watches again. So one
//!   client cannot hold every slot, many clients of one network cannot
//!   either, and a network within its share never loses a stream to
//!   another client; every place taken needs about `max_health_watchers`
//!   networks with one stream each.
//! - `grpc.reflection.v1.ServerReflection` (and `v1alpha`): the services
//!   and messages of the application, for grpcurl, Postman and other
//!   tools. `[grpc] reflection = "off" | "public" | "authenticated"`; the
//!   default is `public` in dev and test and `off` in prod, because the
//!   schema tells a caller what to try. While reflection is off, Health
//!   answers only for the whole server (`""`): a named service gets
//!   `NOT_FOUND` (`SERVICE_UNKNOWN` from `Watch`), so Health does not list
//!   the services either; `health_by_service = true` answers for them.
//!
//! ```toml
//! [grpc]
//! health = true                 # default
//! max_health_watchers = 100     # default: open Health/Watch streams at most
//! max_health_watchers_per_client = 10  # default: a tenth of max_health_watchers
//! reflection = "authenticated"  # default: "public" in dev/test, "off" in prod
//! health_by_service = true      # default: as long as reflection is on
//! ```

use std::sync::Arc;
use std::time::Duration;

use phurax_core::{Access, Config, Container, Error, Profile, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::middleware::{Next, from_fn};
use phurax_http::routing::post;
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
    /// Whether Health answers for named services, not only for the whole
    /// server (`""`); default: when reflection is on.
    health_by_service: Option<bool>,
    max_health_watchers: usize,
    max_health_watchers_per_client: Option<usize>,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            health: true,
            reflection: None,
            health_by_service: None,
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
        let by_service = health_by_service(&cfg, config.profile());
        router = router.merge(health_routes(container, watchers, by_service));
    }
    for rpc in reflection_rpcs_for(reflection(&cfg, config.profile()))? {
        router = router.merge(reflection_route(rpc));
    }
    Ok(router)
}

/// Whether Health answers for named services: `[grpc] health_by_service`,
/// by default only while reflection is on. With reflection off (prod),
/// Health tells a caller nothing about which services exist: every named
/// service is `NOT_FOUND` (`SERVICE_UNKNOWN` for `Watch`), only the whole
/// server (`""`) has a status.
fn health_by_service(cfg: &GrpcConfig, profile: Profile) -> bool {
    cfg.health_by_service
        .unwrap_or(reflection(cfg, profile) != Reflection::Off)
}

fn health_routes(container: &Arc<Container>, watchers: Arc<Watchers>, by_service: bool) -> Router {
    let c = Arc::clone(container);
    let check = Router::new().route(
        CHECK.path,
        post(move |req: Request| {
            let c = Arc::clone(&c);
            async move {
                __call(&CHECK, req, move |_, request| check(c, request, by_service)).await
            }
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
                    watch(c, watchers, client, request, by_service)
                })
                .await
            }
        }),
    );
    layered(check, &CHECK).merge(layered(watch, &WATCH))
}

/// `Health/Check`: the status now, `NOT_FOUND` for a service this server
/// does not offer (or for every named one, without `by_service`).
async fn check(
    container: Arc<Container>,
    request: HealthCheckRequest,
    by_service: bool,
) -> std::result::Result<HealthCheckResponse, Status> {
    if !known(&request.service, by_service) {
        return Err(Status::new(Code::NotFound, "unknown service"));
    }
    Ok(HealthCheckResponse {
        status: status(&container).await,
    })
}

/// Who holds a `Health/Watch` stream: the client address (an IPv6 client
/// by its `/64`, so one host cannot count as many clients).
fn watch_client(parts: &phurax_http::http::request::Parts) -> String {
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
    /// How long a stream runs before another client may end it.
    min_lifetime: Duration,
    state: std::sync::Mutex<WatchState>,
}

/// A stream another client may end once it has run this long.
const WATCH_MIN_LIFETIME: Duration = Duration::from_secs(60);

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
        let max = max.max(1);
        Arc::new(Self {
            max,
            per_client: per_client.clamp(1, max),
            min_lifetime,
            state: std::sync::Mutex::new(WatchState::default()),
        })
    }

    /// The client whose oldest stream ends for a new stream of `client`
    /// when every place is taken. Only a stream of a network over its
    /// share may end: a network (see [`watch_network`]) holding more than
    /// the average of the networks with streams and the new stream's. Of
    /// those, the client holding the most ends its oldest stream if it
    /// holds at least two more than `client` (`own` streams); else the
    /// network holding the most, if it is not `client`'s and holds at least
    /// two more, ends the oldest stream of its client holding the most.
    /// Either stream must have run for `min_lifetime`. O(open streams),
    /// only when all places are taken.
    fn victim(
        &self,
        state: &WatchState,
        client: &str,
        own: usize,
        now: std::time::Instant,
    ) -> Option<String> {
        use std::collections::HashMap;
        let mine = watch_network(client);
        // Per network: its streams, and its client holding the most whose
        // oldest stream may end (ties: the older stream).
        type Best<'a> = Option<(usize, std::cmp::Reverse<u64>, &'a String)>;
        let mut networks: HashMap<String, (usize, Best<'_>)> = HashMap::new();
        for (who, streams) in &state.clients {
            let Some((id, (opened, _))) = streams.first_key_value() else {
                continue;
            };
            let entry = networks.entry(watch_network(who)).or_default();
            entry.0 += streams.len();
            let candidate = (streams.len(), std::cmp::Reverse(*id), who);
            if who != client
                && now.duration_since(*opened) >= self.min_lifetime
                && entry.1.is_none_or(|best| candidate > best)
            {
                entry.1 = Some(candidate);
            }
        }
        let total: usize = networks.values().map(|(held, _)| held).sum();
        let count = networks.len() + usize::from(!networks.contains_key(&mine));
        let over = |held: usize| held * count > total;
        let own_network = networks.get(&mine).map_or(0, |(held, _)| *held);
        let over_share = || networks.iter().filter(|(_, (held, _))| over(*held));
        // The client holding the most, of a network over its share.
        if let Some((_, _, who)) = over_share()
            .filter_map(|(_, (_, best))| *best)
            .filter(|(held, _, _)| *held > own + 1)
            .max()
        {
            return Some(who.clone());
        }
        // The network holding the most, if over its share.
        over_share()
            .filter(|(net, (held, _))| **net != mine && *held > own_network + 1)
            .filter_map(|(_, (held, best))| best.map(|b| (*held, b)))
            .max()
            .map(|(_, (_, _, who))| who.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WatchState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A place for one more stream of `client`, and the signal that ends
    /// it early. Over the client's share its own oldest stream ends. When
    /// all places are taken, a stream of a network over its share ends
    /// (see [`victim`](Self::victim)); else `client`'s own oldest ends if
    /// it has one; else the new stream is refused (`None`). A stream of a
    /// network within its share never ends for another client.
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
            match self.victim(&state, client, own, now) {
                Some(who) => Some(who),
                None if own > 0 => Some(client.to_string()),
                None => return None,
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
    by_service: bool,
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
            let now = if known(&request.service, by_service) {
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

/// `""` (the whole server) or, with `by_service`, a service of this
/// server.
fn known(service: &str, by_service: bool) -> bool {
    service.is_empty()
        || by_service
            && phurax_web::grpc::services()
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

    /// K73: with reflection off (prod), Health does not tell which
    /// services exist: every named service is unknown, only the whole
    /// server has a status; `health_by_service = true` opts in.
    #[tokio::test]
    async fn health_names_no_service_while_reflection_is_off() {
        let by = |toml: &str, profile| {
            let (c, p) = cfg(toml, profile);
            health_by_service(&c, p)
        };
        assert!(!by("", Profile::Prod));
        assert!(by("", Profile::Dev));
        assert!(by("[grpc]\nreflection = \"authenticated\"", Profile::Prod));
        assert!(by("[grpc]\nhealth_by_service = true", Profile::Prod));
        assert!(!by("[grpc]\nhealth_by_service = false", Profile::Dev));

        let container = Arc::new(Container::new(
            Config::from_toml_str("", Profile::Test).unwrap(),
        ));
        let check = |service: &str, by_service| {
            check(
                container.clone(),
                HealthCheckRequest {
                    service: service.into(),
                },
                by_service,
            )
        };
        assert!(check("", false).await.is_ok());
        let mut names: Vec<String> = phurax_web::grpc::services()
            .iter()
            .map(|s| s.name.to_string())
            .collect();
        names.push("shop.Orders".into());
        for name in &names {
            let e = check(name, false).await.expect_err("unknown");
            assert_eq!(e.code, Code::NotFound, "{name}");
        }
        assert!(!known("shop.Orders", true));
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
            async move { watch(c, w, who, request(), true).await.unwrap() }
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
            true,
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
        // Without the minimum lifetime.
        let watchers = Watchers::with_min_lifetime(100, 10, Duration::ZERO);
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
        // is refused (its own network never gives way to it).
        assert!(watchers.open("2001:db8:1:ffff::/64").is_none());
        let (_, mut lb_ended) = lb.unwrap();
        assert!(lb_ended.try_recv().is_err());
        // The same for IPv4, by /24.
        let v4 = Watchers::with_min_lifetime(10, 2, Duration::ZERO);
        let mut flood: Vec<_> = (0..10)
            .map(|i| v4.open(&format!("203.0.113.{i}")).unwrap())
            .collect();
        let other = v4.open("198.51.100.7");
        assert!(other.is_some());
        assert!(flood[0].1.try_recv().is_ok());
        assert!(v4.open("203.0.113.200").is_none());
    }

    #[test]
    fn streams_of_networks_within_their_share_never_end() {
        // One stream each from four /48s: a fifth network is refused, also
        // when the streams are old.
        let held = Watchers::with_min_lifetime(4, 1, Duration::ZERO);
        let mut streams: Vec<_> = (0..4)
            .map(|i| held.open(&format!("2001:db8:{i:x}:1::/64")).unwrap())
            .collect();
        assert!(held.open("2001:db8:ff:1::/64").is_none());
        assert!(streams.iter_mut().all(|(_, e)| e.try_recv().is_err()));
        // r8: a flood from one /48 holds every other place; its new /64s
        // never end the established watchers of other networks.
        let watchers = Watchers::with_min_lifetime(100, 10, Duration::ZERO);
        let mut honest: Vec<_> = (0..5)
            .map(|i| watchers.open(&format!("198.51.{i}.7")).unwrap())
            .collect();
        let _flood: Vec<_> = (0..95)
            .map(|i| watchers.open(&format!("2001:db8:1:{i:x}::/64")).unwrap())
            .collect();
        for i in 95..10_000 {
            assert!(watchers.open(&format!("2001:db8:1:{i:x}::/64")).is_none());
        }
        assert!(honest.iter_mut().all(|(_, e)| e.try_recv().is_err()));
        // A new honest network still gets a place, from the flood.
        assert!(watchers.open("203.0.113.9").is_some());
        assert!(honest.iter_mut().all(|(_, e)| e.try_recv().is_err()));
    }

    #[test]
    fn watch_networks() {
        assert_eq!(watch_network("2001:db8:1:2::/64"), "2001:db8:1::/48");
        assert_eq!(watch_network("203.0.113.9"), "203.0.113.0/24");
        assert_eq!(watch_network(""), "");
        assert_eq!(watch_network("mesh"), "mesh");
    }
}
