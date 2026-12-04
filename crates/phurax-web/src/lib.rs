//! HTTP layer: controller registry, response helpers, router assembly, server
//! and the Security Dev UI.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use phurax_core::error::Problem;
use phurax_core::{Access, BoxFuture, Container, Error, Result};
use serde::Serialize;

/// Produces the JSON schema of a type for OpenAPI (`None` if the type has no
/// schema). Filled in by the `openapi` extension.
pub type SchemaFn = fn() -> Option<serde_json::Value>;

/// A path parameter of an endpoint.
#[derive(Clone, Debug)]
pub struct ParamInfo {
    /// Placeholder name.
    pub name: &'static str,
    /// Schema of its type.
    pub schema: Option<SchemaFn>,
}

/// Compile-time metadata of an endpoint, used by OpenAPI and the Dev UI.
#[derive(Clone, Debug)]
pub struct RouteInfo {
    /// `GET`, `POST`, …
    pub method: &'static str,
    /// Full route template, e.g. `/api/users/{id}`.
    pub path: &'static str,
    /// `Type::method`.
    pub handler: &'static str,
    /// Controller type name, used as OpenAPI tag.
    pub tag: &'static str,
    /// Access rule.
    pub access: Access,
    /// Whether requests are audit-logged.
    pub audited: bool,
    /// First line of the doc comment.
    pub summary: Option<&'static str>,
    /// Rest of the doc comment.
    pub description: Option<&'static str>,
    /// Path parameters in template order.
    pub path_params: Vec<ParamInfo>,
    /// Schema of `Query<T>`.
    pub query: Option<SchemaFn>,
    /// Schema of the `Json<T>` request body.
    pub body: Option<SchemaFn>,
    /// Schema of the success response.
    pub response: Option<SchemaFn>,
    /// Success status code.
    pub status: u16,
}

/// A controller, submitted by `#[controller]`.
pub struct ControllerRegistration {
    /// Type name.
    pub name: &'static str,
    /// Resolves the service and builds its router.
    pub build: fn(&Container) -> BoxFuture<'_, Result<Router>>,
    /// Endpoint metadata.
    pub routes: fn() -> Vec<RouteInfo>,
}

inventory::collect!(ControllerRegistration);

/// All endpoints of the application, sorted by path and method.
pub fn routes() -> Vec<RouteInfo> {
    let mut all: Vec<RouteInfo> = inventory::iter::<ControllerRegistration>
        .into_iter()
        .flat_map(|c| (c.routes)())
        .collect();
    all.sort_by(|a, b| (a.path, a.method).cmp(&(b.path, b.method)));
    all
}

/// Builds the router of all controllers. Fails on duplicate routes.
pub async fn controllers_router(container: &Container) -> Result<Router> {
    let mut seen = BTreeMap::new();
    for r in routes() {
        if let Some(prev) = seen.insert((r.method, r.path), r.handler) {
            return Err(Error::config(format!(
                "duplicate route {} {}: `{}` and `{}`",
                r.method, r.path, prev, r.handler
            )));
        }
    }
    let mut router = Router::new();
    for c in inventory::iter::<ControllerRegistration> {
        router = router.merge((c.build)(container).await?);
    }
    Ok(router)
}

/// Serializes a value as a `200 OK` JSON response.
pub fn json<T: Serialize + ?Sized>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        Err(e) => Error::internal(e).into_response(),
    }
}

/// An empty `204 No Content` response.
pub fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

/// `201 Created` with a JSON body.
#[derive(Debug)]
pub struct Created<T>(pub T);

impl<T: Serialize> IntoResponse for Created<T> {
    fn into_response(self) -> Response {
        let mut r = json(&self.0);
        *r.status_mut() = StatusCode::CREATED;
        r
    }
}

/// `204 No Content`.
#[derive(Debug, Clone, Copy)]
pub struct NoContent;

impl IntoResponse for NoContent {
    fn into_response(self) -> Response {
        no_content()
    }
}

/// Fallback for unknown routes: a `404` problem response.
pub async fn not_found() -> Response {
    Problem::new(
        StatusCode::NOT_FOUND,
        Some("no route matches this request".into()),
    )
    .into_response()
}

/// Binds the listener and serves until SIGINT/SIGTERM.
pub async fn serve(router: Router, listener: tokio::net::TcpListener) -> Result<()> {
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(Error::internal)
}

/// Resolves on Ctrl+C or SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutting down");
}

#[derive(Serialize)]
struct SecurityRow {
    method: &'static str,
    path: &'static str,
    handler: &'static str,
    access: Access,
    audited: bool,
}

/// The Security Dev UI (`/q/dev/security`): every endpoint with its access
/// rule. Only mounted in the `dev` profile.
pub fn security_dev_ui(extra: Vec<(String, String, String)>) -> Router {
    let rows: Arc<Vec<SecurityRow>> = Arc::new(
        routes()
            .into_iter()
            .map(|r| SecurityRow {
                method: r.method,
                path: r.path,
                handler: r.handler,
                access: r.access,
                audited: r.audited,
            })
            .collect(),
    );
    let extra = Arc::new(extra);
    let json_rows = rows.clone();
    Router::new()
        .route(
            "/q/dev/security.json",
            axum::routing::get(move || {
                let rows = json_rows.clone();
                async move { json(&*rows) }
            }),
        )
        .route(
            "/q/dev/security",
            axum::routing::get(move || {
                let rows = rows.clone();
                let extra = extra.clone();
                async move { Html(render_security_page(&rows, &extra)) }
            }),
        )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_security_page(rows: &[SecurityRow], extra: &[(String, String, String)]) -> String {
    let public = rows.iter().filter(|r| r.access == Access::Public).count();
    let mut body = String::new();
    for r in rows {
        let access = match r.access {
            Access::Public => "<span class=pub>public</span>".to_string(),
            other => escape(&other.describe()),
        };
        body.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            r.method,
            escape(r.path),
            access,
            if r.audited { "yes" } else { "" },
            escape(r.handler)
        ));
    }
    for (method, path, note) in extra {
        body.push_str(&format!(
            "<tr class=fw><td>{}</td><td><code>{}</code></td><td>{}</td><td></td><td>framework</td></tr>",
            escape(method),
            escape(path),
            escape(note)
        ));
    }
    format!(
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>Phurax · Security</title>\
<style>body{{font:14px system-ui,sans-serif;margin:2rem;color:#222}}table{{border-collapse:collapse;width:100%}}\
td,th{{border-bottom:1px solid #ddd;padding:.4rem .6rem;text-align:left}}th{{background:#f5f5f5}}\
.pub{{color:#b45309;font-weight:600}}.fw td{{color:#666}}</style></head><body>\
<h1>Security overview</h1><p>{} endpoints, {} public. Phurax is deny-by-default: every endpoint below declared its rule.</p>\
<table><tr><th>Method</th><th>Path</th><th>Access</th><th>Audited</th><th>Handler</th></tr>{}</table>\
<p><a href=\"/q/dev/security.json\">JSON</a></p></body></html>",
        rows.len(),
        public,
        body
    )
}
