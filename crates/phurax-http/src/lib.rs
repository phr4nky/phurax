//! Phurax's HTTP layer, directly on hyper: [`Router`], [`extract`]ors,
//! [`response`]s and [`middleware`].
//!
//! Applications use it through `#[controller]`; an own route (an extension's
//! `routes`) looks like this:
//!
//! ```
//! use phurax_http::{Router, extract::Path, routing::get};
//!
//! let router: Router = Router::new()
//!     .route("/hello/{name}", get(|Path(name): Path<String>| async move { name }));
//! ```
//!
//! Middleware is a flat list per route instead of services nested in
//! services: a request costs one allocation per middleware, and the router
//! is never copied. A body that is complete in memory is not boxed.

pub mod body;
mod error;
pub mod extract;
mod handler;
mod json;
pub mod middleware;
mod path;
pub mod response;
mod router;
pub mod routing;
mod serve;

pub use error::{BoxError, Error};
pub use extract::{Extension, Form};
pub use handler::Handler;
pub use http;
pub use json::Json;
pub use router::Router;
pub use serve::{Serve, serve};

/// A boxed future.
pub type BoxFuture<T> = std::pin::Pin<Box<dyn Future<Output = T> + Send>>;

#[cfg(test)]
mod tests;
