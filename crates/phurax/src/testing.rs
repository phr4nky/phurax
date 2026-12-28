//! Helpers for integration tests (feature `testing`).
//!
//! ```ignore
//! #[phurax::test]
//! async fn hello_works() {
//!     let app = phurax::testing::TestApp::start().await;
//!     let body = reqwest::get(app.url("/hello/world")).await.unwrap().text().await.unwrap();
//!     assert_eq!(body, "Hello, world!");
//! }
//! ```

use std::net::SocketAddr;

use async_trait::async_trait;
use phurax_core::{Config, Container, Error, Extension, Principal, Profile, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::middleware::Next;

use crate::PhuraxBuilder;

/// A running application on a random local port, in the `test` profile.
pub struct TestApp {
    addr: SocketAddr,
    container: std::sync::Arc<phurax_core::Container>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestApp {
    /// Starts the application with the default builder.
    ///
    /// # Panics
    /// If the application fails to start.
    pub async fn start() -> Self {
        Self::start_with(crate::Phurax::builder()).await
    }

    /// Starts the application from a builder (the profile is forced to `test`
    /// and the port to a random one).
    pub async fn start_with(builder: PhuraxBuilder) -> Self {
        match Self::try_start_with(builder).await {
            Ok(app) => app,
            Err(e) => panic!("the application could not start: {e}"),
        }
    }

    /// Like [`TestApp::start_with`], returning errors.
    pub async fn try_start_with(builder: PhuraxBuilder) -> Result<Self> {
        let app = builder
            .profile(Profile::Test)
            .set("server.port", 0i64)
            .build()
            .await?;
        let container = app.container().clone();
        let listener = app.bind().await?;
        let addr = listener.local_addr().map_err(Error::internal)?;
        let handle = tokio::spawn(async move {
            if let Err(e) = app.serve_on(listener).await {
                tracing::error!(error = %e, "test server stopped");
            }
        });
        Ok(Self {
            addr,
            container,
            handle,
        })
    }

    /// The server address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The application's container, e.g. to get a component in a test.
    pub fn container(&self) -> &std::sync::Arc<phurax_core::Container> {
        &self.container
    }

    /// Absolute URL for a path: `app.url("/api/users")`.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

#[cfg(feature = "mailer")]
impl TestApp {
    /// The mails the application sent, oldest first (in test, mails are
    /// kept in memory unless `mailer.host` is set). Mails sent through the
    /// outbox appear once the relay has sent them: see
    /// [`wait_for_mails`](Self::wait_for_mails).
    pub async fn mails(&self) -> Vec<crate::mail::SentMail> {
        match self.container.get::<crate::mail::Mailer>().await {
            Ok(mailer) => mailer.sent(),
            Err(_) => Vec::new(),
        }
    }

    /// Waits up to 10 seconds until at least `n` mails were sent, then
    /// returns them.
    ///
    /// # Panics
    /// If fewer than `n` mails arrive in time.
    pub async fn wait_for_mails(&self, n: usize) -> Vec<crate::mail::SentMail> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let mails = self.mails().await;
            if mails.len() >= n {
                return mails;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "expected {n} mails, got {}",
                mails.len()
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

#[cfg(feature = "grpc")]
impl TestApp {
    /// A gRPC call to this application (`.stream(…)` for streaming methods):
    ///
    /// ```ignore
    /// let order: Order = app
    ///     .grpc("shop.v1.Orders/GetOrder")
    ///     .header("x-phurax-test-user", "alice; admin")
    ///     .call(&GetOrder { id: "o-1".into() })
    ///     .await?;
    /// ```
    pub fn grpc(&self, method: &str) -> GrpcCall {
        GrpcCall {
            addr: self.addr,
            path: format!("/{}", method.trim_start_matches('/')),
            headers: Vec::new(),
        }
    }
}

/// A gRPC call in a test, from [`TestApp::grpc`].
#[cfg(feature = "grpc")]
pub struct GrpcCall {
    addr: SocketAddr,
    path: String,
    headers: Vec<(String, String)>,
}

#[cfg(feature = "grpc")]
impl GrpcCall {
    /// Adds a request header (`authorization`, `grpc-timeout`, …).
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// Sends `request` and returns the response message, or the status the
    /// server answered with.
    pub async fn call<Req, Res>(
        self,
        request: &Req,
    ) -> std::result::Result<Res, crate::grpc::Status>
    where
        Req: crate::grpc::ProtoMessage,
        Res: crate::grpc::ProtoMessage,
    {
        let bytes = self.call_raw(&request.encode_to_vec()).await?;
        Res::decode(bytes.as_slice()).map_err(|e| {
            crate::grpc::Status::new(
                crate::grpc::Code::Internal,
                format!("the response message could not be decoded: {e}"),
            )
        })
    }

    /// Like [`call`](Self::call) with the encoded messages, e.g. to send a
    /// broken one.
    pub async fn call_raw(
        self,
        message: &[u8],
    ) -> std::result::Result<Vec<u8>, crate::grpc::Status> {
        let mut frame = vec![0u8];
        frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
        frame.extend_from_slice(message);
        self.send(frame).await
    }

    /// Calls a streaming method: sends `requests` and returns the messages
    /// the server answered with and the status that ended the call
    /// (`Code::Ok` when the method finished its stream).
    ///
    /// ```ignore
    /// let (orders, status) = app
    ///     .grpc("shop.v1.Orders/Watch")
    ///     .stream::<_, Order>(&[Watch { cursor: "".into() }])
    ///     .await;
    /// ```
    pub async fn stream<Req, Res>(self, requests: &[Req]) -> (Vec<Res>, crate::grpc::Status)
    where
        Req: crate::grpc::ProtoMessage,
        Res: crate::grpc::ProtoMessage,
    {
        let mut body = Vec::new();
        for request in requests {
            let message = request.encode_to_vec();
            body.push(0u8);
            body.extend_from_slice(&(message.len() as u32).to_be_bytes());
            body.extend_from_slice(&message);
        }
        let (frames, status) = self.exchange(body).await;
        let mut messages = Vec::with_capacity(frames.len());
        for frame in frames {
            match Res::decode(frame.as_slice()) {
                Ok(message) => messages.push(message),
                Err(e) => {
                    return (
                        messages,
                        crate::grpc::Status::new(
                            crate::grpc::Code::Internal,
                            format!("a response message could not be decoded: {e}"),
                        ),
                    );
                }
            }
        }
        (messages, status)
    }

    /// Sends a request body as it is (frame header included) over HTTP/2.
    pub async fn send(self, body: Vec<u8>) -> std::result::Result<Vec<u8>, crate::grpc::Status> {
        use crate::grpc::{Code, Status};
        let (mut messages, status) = self.exchange(body).await;
        if status.code != Code::Ok {
            return Err(status);
        }
        if messages.len() != 1 {
            return Err(Status::new(
                Code::Internal,
                "the response is not one message",
            ));
        }
        Ok(messages.remove(0))
    }

    /// One call over a fresh HTTP/2 connection: the response messages and
    /// the status of the call.
    async fn exchange(self, body: Vec<u8>) -> (Vec<Vec<u8>>, crate::grpc::Status) {
        use crate::grpc::{Code, Status};
        use http_body_util::BodyExt as _;
        let transport =
            |e: &dyn std::fmt::Display| (Vec::new(), Status::new(Code::Unavailable, e.to_string()));
        let stream = match tokio::net::TcpStream::connect(self.addr).await {
            Ok(stream) => stream,
            Err(e) => return transport(&e),
        };
        let handshake = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(stream),
        );
        let (mut sender, connection) = match handshake.await {
            Ok(pair) => pair,
            Err(e) => return transport(&e),
        };
        let connection = tokio::spawn(connection);
        let mut request =
            phurax_http::http::Request::post(format!("http://{}{}", self.addr, self.path))
                .header("te", "trailers");
        if !self
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        {
            request = request.header("content-type", "application/grpc");
        }
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        let request = match request.body(http_body_util::Full::new(phurax_http::body::Bytes::from(
            body,
        ))) {
            Ok(request) => request,
            Err(e) => return transport(&e),
        };
        let response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(e) => return transport(&e),
        };
        let (parts, body) = response.into_parts();
        let collected = match body.collect().await {
            Ok(collected) => collected,
            Err(e) => return transport(&e),
        };
        connection.abort();
        let status = collected
            .trailers()
            .and_then(crate::grpc::__status_of)
            .or_else(|| crate::grpc::__status_of(&parts.headers));
        let Some(status) = status else {
            // An answer of an HTTP layer in front of the method.
            return (
                Vec::new(),
                Status::new(
                    match Code::from_http(parts.status) {
                        Code::Ok => Code::Unknown,
                        code => code,
                    },
                    format!("HTTP {}", parts.status.as_u16()),
                ),
            );
        };
        let bytes = collected.to_bytes();
        let mut messages = Vec::new();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let len = (rest.len() >= 5 && rest[0] == 0)
                .then(|| u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize)
                .filter(|len| rest.len() - 5 >= *len);
            let Some(len) = len else {
                return (
                    messages,
                    Status::new(Code::Internal, "the response is not a sequence of messages"),
                );
            };
            messages.push(rest[5..5 + len].to_vec());
            rest = &rest[5 + len..];
        }
        (messages, status)
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Test-only authentication: the header `x-phurax-test-user: alice; admin, user`
/// logs in `alice` with the roles `admin` and `user`; `alice@acme; admin`
/// additionally assigns the tenant `acme`.
///
/// Refuses to start outside the `test` profile, so it can never weaken a
/// production deployment.
#[derive(Default)]
pub struct TestIdentity;

/// The header read by [`TestIdentity`].
pub const TEST_USER_HEADER: &str = "x-phurax-test-user";

#[async_trait]
impl Extension for TestIdentity {
    fn name(&self) -> &'static str {
        "test-identity"
    }

    fn provides_identity(&self) -> bool {
        true
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        if config.profile() != Profile::Test {
            return Err(Error::config(
                "TestIdentity may only be used in the `test` profile",
            ));
        }
        // Defense in depth: the profile is only an environment variable. A
        // release build or a server reachable from other hosts is never a test.
        if !cfg!(debug_assertions) {
            return Err(Error::config(
                "TestIdentity may only be used in debug builds (`cargo test`, not `--release`)",
            ));
        }
        let host: String = config.get_or("server.host", "127.0.0.1".to_string())?;
        let loopback = host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return Err(Error::config(format!(
                "TestIdentity only listens on loopback addresses, but server.host is `{host}`"
            )));
        }
        Ok(())
    }

    fn wrap(&self, router: Router, _: &std::sync::Arc<Container>) -> Result<Router> {
        Ok(router.layer(phurax_http::middleware::from_fn(
            |mut req: Request, next: Next| async move {
                let principal = req
                    .headers()
                    .get(TEST_USER_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| {
                        let (user, roles) = v.split_once(';').unwrap_or((v, ""));
                        let (user, tenant) = match user.trim().split_once('@') {
                            Some((u, t)) => (u, Some(t.trim().to_string())),
                            None => (user.trim(), None),
                        };
                        let mut p = Principal::new(
                            user,
                            roles.split(',').map(str::trim).filter(|r| !r.is_empty()),
                        );
                        p.tenant = tenant;
                        p
                    });
                if let Some(p) = principal {
                    req.extensions_mut().insert(p);
                }
                next.run(req).await
            },
        )))
    }
}
