use std::future::IntoFuture;
use std::io;
use std::net::SocketAddr;

use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

use crate::extract::ConnectInfo;
use crate::{BoxFuture, Router};

/// Serves `router` on `listener`, for tests and small tools: without limits
/// on connections and time. Applications use `App::serve`.
///
/// Requests carry the client's address as `ConnectInfo<SocketAddr>` with
/// [`Serve::connect_info`].
pub fn serve(listener: TcpListener, router: Router) -> Serve {
    Serve {
        listener,
        router,
        connect_info: false,
    }
}

/// A server; runs when awaited. See [`serve`].
#[derive(Debug)]
#[must_use = "a server runs when it is awaited"]
pub struct Serve {
    listener: TcpListener,
    router: Router,
    connect_info: bool,
}

impl Serve {
    /// Adds `ConnectInfo<SocketAddr>` to every request.
    pub fn connect_info(mut self) -> Self {
        self.connect_info = true;
        self
    }

    async fn run(self) -> io::Result<()> {
        loop {
            let (socket, addr): (_, SocketAddr) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                // One client's failure, or no file handles for a moment.
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let (router, connect_info) = (self.router.clone(), self.connect_info);
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(|mut req: http::Request<hyper::body::Incoming>| {
                        if connect_info {
                            req.extensions_mut().insert(ConnectInfo(addr));
                        }
                        let router = router.clone();
                        async move { router.oneshot(req).await }
                    });
                let mut server = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                // WebSockets over HTTP/2 (RFC 8441).
                server.http2().enable_connect_protocol();
                // The connection's error concerns this client only.
                let _ = server
                    .serve_connection_with_upgrades(TokioIo::new(socket), service)
                    .await;
            });
        }
    }
}

impl IntoFuture for Serve {
    type Output = io::Result<()>;
    type IntoFuture = BoxFuture<io::Result<()>>;
    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}
