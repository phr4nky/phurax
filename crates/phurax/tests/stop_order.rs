//! Extensions stop in reverse start order on a graceful shutdown (SIGTERM).
#![cfg(unix)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::core::{Container, Extension};
use phurax::prelude::*;
use phurax::{Config, Profile};

static STOPPED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

struct Named(&'static str);

#[async_trait::async_trait]
impl Extension for Named {
    fn name(&self) -> &'static str {
        self.0
    }

    async fn on_start(&self, _: &Arc<Container>) -> Result<()> {
        Ok(())
    }

    async fn on_stop(&self) {
        STOPPED.lock().unwrap().push(self.0);
    }
}

#[tokio::test]
async fn extensions_stop_in_reverse_order() {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .set("server.port", 0i64)
        .extension(Named("first"))
        .extension(Named("second"))
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(app.serve_on(listener));
    // Up and listening (the signal handler is installed with the server).
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let status = std::process::Command::new("kill")
        .args(["-TERM", &std::process::id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("graceful shutdown")
        .unwrap()
        .unwrap();
    assert_eq!(*STOPPED.lock().unwrap(), ["second", "first"]);
}
