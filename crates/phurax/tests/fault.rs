//! Fault tolerance: #[retry], #[timeout], #[circuit_breaker] on service
//! methods, and what clients see.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};

#[derive(Default)]
#[service]
struct Upstream {
    flaky_calls: AtomicU32,
    slow_calls: AtomicU32,
    broken_calls: AtomicU32,
    missing_calls: AtomicU32,
}

impl Upstream {
    /// Fails twice, then works.
    #[retry(max = 3, delay = "5ms")]
    async fn flaky(&self, id: String) -> Result<String> {
        if self.flaky_calls.fetch_add(1, Ordering::SeqCst) < 2 {
            return Err(Error::unavailable("upstream down"));
        }
        Ok(format!("ok {id}"))
    }

    /// First attempt hangs; the timeout is per attempt.
    #[timeout("50ms")]
    #[retry(max = 2, delay = "1ms")]
    async fn slow(&self) -> Result<u32> {
        if self.slow_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        Ok(7)
    }

    #[circuit_breaker(failures = 3, open_for = "100ms")]
    async fn broken(&self) -> Result<()> {
        self.broken_calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::internal(std::io::Error::other(
            "db password=hunter2 refused",
        )))
    }

    #[retry(max = 5, delay = "1ms")]
    async fn missing(&self) -> Result<()> {
        self.missing_calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::not_found("no such thing"))
    }
}

#[derive(Default)]
#[service]
struct Api {
    #[inject]
    upstream: Upstream,
}

#[controller("/f")]
impl Api {
    #[get("/broken")]
    #[permit_all]
    async fn broken(&self) -> Result<()> {
        self.upstream.broken().await
    }
}

#[tokio::test]
async fn retries_timeouts_and_breakers() {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let up = app.container().get::<Upstream>().await.unwrap();

    assert_eq!(up.flaky("a".into()).await.unwrap(), "ok a");
    assert_eq!(up.flaky_calls.load(Ordering::SeqCst), 3);

    let started = std::time::Instant::now();
    assert_eq!(up.slow().await.unwrap(), 7);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(up.slow_calls.load(Ordering::SeqCst), 2);

    // Client errors are answers: no retry.
    assert_eq!(up.missing().await.unwrap_err().status().as_u16(), 404);
    assert_eq!(up.missing_calls.load(Ordering::SeqCst), 1);

    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    let get = || async {
        let res = reqwest::get(format!("http://{addr}/f/broken"))
            .await
            .unwrap();
        (res.status().as_u16(), res.text().await.unwrap())
    };
    for _ in 0..3 {
        assert_eq!(get().await.0, 500);
    }
    // Open: fails fast with 503 and does not call the upstream.
    let (status, body) = get().await;
    assert_eq!(status, 503);
    assert!(
        !body.contains("hunter2") && !body.contains("circuit"),
        "{body}"
    );
    assert_eq!(up.broken_calls.load(Ordering::SeqCst), 3);
    tokio::time::sleep(Duration::from_millis(120)).await;
    // Half-open trial fails → open again.
    assert_eq!(get().await.0, 500);
    assert_eq!(get().await.0, 503);
    assert_eq!(up.broken_calls.load(Ordering::SeqCst), 4);
}

trait Target: Send + Sync + 'static {
    const UP: bool;
}
struct Down;
impl Target for Down {
    const UP: bool = false;
}
struct Up;
impl Target for Up {
    const UP: bool = true;
}

struct Gateway<T>(std::marker::PhantomData<T>);

impl<T: Target> Gateway<T> {
    #[circuit_breaker(failures = 2, open_for = "1m")]
    async fn charge(&self) -> Result<()> {
        if T::UP {
            Ok(())
        } else {
            Err(Error::unavailable("down"))
        }
    }
}

/// F-014: the breaker of a method in a generic `impl<T>` is one per `Self`
/// type: `Gateway<Down>` opening leaves `Gateway<Up>` closed.
#[tokio::test]
async fn each_instantiation_of_a_generic_impl_has_its_own_breaker() {
    let down = Gateway::<Down>(std::marker::PhantomData);
    let up = Gateway::<Up>(std::marker::PhantomData);
    for _ in 0..2 {
        assert_eq!(down.charge().await.unwrap_err().status().as_u16(), 503);
    }
    // Open: fails fast.
    let open = down.charge().await.unwrap_err();
    assert!(open.to_string().contains("circuit open"), "{open}");
    up.charge().await.unwrap();
}
