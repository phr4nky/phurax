//! Feature flags: from the configuration and from a file that is read
//! again when it changes; an endpoint behind a flag that is off is a 404.

use std::time::Duration;

use phurax::flags::{Flag, Flags};
use phurax::prelude::*;
use phurax::testing::TestApp;

#[service]
struct Checkout {
    #[inject]
    flags: Flags,
}

#[controller("/checkout")]
impl Checkout {
    #[get("/")]
    #[permit_all]
    async fn get(&self) -> Result<String> {
        self.flags.require("new-checkout", None)?;
        Ok("new".into())
    }
}

async fn status(app: &TestApp) -> u16 {
    reqwest::get(app.url("/checkout"))
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[phurax::test]
async fn flags_change_without_a_restart() {
    let dir = std::env::temp_dir().join(format!("phurax-flags-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("flags.toml");
    std::fs::write(&file, "[new-checkout]\nenabled = false\n").unwrap();

    let app = TestApp::start_with(
        Phurax::builder()
            .set("flags.file", file.to_str().unwrap())
            .set("flags.refresh_secs", 1i64)
            .set("flags.search.enabled", true)
            .set("flags.search.roles", vec!["beta"]),
    )
    .await;
    let flags = app.container().get::<Flags>().await.unwrap();
    assert_eq!(status(&app).await, 404);
    let beta = Principal::new("ada", ["beta"]);
    assert!(flags.on("search", Some(&beta)));
    assert!(!flags.on("search", Some(&Principal::new("bob", ["user"]))));

    // Changed in the file: on within a few seconds, no restart.
    std::fs::write(&file, "[new-checkout]\nenabled = true\n# changed\n").unwrap();
    let mut on = false;
    for _ in 0..50 {
        if status(&app).await == 200 {
            on = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(on, "the file was not read again");

    // A broken file keeps the flags as they were.
    std::fs::write(&file, "[new-checkout\nenabled = ").unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(status(&app).await, 200);

    // Set at runtime (tests, an admin endpoint).
    flags.set("new-checkout", Flag::off()).unwrap();
    assert_eq!(status(&app).await, 404);
    std::fs::remove_dir_all(&dir).ok();
}

#[phurax::test]
async fn a_missing_or_broken_flags_file_stops_the_start() {
    let err =
        TestApp::try_start_with(Phurax::builder().set("flags.file", "/nonexistent/flags.toml"))
            .await
            .err()
            .unwrap()
            .to_string();
    assert!(err.contains("flags.file"), "{err}");
    let err = TestApp::try_start_with(Phurax::builder().set("flags.Bad.enabled", true))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("not a flag name"), "{err}");
}
