//! MongoDB-specific checks with `#[derive(Entity)]`: filter documents in
//! tenant-scoped finds, sorting, and idempotent consumers under
//! concurrency. The backend-independent checks are in `db.rs`.
//!
//! ```text
//! cargo test -p phurax --no-default-features --features mongodb,devservices,testing --test db_mongodb
//! ```
#![cfg(all(phurax_db = "mongodb", feature = "testing"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use phurax::core::db::ProcessedStore;
use phurax::db::bson::doc;
use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::Serialize;

#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "mongodb_notes")]
struct Note {
    id: String,
    #[tenant]
    tenant: String,
    title: String,
    rank: i64,
}

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{nanos:x}")
}

async fn start() -> Option<TestApp> {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return None;
    }
    Some(TestApp::start_with(Phurax::builder().set("app.name", "phurax-db-mongodb")).await)
}

#[phurax::test]
async fn mongodb_specifics() {
    let Some(app) = start().await else { return };
    let db = app.container().get::<Db>().await.unwrap();
    let run = run_id();
    tenant_finds(&db, &run).await;
    sorted_finds(&db, &run).await;
    concurrent_consumers(&db, &run).await;
}

async fn tenant_finds(db: &Db, run: &str) {
    let notes = Repository::<Note>::new((*db).clone());
    let acme = Tenant::new_unchecked(format!("acme-{run}"));
    let globex = Tenant::new_unchecked(format!("globex-{run}"));
    let mine = Note {
        id: format!("{run}-mine"),
        tenant: acme.id().to_string(),
        title: "mine".into(),
        rank: 1,
    };
    let theirs = Note {
        id: format!("{run}-theirs"),
        tenant: globex.id().to_string(),
        title: "theirs".into(),
        rank: 2,
    };
    notes.tenant(&acme).persist(&mine).await.unwrap();
    notes.tenant(&globex).persist(&theirs).await.unwrap();

    // `$or` in the filter cannot widen the tenant filter.
    let found = notes
        .tenant(&acme)
        .find(doc! { "$or": [
            { "title": "theirs" },
            { "tenant": globex.id() },
            { "_id": { "$exists": true } },
        ] })
        .all()
        .await
        .unwrap();
    assert_eq!(found, vec![mine.clone()]);
    assert!(matches!(
        notes
            .tenant(&acme)
            .find(doc! { "_id": &theirs.id })
            .one()
            .await,
        Err(Error::NotFound(_))
    ));
    // Values are literal, even when they look like operators.
    assert!(
        notes
            .tenant(&acme)
            .find(doc! { "title": "$title" })
            .all()
            .await
            .unwrap()
            .is_empty()
    );
}

async fn sorted_finds(db: &Db, run: &str) {
    let notes = Repository::<Note>::new((*db).clone());
    let t = Tenant::new_unchecked(format!("sorted-{run}"));
    for (i, rank) in [(1, 20), (2, 10), (3, 30)] {
        let n = Note {
            id: format!("{run}-{i}"),
            tenant: t.id().to_string(),
            title: "x".into(),
            rank,
        };
        notes.tenant(&t).persist(&n).await.unwrap();
    }
    let ranks = |v: Vec<Note>| v.into_iter().map(|n| n.rank).collect::<Vec<_>>();
    let desc = notes
        .tenant(&t)
        .find(doc! {})
        .sort(doc! { "rank": -1 })
        .all()
        .await
        .unwrap();
    assert_eq!(ranks(desc), vec![30, 20, 10]);
    let lowest_above = notes
        .tenant(&t)
        .find(doc! { "rank": { "$gt": 10 } })
        .sort(doc! { "rank": 1 })
        .one()
        .await
        .unwrap();
    assert_eq!(lowest_above.rank, 20);
}

async fn concurrent_consumers(db: &Db, run: &str) {
    db.create_processed().await.unwrap();
    let consumer = format!("race-{run}");
    let ran = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let db = (*db).clone();
        let ran = ran.clone();
        let consumer = consumer.clone();
        tasks.push(tokio::spawn(async move {
            let handler = Box::pin(async move {
                ran.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(())
            });
            db.run_once(&consumer, "same", handler).await
        }));
    }
    let mut first = 0;
    for t in tasks {
        if t.await.unwrap().unwrap() {
            first += 1;
        }
    }
    assert_eq!(first, 1, "exactly one consumer claims the message");
    assert_eq!(ran.load(Ordering::SeqCst), 1, "the handler runs once");
}
