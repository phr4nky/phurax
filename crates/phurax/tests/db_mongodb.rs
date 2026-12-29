//! MongoDB-specific checks with `#[derive(Entity)]`: filter documents in
//! tenant-scoped finds, sorting, timestamps stored as BSON `DateTime`, and
//! idempotent consumers under concurrency. The backend-independent checks are in `db.rs`.
//!
//! ```text
//! cargo test -p phurax --no-default-features --features mongodb,devservices,testing --test db_mongodb
//! ```
#![cfg(all(phurax_db = "mongodb", feature = "testing"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use phurax::core::db::ProcessedStore;
use phurax::db::Timestamp;
use phurax::db::bson::{Bson, doc};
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

#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "mongodb_readings")]
struct Reading {
    id: String,
    run: String,
    at: Timestamp,
    seen: Option<Timestamp>,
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
    timestamp_finds(&db, &run).await;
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

async fn timestamp_finds(db: &Db, run: &str) {
    let readings = Repository::<Reading>::new((*db).clone());
    let at = |text: &str| text.parse::<Timestamp>().unwrap();
    // "late" is written with an offset: 2026-12-31T23:30:00.001Z, after
    // "middle" in time. A DateTime filter matches only DateTime fields, so
    // the finds below also prove the field is not stored as text.
    let all = [
        ("early", at("2026-12-05T10:11:12.345Z"), None),
        (
            "late",
            at("2027-01-01T00:30:00.001+01:00"),
            Some(at("2027-02-01T00:00:00Z")),
        ),
        ("middle", at("2026-12-31T23:00:00.500Z"), None),
    ];
    for (id, at, seen) in &all {
        let r = Reading {
            id: format!("{run}-{id}"),
            run: run.to_string(),
            at: *at,
            seen: *seen,
        };
        assert_eq!(readings.persist(&r).await.unwrap(), r);
    }

    // Stored as BSON DateTime, not as text.
    let raw = readings
        .collection()
        .find_one(doc! { "_id": format!("{run}-late") })
        .await
        .unwrap()
        .unwrap();
    let late = all[1].1;
    assert_eq!(
        raw.get("at"),
        Some(&Bson::DateTime(late.into())),
        "a Timestamp is a BSON DateTime: {raw:?}"
    );
    assert_eq!(raw.get("at"), Some(&Bson::from(late)));
    assert!(
        matches!(raw.get("seen"), Some(Bson::DateTime(_))),
        "{raw:?}"
    );
    let raw_early = readings
        .collection()
        .find_one(doc! { "_id": format!("{run}-early") })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(raw_early.get("seen"), Some(&Bson::Null));

    // `$gt` compares times: only the later documents, in time order.
    let since = all[0].1;
    let ids = |v: Vec<Reading>| v.into_iter().map(|r| r.id).collect::<Vec<_>>();
    let after = readings
        .find(doc! { "run": run, "at": { "$gt": since } })
        .sort(doc! { "at": 1 })
        .all()
        .await
        .unwrap();
    assert_eq!(
        ids(after),
        vec![format!("{run}-middle"), format!("{run}-late")]
    );
    // "late" is 23:30Z, before 23:45Z, although its year is 2027 in text.
    let before = readings
        .find(doc! { "run": run, "at": { "$lt": at("2026-12-31T23:45:00Z") } })
        .sort(doc! { "at": -1 })
        .all()
        .await
        .unwrap();
    assert_eq!(
        ids(before),
        vec![
            format!("{run}-late"),
            format!("{run}-middle"),
            format!("{run}-early")
        ]
    );
    let seen = readings
        .find(doc! { "run": run, "seen": { "$gte": at("2027-02-01T00:00:00Z") } })
        .all()
        .await
        .unwrap();
    assert_eq!(ids(seen), vec![format!("{run}-late")]);

    // Documents with RFC 3339 text still read.
    readings
        .collection()
        .insert_one(doc! {
            "_id": format!("{run}-text"),
            "run": run,
            "at": "2026-12-05T10:11:12.345Z",
            "seen": Bson::Null,
        })
        .await
        .unwrap();
    let text = readings.get(&format!("{run}-text")).await.unwrap();
    assert_eq!(text.at, since);
    assert_eq!(text.seen, None);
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
