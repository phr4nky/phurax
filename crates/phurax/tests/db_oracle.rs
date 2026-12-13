//! What only Oracle needs checking: empty strings are `NULL`, quoted
//! upper-case identifiers (reserved words as columns), positional binds,
//! rollback of dropped transactions, concurrent claims of a message,
//! `SKIP LOCKED` claims limited by fetching rather than `FETCH FIRST`,
//! `Timestamp` from every date type in a session that is not in UTC, and
//! sessions that ran hand-written SQL leaving the pool.
//!
//! ```text
//! cargo test -p phurax --no-default-features --features oracle,devservices,testing --test db_oracle
//! ```
//!
//! Needs the Oracle Instant Client and either Docker (Dev Service) or
//! `PHURAX_DB__URL`; skipped otherwise.
#![cfg(phurax_db = "oracle")]

use std::time::Duration;

use phurax::core::db::{OutboxRecord, OutboxStore};
use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::Serialize;

#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "oracle_notes")]
struct Note {
    id: String,
    #[tenant]
    tenant: String,
    // Reserved words in Oracle: only usable quoted.
    level: i64,
    comment: Option<String>,
}

const NOTES: &str = r#"CREATE TABLE oracle_notes (
    id VARCHAR2(64 CHAR) NOT NULL PRIMARY KEY,
    tenant VARCHAR2(200 CHAR) NOT NULL,
    "LEVEL" NUMBER(19) NOT NULL,
    "COMMENT" VARCHAR2(400 CHAR)
)"#;

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success())
}

async fn start() -> Option<TestApp> {
    if !phurax::db::client_available() {
        eprintln!("skipped: the Oracle Instant Client is not installed (see phurax::db docs)");
        return None;
    }
    if std::env::var_os("PHURAX_DB__URL").is_none() && !docker_available() {
        eprintln!("skipped: Docker is not available and PHURAX_DB__URL is not set");
        return None;
    }
    Some(
        TestApp::start_with(
            Phurax::builder()
                // The conformance test's Dev Service: Oracle is slow to start.
                .set("app.name", "phurax-db-conformance")
                .set("db.migrations", "tests/db/oracle")
                // The test claims outbox rows itself.
                .set("outbox.relay", false),
        )
        .await,
    )
}

fn run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{nanos:x}")
}

#[phurax::test]
async fn oracle_specifics() {
    let Some(app) = start().await else {
        return;
    };
    let db = app.container().get::<Db>().await.unwrap();
    db.with_connection(|c| match c.execute(NOTES, &[]) {
        Err(e) if e.db_error().is_some_and(|d| d.code() == 955) => Ok(()),
        other => other.map(|_| ()),
    })
    .await
    .unwrap();
    let run = run_id();

    notes(&db, &run).await;
    transactions(&db, &run).await;
    concurrent_claims(&db, &run).await;
    outbox_limits(&db).await;
    timestamps(&db).await;
    sessions_are_not_reused_after_own_sql(&db).await;
}

/// Session state set in hand-written SQL does not reach the next user of
/// the pool (`db.reset_sessions`): such sessions leave the pool.
async fn sessions_are_not_reused_after_own_sql(db: &Db) {
    const FORMAT: &str =
        "SELECT value FROM nls_session_parameters WHERE parameter = 'NLS_DATE_FORMAT'";
    db.with_connection(|c| {
        c.execute("ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY \"MARKER\"'", &[])
            .map(|_| ())
    })
    .await
    .unwrap();
    let mut tx = db.begin().await.unwrap();
    tx.with(|c| {
        c.execute("ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY \"MARKER\"'", &[])
            .map(|_| ())
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // Every session the pool (10 by default) can hand out.
    let mut all = Vec::new();
    for _ in 0..10 {
        all.push(db.begin().await.unwrap());
    }
    for tx in &mut all {
        let format = tx
            .with(|c| c.query_row_as::<String>(FORMAT, &[]))
            .await
            .unwrap();
        assert!(!format.contains("MARKER"), "session state leaked: {format}");
    }
}

async fn notes(db: &Db, run: &str) {
    let notes = Repository::<Note>::new((*db).clone());
    let acme = Tenant::new_unchecked(format!("acme-{run}"));
    let globex = Tenant::new_unchecked(format!("globex-{run}"));
    let note = |id: &str, tenant: &Tenant, level: i64, comment: Option<&str>| Note {
        id: format!("{run}-{id}"),
        tenant: tenant.id().to_string(),
        level,
        comment: comment.map(String::from),
    };

    // Empty strings are NULL in Oracle.
    let empty = note("empty", &acme, 1, Some(""));
    let stored = notes.tenant(&acme).persist(&empty).await.unwrap();
    assert_eq!(stored.comment, None, "\"\" is stored as NULL");
    notes
        .tenant(&acme)
        .persist(&note("a2", &acme, 2, Some("x")))
        .await
        .unwrap();
    notes
        .tenant(&globex)
        .persist(&note("g1", &globex, 1, None))
        .await
        .unwrap();
    assert!(matches!(
        notes.tenant(&acme).persist(&empty).await,
        Err(Error::Conflict(_))
    ));

    // Positional binds in order of appearance.
    let found = notes
        .tenant(&acme)
        .find("\"LEVEL\" >= :1 AND \"LEVEL\" <= :2")
        .bind(2i64)
        .bind(5i64)
        .all()
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].comment.as_deref(), Some("x"));
    let by_comment = notes
        .tenant(&acme)
        .find("\"COMMENT\" = :1")
        .bind("x")
        .one()
        .await
        .unwrap();
    assert_eq!(by_comment.level, 2);

    // `OR 1=1` cannot widen the tenant filter.
    let wide = notes
        .tenant(&globex)
        .find("\"LEVEL\" = :1 OR 1=1")
        .bind(1i64)
        .order_by("id")
        .all()
        .await
        .unwrap();
    assert_eq!(wide.len(), 1, "{wide:?}");
    assert!(wide.iter().all(|n| n.tenant == globex.id()));

    // Paging within the tenant.
    let p0 = notes.tenant(&acme).page(0, 1).await.unwrap();
    let p1 = notes.tenant(&acme).page(1, 1).await.unwrap();
    let p2 = notes.tenant(&acme).page(2, 1).await.unwrap();
    assert_eq!((p0.len(), p1.len(), p2.len()), (1, 1, 0));
    assert_ne!(p0[0].id, p1[0].id);
}

async fn transactions(db: &Db, run: &str) {
    let id = format!("{run}-tx");
    let count = |id: String| {
        let db = db.clone();
        async move {
            db.with_connection(move |c| {
                c.query_row_as::<i64>("SELECT COUNT(*) FROM oracle_notes WHERE id = :1", &[&id])
            })
            .await
            .unwrap()
        }
    };
    let insert = |id: String| {
        move |c: &phurax::db::oracle::Connection| {
            c.execute(
                "INSERT INTO oracle_notes (id, tenant, \"LEVEL\") VALUES (:1, 't', 1)",
                &[&id],
            )
            .map(|_| ())
        }
    };

    // Dropped without commit: rolled back (the key is free again).
    let mut tx = db.begin().await.unwrap();
    tx.with(insert(id.clone())).await.unwrap();
    drop(tx);
    let mut tx = db.begin().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), tx.with(insert(id.clone())))
        .await
        .expect("the dropped transaction released its row lock")
        .unwrap();
    assert_eq!(count(id.clone()).await, 0, "not visible before commit");
    tx.commit().await.unwrap();
    assert_eq!(count(id.clone()).await, 1);

    // A duplicate key inside a transaction is a conflict and does not end it.
    let mut tx = db.begin().await.unwrap();
    let dup = tx.with(insert(id.clone())).await;
    assert!(matches!(dup, Err(Error::Conflict(_))), "{dup:?}");
    tx.with(insert(format!("{id}-2"))).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(count(format!("{id}-2")).await, 1);
}

async fn concurrent_claims(db: &Db, run: &str) {
    use phurax::core::db::ProcessedStore;
    db.create_processed().await.unwrap();
    let consumer = format!("race-{run}");
    let mut first = db.begin().await.unwrap();
    assert!(
        phurax::db::claim_message(&mut first, &consumer, "m")
            .await
            .unwrap()
    );
    let second = {
        let db = (*db).clone();
        let consumer = consumer.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.unwrap();
            let claimed = phurax::db::claim_message(&mut tx, &consumer, "m")
                .await
                .unwrap();
            tx.commit().await.unwrap();
            claimed
        })
    };
    // The second claim waits on the key until the first transaction ends.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !second.is_finished(),
        "the second claim must wait for the first"
    );
    first.commit().await.unwrap();
    assert!(!second.await.unwrap(), "a message is claimed once");
}

async fn outbox_limits(db: &Db) {
    db.create_outbox().await.unwrap();
    loop {
        let batch = db.claim_outbox(1000, i32::MAX).await.unwrap();
        let ids: Vec<i64> = batch.rows().iter().map(|r| r.id).collect();
        batch.finish(&ids).await.unwrap();
        if ids.is_empty() {
            break;
        }
    }
    // Larger than a VARCHAR2/RAW bind: written as a BLOB.
    let big = vec![7u8; 100_000];
    let mut tx = db.begin().await.unwrap();
    for id in ["l1", "l2", "l3"] {
        phurax::db::write_outbox(
            &mut tx,
            OutboxRecord {
                // Independent rows (tasks): ordered ones behind the first
                // relay's rows would wait for them (see `db.rs`).
                topic: "phurax.tasks.limits",
                key: None,
                trace: "[]",
                payload: &big,
                message_id: id,
                delay_secs: 0.0,
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    // The first relay locks only the two rows it fetched; the second gets
    // the third without waiting.
    let first = db.claim_outbox(2, 5).await.unwrap();
    assert_eq!(first.rows().len(), 2);
    assert_eq!(first.rows()[0].payload.len(), 100_000);
    let second = tokio::time::timeout(Duration::from_secs(10), db.claim_outbox(10, 5))
        .await
        .expect("a second relay must not block")
        .unwrap();
    let ids: Vec<&str> = second
        .rows()
        .iter()
        .map(|r| r.message_id.as_str())
        .collect();
    assert_eq!(ids, vec!["l3"]);
    let entries = db.outbox_entries(10).await.unwrap();
    assert!(entries.iter().all(|e| e.payload_bytes == 100_000));
    let first_ids: Vec<i64> = first.rows().iter().map(|r| r.id).collect();
    let second_ids: Vec<i64> = second.rows().iter().map(|r| r.id).collect();
    first.finish(&first_ids).await.unwrap();
    second.finish(&second_ids).await.unwrap();
    assert_eq!(db.outbox_backlog(5).await.unwrap().pending, 0);
}

async fn timestamps(db: &Db) {
    use phurax::db::Timestamp;
    let t = |s: &str| s.parse::<Timestamp>().unwrap();
    struct Read {
        offset: Timestamp,
        plain: Timestamp,
        date: Timestamp,
        bound: Timestamp,
        cast: Timestamp,
        null: Option<Timestamp>,
        null_bound: Option<Timestamp>,
        utc_match: i64,
        naive_match: i64,
    }
    let bound = t("2026-12-05T10:11:12.123456789Z");
    // Sessions run in UTC whatever the client's time zone (check a client
    // outside UTC with `TZ=Asia/Kolkata`): LOCAL TIME ZONE reads as UTC, and
    // a plain TIMESTAMP compares with a bound Timestamp directly.
    let noon = t("2026-12-05T10:11:12Z");
    let (zone, naive_default): (String, i64) = db
        .with_connection(move |c| {
            Ok::<_, phurax::db::oracle::Error>((
                c.query_row_as("SELECT SESSIONTIMEZONE FROM DUAL", &[])?,
                c.query_row_as(
                    "SELECT COUNT(*) FROM DUAL WHERE TIMESTAMP '2026-12-05 10:11:12' = :1",
                    &[&noon],
                )?,
            ))
        })
        .await
        .unwrap();
    assert!(
        matches!(zone.as_str(), "UTC" | "+00:00"),
        "session time zone {zone}"
    );
    assert_eq!(naive_default, 1, "a TIMESTAMP compares in UTC");
    let local: Timestamp = db
        .with_connection(|c| {
            c.query_row_as(
                "SELECT CAST(TIMESTAMP '2026-12-05 10:11:12.345 UTC' \
                 AS TIMESTAMP WITH LOCAL TIME ZONE) FROM DUAL",
                &[],
            )
        })
        .await
        .unwrap();
    assert_eq!(local, t("2026-12-05T10:11:12.345Z"), "LOCAL TIME ZONE");
    let read = db
        .with_connection(move |c| {
            // A session that is not in UTC: values must not depend on it.
            let zone: String = c.query_row_as("SELECT SESSIONTIMEZONE FROM DUAL", &[])?;
            c.execute("ALTER SESSION SET TIME_ZONE = '-07:00'", &[])?;
            let read = (|| {
                Ok::<_, phurax::db::oracle::Error>(Read {
                    offset: c.query_row_as(
                        "SELECT TIMESTAMP '2026-12-05 15:41:12.345 +05:30' FROM DUAL",
                        &[],
                    )?,
                    plain: c.query_row_as(
                        "SELECT TIMESTAMP '2026-12-05 10:11:12.345' FROM DUAL",
                        &[],
                    )?,
                    date: c.query_row_as("SELECT DATE '2026-12-05' FROM DUAL", &[])?,
                    bound: c.query_row_as("SELECT :1 FROM DUAL", &[&bound])?,
                    // A plain TIMESTAMP column gets the UTC time.
                    cast: c.query_row_as("SELECT CAST(:1 AS TIMESTAMP(6)) FROM DUAL", &[&bound])?,
                    null: c.query_row_as(
                        "SELECT CAST(NULL AS TIMESTAMP WITH TIME ZONE) FROM DUAL",
                        &[],
                    )?,
                    null_bound: c.query_row_as(
                        "SELECT CAST(:1 AS TIMESTAMP) FROM DUAL",
                        &[&None::<Timestamp>],
                    )?,
                    utc_match: c.query_row_as(
                        "SELECT COUNT(*) FROM DUAL \
                         WHERE TIMESTAMP '2026-12-05 10:11:12' = SYS_EXTRACT_UTC(:1)",
                        &[&t("2026-12-05T10:11:12Z")],
                    )?,
                    naive_match: c.query_row_as(
                        "SELECT COUNT(*) FROM DUAL WHERE TIMESTAMP '2026-12-05 10:11:12' = :1",
                        &[&t("2026-12-05T10:11:12Z")],
                    )?,
                })
            })();
            c.execute(&format!("ALTER SESSION SET TIME_ZONE = '{zone}'"), &[])?;
            read
        })
        .await
        .unwrap();
    assert_eq!(read.offset, t("2026-12-05T10:11:12.345Z"), "+05:30");
    assert_eq!(
        read.plain,
        t("2026-12-05T10:11:12.345Z"),
        "TIMESTAMP is UTC"
    );
    assert_eq!(read.date, t("2026-12-05T00:00:00Z"), "DATE is UTC");
    assert_eq!(read.bound, bound, "nanoseconds round-trip");
    assert_eq!(read.cast, t("2026-12-05T10:11:12.123457Z"), "TIMESTAMP(6)");
    assert_eq!((read.null, read.null_bound), (None, None));
    assert_eq!(read.utc_match, 1, "SYS_EXTRACT_UTC(:1) matches a TIMESTAMP");
    assert_eq!(
        read.naive_match, 0,
        "after ALTER SESSION SET TIME_ZONE a TIMESTAMP compares in that zone"
    );
}
