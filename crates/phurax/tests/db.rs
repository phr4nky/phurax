//! Conformance of the enabled database backend: repositories, tenant
//! scoping, and the tables the framework keeps (cluster locks, handled
//! messages, API keys, outbox). Only `phurax::db` and the backend contract
//! in `phurax::core::db` are used, so every backend runs the same checks:
//!
//! ```text
//! cargo test -p phurax --features postgres,devservices,testing --test db
//! cargo test -p phurax --no-default-features --features sqlite,testing --test db
//! ```
//!
//! The schema comes from `tests/db/<kind>/` (migrations). Server databases
//! run as Dev Services; without Docker the test is skipped.
#![cfg(phurax_has_db)]

use std::time::Duration;

#[cfg(phurax_db_tx)]
use phurax::core::db::ProcessedStore;
use phurax::core::db::{ApiKeyRecord, ApiKeyStore, LockStore, SubjectKeyStore};
use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::Serialize;

#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "conformance_items")]
struct Item {
    id: String,
    name: String,
    amount: i64,
    note: Option<String>,
}

/// Points in time: `phurax::db::Timestamp` on every backend. Columns: a
/// timestamp with time zone where the database has one (`at`), without
/// (`later`, nullable), and text on SQLite.
#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "conformance_events")]
struct Event {
    id: String,
    at: phurax::db::Timestamp,
    later: Option<phurax::db::Timestamp>,
}

#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "conformance_docs")]
struct Doc {
    id: String,
    #[tenant]
    tenant: String,
    title: String,
}

/// A [`Doc`] in a table whose tenant column has a nondeterministic
/// (case- and accent-insensitive) collation: PostgreSQL only.
#[cfg(phurax_db = "postgres")]
#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "conformance_folded_docs")]
struct FoldedDoc {
    id: String,
    #[tenant]
    tenant: String,
    title: String,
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

#[phurax::test]
async fn backend_conformance() {
    if phurax::db::KIND != "sqlite" && !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    #[cfg(phurax_db = "oracle")]
    if !phurax::db::client_available() {
        eprintln!("skipped: the Oracle Instant Client is not installed");
        return;
    }
    let app = TestApp::start_with(
        Phurax::builder()
            // Own Dev Service containers: other tests migrate other schemas.
            .set("app.name", "phurax-db-conformance")
            // The test claims outbox rows itself.
            .set("outbox.relay", false)
            .set("db.migrations", format!("tests/db/{}", phurax::db::KIND)),
    )
    .await;
    let db = app.container().get::<Db>().await.unwrap();
    let run = run_id();

    repository(&db, &run).await;
    timestamps(&db, &run).await;
    tenants(&db, &run).await;
    #[cfg(phurax_db = "postgres")]
    folded_tenants(&db, &run).await;
    #[cfg(phurax_db = "postgres")]
    session_reset(&db).await;
    locks(&db, &run).await;
    #[cfg(phurax_db_tx)]
    processed(&db, &run).await;
    api_keys(&db, &run).await;
    subject_keys(&db, &run).await;
    #[cfg(phurax_db_tx)]
    outbox(&db, &run).await;
}

async fn repository(db: &Db, run: &str) {
    let items = Repository::<Item>::new((*db).clone());
    let before = items.count().await.unwrap();
    let a = Item {
        id: format!("{run}-a"),
        name: "apple".into(),
        amount: 3,
        note: None,
    };
    let b = Item {
        id: format!("{run}-b"),
        name: "banana".into(),
        amount: -7_000_000_000,
        note: Some("ripe".into()),
    };
    assert_eq!(items.persist(&a).await.unwrap(), a);
    assert_eq!(items.persist(&b).await.unwrap(), b);
    assert!(
        matches!(items.persist(&a).await, Err(Error::Conflict(_))),
        "a duplicate key must be a conflict (409)"
    );
    assert_eq!(items.count().await.unwrap(), before + 2);
    assert_eq!(items.get(&a.id).await.unwrap(), a);
    assert_eq!(
        items.find_by_id(&format!("{run}-none")).await.unwrap(),
        None
    );
    assert!(matches!(
        items.get(&format!("{run}-none")).await,
        Err(Error::NotFound(_))
    ));

    let changed = Item {
        name: "apricot".into(),
        amount: 4,
        note: Some("changed".into()),
        ..a.clone()
    };
    assert_eq!(items.update(&changed).await.unwrap(), changed);
    assert_eq!(items.get(&a.id).await.unwrap(), changed);
    // Same values again: still found (MySQL counts changed rows only).
    assert_eq!(items.update(&changed).await.unwrap(), changed);
    let missing = Item {
        id: format!("{run}-none"),
        ..a.clone()
    };
    assert!(matches!(
        items.update(&missing).await,
        Err(Error::NotFound(_))
    ));

    let all = items.list_all().await.unwrap();
    assert!(all.contains(&changed) && all.contains(&b));
    let ids: Vec<&String> = all.iter().map(|i| &i.id).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "list_all is ordered by primary key");
    let page0 = items.page(0, 1).await.unwrap();
    let page1 = items.page(1, 1).await.unwrap();
    assert_eq!(page0.len(), 1);
    assert_eq!(page1.len(), 1);
    assert_ne!(page0[0].id, page1[0].id);

    assert!(items.delete_by_id(&a.id).await.unwrap());
    assert!(!items.delete_by_id(&a.id).await.unwrap());
    assert!(items.delete_by_id(&b.id).await.unwrap());
    assert_eq!(items.count().await.unwrap(), before);
}

async fn tenants(db: &Db, run: &str) {
    let docs = Repository::<Doc>::new((*db).clone());
    let acme = Tenant::new_unchecked(format!("acme-{run}"));
    let globex = Tenant::new_unchecked(format!("globex-{run}"));
    let plan = Doc {
        id: format!("{run}-plan"),
        tenant: acme.id().to_string(),
        title: "secret plan".into(),
    };
    assert_eq!(docs.tenant(&acme).persist(&plan).await.unwrap(), plan);

    // Writing a row of another tenant is refused.
    let foreign = Doc {
        id: format!("{run}-foreign"),
        tenant: globex.id().to_string(),
        title: "x".into(),
    };
    assert!(matches!(
        docs.tenant(&acme).persist(&foreign).await,
        Err(Error::Forbidden(_))
    ));

    // globex sees nothing of acme's data.
    let other = docs.tenant(&globex);
    assert!(other.list_all().await.unwrap().is_empty());
    assert_eq!(other.count().await.unwrap(), 0);
    assert!(other.page(0, 10).await.unwrap().is_empty());
    assert_eq!(other.find_by_id(&plan.id).await.unwrap(), None);
    assert!(matches!(other.get(&plan.id).await, Err(Error::NotFound(_))));
    let stolen = Doc {
        tenant: globex.id().to_string(),
        title: "stolen".into(),
        ..plan.clone()
    };
    assert!(matches!(
        other.update(&stolen).await,
        Err(Error::NotFound(_))
    ));
    assert!(!other.delete_by_id(&plan.id).await.unwrap());

    // Tenant ids are compared exactly, whatever the column's collation:
    // case, accents and trailing spaces make another tenant.
    for twin in [
        acme.id().to_uppercase(),
        format!("{} ", acme.id()),
        acme.id().replacen('a', "á", 1),
    ] {
        let twin = Tenant::new_unchecked(twin);
        let other = docs.tenant(&twin);
        assert!(other.list_all().await.unwrap().is_empty(), "{twin}");
        assert_eq!(other.count().await.unwrap(), 0, "{twin}");
        assert!(other.page(0, 10).await.unwrap().is_empty(), "{twin}");
        assert_eq!(other.find_by_id(&plan.id).await.unwrap(), None, "{twin}");
        #[cfg(not(phurax_db = "mongodb"))]
        assert!(mine_find(&docs, &twin).await.unwrap().is_empty(), "{twin}");
        let moved = Doc {
            tenant: twin.id().to_string(),
            title: "moved".into(),
            ..plan.clone()
        };
        assert!(
            matches!(other.update(&moved).await, Err(Error::NotFound(_))),
            "{twin}"
        );
        assert!(!other.delete_by_id(&plan.id).await.unwrap(), "{twin}");
    }

    // A `find` clause cannot widen the tenant filter (SQL backends; MongoDB
    // takes BSON filters and has its own test).
    #[cfg(not(phurax_db = "mongodb"))]
    {
        assert_eq!(
            mine_find(&docs, &acme).await.unwrap(),
            vec![plan.clone()],
            "a plain clause finds the tenant's row"
        );
        assert!(mine_find(&docs, &globex).await.unwrap().is_empty());
        let widened = docs.tenant(&globex).find(WIDEN).bind(plan.title.clone());
        assert!(
            matches!(widened.all().await, Err(Error::Internal(_))),
            "a clause that leaves its parentheses is refused"
        );
        let commented = docs.tenant(&globex).find(COMMENT).bind(plan.title.clone());
        assert!(matches!(commented.all().await, Err(Error::Internal(_))));
    }

    // acme's row is unchanged; acme can rename and delete it.
    let mine = docs.tenant(&acme);
    assert_eq!(mine.list_all().await.unwrap(), vec![plan.clone()]);
    assert_eq!(mine.count().await.unwrap(), 1);
    let renamed = Doc {
        title: "public plan".into(),
        ..plan.clone()
    };
    assert_eq!(mine.update(&renamed).await.unwrap(), renamed);
    assert!(mine.delete_by_id(&plan.id).await.unwrap());
    assert!(mine.list_all().await.unwrap().is_empty());
}

/// A tenant column with a nondeterministic collation folds `ACME` and
/// `ácme` into `acme` under `=`: the tenant filter still compares exactly.
/// (Created here, not in a migration: the Dev Service is shared.)
#[cfg(phurax_db = "postgres")]
async fn folded_tenants(db: &Db, run: &str) {
    for sql in [
        "CREATE COLLATION IF NOT EXISTS conformance_fold \
         (provider = icu, locale = 'und-u-ks-level1', deterministic = false)",
        "CREATE TABLE IF NOT EXISTS conformance_folded_docs (id TEXT PRIMARY KEY, \
         tenant TEXT COLLATE conformance_fold NOT NULL, title TEXT NOT NULL)",
    ] {
        phurax::db::sqlx::query(sql)
            .execute(db.pool())
            .await
            .unwrap();
    }
    let docs = Repository::<FoldedDoc>::new((*db).clone());
    let acme = Tenant::new_unchecked(format!("acme-{run}"));
    let plan = FoldedDoc {
        id: format!("{run}-folded"),
        tenant: acme.id().to_string(),
        title: "secret plan".into(),
    };
    docs.tenant(&acme).persist(&plan).await.unwrap();
    let folded: i64 = phurax::db::sqlx::query_scalar(
        "SELECT COUNT(*) FROM conformance_folded_docs WHERE tenant = $1",
    )
    .bind(acme.id().to_uppercase())
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(folded, 1, "the collation folds case");
    for twin in [acme.id().to_uppercase(), acme.id().replacen('a', "á", 1)] {
        let twin = Tenant::new_unchecked(twin);
        let other = docs.tenant(&twin);
        assert!(other.list_all().await.unwrap().is_empty(), "{twin}");
        assert_eq!(other.count().await.unwrap(), 0, "{twin}");
        assert_eq!(other.find_by_id(&plan.id).await.unwrap(), None, "{twin}");
        let moved = FoldedDoc {
            tenant: twin.id().to_string(),
            title: "moved".into(),
            ..plan.clone()
        };
        assert!(
            matches!(other.update(&moved).await, Err(Error::NotFound(_))),
            "{twin}"
        );
        assert!(!other.delete_by_id(&plan.id).await.unwrap(), "{twin}");
    }
    let mine = docs.tenant(&acme);
    assert_eq!(mine.list_all().await.unwrap(), vec![plan.clone()]);
    assert!(mine.delete_by_id(&plan.id).await.unwrap());
}

/// Session state one request leaves on a pooled connection (here the
/// custom setting an application's row-level security would read) is gone
/// before the next one gets the connection (`db.reset_sessions`).
#[cfg(phurax_db = "postgres")]
async fn session_reset(db: &Db) {
    use phurax::db::sqlx;

    let mut conn = db.pool().acquire().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant', 'MARKER-acme', false)")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("SET application_name = 'MARKER'")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    // Every connection the pool can hand out, the released one included.
    let max = db.pool().options().get_max_connections() as usize;
    let mut all = Vec::new();
    for _ in 0..max {
        all.push(db.pool().acquire().await.unwrap());
    }
    for conn in &mut all {
        let (tenant, name): (Option<String>, String) = sqlx::query_as(
            "SELECT current_setting('app.tenant', true), current_setting('application_name')",
        )
        .fetch_one(&mut **conn)
        .await
        .unwrap();
        assert_ne!(
            tenant.as_deref(),
            Some("MARKER-acme"),
            "session state leaked"
        );
        assert_ne!(name, "MARKER", "session state leaked");
    }
}

#[cfg(phurax_db = "postgres")]
const AT_AFTER: &str = "at > $1 AND id LIKE $2";
#[cfg(any(phurax_db = "mysql", phurax_db = "sqlite"))]
const AT_AFTER: &str = "at > ? AND id LIKE ?";
#[cfg(phurax_db = "mssql")]
const AT_AFTER: &str = "at > @P1 AND id LIKE @P2";
#[cfg(phurax_db = "oracle")]
const AT_AFTER: &str = "at > :1 AND id LIKE :2";

#[cfg(phurax_db = "postgres")]
const BY_TITLE: &str = "title = $1";
#[cfg(any(phurax_db = "mysql", phurax_db = "sqlite", phurax_db = "cassandra"))]
const BY_TITLE: &str = "title = ?";
#[cfg(phurax_db = "mssql")]
const BY_TITLE: &str = "title = @P1";
#[cfg(phurax_db = "oracle")]
const BY_TITLE: &str = "title = :1";

#[cfg(phurax_db = "postgres")]
const WIDEN: &str = "title = $1) OR (1=1";
#[cfg(any(phurax_db = "mysql", phurax_db = "sqlite", phurax_db = "cassandra"))]
const WIDEN: &str = "title = ?) OR (1=1";
#[cfg(phurax_db = "mssql")]
const WIDEN: &str = "title = @P1) OR (1=1";
#[cfg(phurax_db = "oracle")]
const WIDEN: &str = "title = :1) OR (1=1";

#[cfg(phurax_db = "postgres")]
const COMMENT: &str = "title = $1 OR 1=1 --";
#[cfg(any(phurax_db = "mysql", phurax_db = "sqlite", phurax_db = "cassandra"))]
const COMMENT: &str = "title = ? OR 1=1 --";
#[cfg(phurax_db = "mssql")]
const COMMENT: &str = "title = @P1 OR 1=1 --";
#[cfg(phurax_db = "oracle")]
const COMMENT: &str = "title = :1 OR 1=1 --";

#[cfg(not(phurax_db = "mongodb"))]
async fn mine_find(docs: &Repository<Doc>, tenant: &Tenant) -> phurax::Result<Vec<Doc>> {
    docs.tenant(tenant)
        .find(BY_TITLE)
        .bind("secret plan".to_string())
        .all()
        .await
}

async fn timestamps(db: &Db, run: &str) {
    use phurax::db::Timestamp;
    let events = Repository::<Event>::new((*db).clone());
    // Milliseconds: the precision every backend keeps (Cassandra, MongoDB).
    let at: Timestamp = "2026-12-05T10:11:12.345Z".parse().unwrap();
    let later: Timestamp = "2027-01-31T23:59:59.999+01:00".parse().unwrap();
    let first = Event {
        id: format!("{run}-1"),
        at,
        later: None,
    };
    let second = Event {
        id: format!("{run}-2"),
        at: later,
        later: Some(later),
    };
    assert_eq!(events.persist(&first).await.unwrap(), first);
    assert_eq!(events.persist(&second).await.unwrap(), second);
    assert_eq!(events.get(&first.id).await.unwrap(), first);
    assert_eq!(events.get(&second.id).await.unwrap(), second);
    let moved = Event {
        later: Some(at),
        ..first.clone()
    };
    assert_eq!(events.update(&moved).await.unwrap(), moved);
    assert_eq!(events.get(&first.id).await.unwrap(), moved);
    assert_eq!(
        serde_json::to_value(moved.at).unwrap(),
        "2026-12-05T10:11:12.345Z",
        "RFC 3339 in JSON"
    );

    // Compared as times in queries, not as text.
    #[cfg(not(phurax_db = "mongodb"))]
    let since = Timestamp::from(at.get() + jiff::SignedDuration::from_secs(1));
    #[cfg(phurax_db = "cassandra")]
    {
        let mut after = events
            .find("at > ?")
            .bind(since)
            .allow_filtering()
            .all()
            .await
            .unwrap();
        after.retain(|e| e.id.starts_with(run));
        assert_eq!(after, vec![second.clone()]);
    }
    #[cfg(not(any(phurax_db = "mongodb", phurax_db = "cassandra")))]
    {
        let after = events
            .find(AT_AFTER)
            .bind(since)
            .bind(format!("{run}-%"))
            .all()
            .await
            .unwrap();
        assert_eq!(after, vec![second.clone()]);
    }
}

async fn locks(db: &Db, run: &str) {
    db.create_locks().await.unwrap();
    db.create_locks().await.unwrap();
    let job = format!("job-{run}");
    assert!(db.try_lock(&job, "a", 30.0).await.unwrap());
    assert!(!db.try_lock(&job, "b", 30.0).await.unwrap(), "held by a");
    // Released, but held until at_least has passed.
    db.unlock(&job, "a", 30.0).await.unwrap();
    assert!(!db.try_lock(&job, "b", 30.0).await.unwrap());
    // Another owner cannot release it.
    db.unlock(&job, "b", 0.0).await.unwrap();
    assert!(!db.try_lock(&job, "b", 30.0).await.unwrap());

    let short = format!("short-{run}");
    assert!(db.try_lock(&short, "a", 30.0).await.unwrap());
    db.unlock(&short, "a", 0.0).await.unwrap();
    assert!(db.try_lock(&short, "b", 30.0).await.unwrap());

    // An expired lock (crashed holder) can be taken.
    let expiring = format!("expiring-{run}");
    assert!(db.try_lock(&expiring, "a", 0.2).await.unwrap());
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(db.try_lock(&expiring, "b", 30.0).await.unwrap());
}

#[cfg(phurax_db_tx)]
async fn processed(db: &Db, run: &str) {
    db.create_processed().await.unwrap();
    db.create_processed().await.unwrap();
    let consumer = format!("billing-{run}");
    let ran = std::sync::atomic::AtomicUsize::new(0);
    let count = || ran.load(std::sync::atomic::Ordering::SeqCst);
    let handler = || {
        Box::pin(async {
            ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }) as phurax::core::BoxFuture<'_, Result<()>>
    };

    assert!(db.run_once(&consumer, "m1", handler()).await.unwrap());
    assert!(!db.run_once(&consumer, "m1", handler()).await.unwrap());
    assert_eq!(count(), 1, "a handled message runs once");
    assert!(db.processed_contains(&consumer, "m1").await.unwrap());
    // Ids are compared exactly.
    assert!(!db.processed_contains(&consumer, "M1").await.unwrap());

    // A failing handler records nothing: the message can be retried.
    let failed = db
        .run_once(
            &consumer,
            "m2",
            Box::pin(async { Err(Error::internal(anyhow_like("boom"))) }),
        )
        .await;
    assert!(failed.is_err());
    assert!(!db.processed_contains(&consumer, "m2").await.unwrap());
    assert!(db.run_once(&consumer, "m2", handler()).await.unwrap());
    assert_eq!(count(), 2);

    // Recorded in the application's transaction: only on commit.
    let mut tx = db.begin().await.unwrap();
    assert!(
        phurax::db::claim_message(&mut tx, &consumer, "m3")
            .await
            .unwrap()
    );
    assert!(
        !phurax::db::claim_message(&mut tx, &consumer, "m3")
            .await
            .unwrap()
    );
    tx.rollback().await.unwrap();
    assert!(!db.processed_contains(&consumer, "m3").await.unwrap());
    let mut tx = db.begin().await.unwrap();
    assert!(
        phurax::db::claim_message(&mut tx, &consumer, "m3")
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert!(db.processed_contains(&consumer, "m3").await.unwrap());

    // Fresh records are kept.
    db.purge_processed(1, 1000).await.unwrap();
    assert!(db.processed_contains(&consumer, "m1").await.unwrap());
}

#[cfg(phurax_db_tx)]
fn anyhow_like(msg: &str) -> std::io::Error {
    std::io::Error::other(msg.to_string())
}

async fn api_keys(db: &Db, run: &str) {
    db.create_api_keys().await.unwrap();
    db.create_api_keys().await.unwrap();
    let id = format!("{:0>16}", &run[run.len().saturating_sub(16)..]);
    let key = ApiKeyRecord {
        id: id.clone(),
        name: format!("billing-{run}"),
        secret_hash: "sha256:00ff".into(),
        subject: "api-key:billing".into(),
        roles: vec!["service".into(), "admin".into()],
        permissions: vec!["invoices:write".into()],
        tenant: Some("acme".into()),
        expires_at: None,
        revoked: false,
    };
    db.insert_api_key(&key, Some(3600)).await.unwrap();
    let stored = db.get_api_key(&id).await.unwrap().expect("stored");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let expires = stored.expires_at.expect("expiry");
    assert!(
        (expires - (now + 3600)).abs() < 120,
        "expires_at {expires} is not about now + 1h ({now})"
    );
    assert_eq!(
        ApiKeyRecord {
            expires_at: None,
            ..stored.clone()
        },
        key
    );
    assert!(db.list_api_keys().await.unwrap().iter().any(|k| k.id == id));
    db.touch_api_key(&id).await.unwrap();
    assert!(db.revoke_api_key(&id).await.unwrap());
    assert!(!db.revoke_api_key(&id).await.unwrap(), "revoked once");
    assert!(db.get_api_key(&id).await.unwrap().unwrap().revoked);
    assert!(!db.revoke_api_key("ffffffffffffffff").await.unwrap());
    assert_eq!(db.get_api_key("ffffffffffffffff").await.unwrap(), None);

    let forever = ApiKeyRecord {
        id: format!("{:0>15}f", &run[run.len().saturating_sub(15)..]),
        roles: Vec::new(),
        permissions: Vec::new(),
        tenant: None,
        ..key
    };
    db.insert_api_key(&forever, None).await.unwrap();
    let stored = db.get_api_key(&forever.id).await.unwrap().unwrap();
    assert_eq!(stored.expires_at, None);
    assert_eq!(stored, forever);
}

/// One key per data subject, created once (the first writer wins), and
/// gone for good after the delete.
async fn subject_keys(db: &Db, run: &str) {
    db.create_subject_keys().await.unwrap();
    db.create_subject_keys().await.unwrap();
    let subject = format!("subject-{run}-ü");
    // As long as a hybrid-wrapped key.
    let wrapped = format!("pxe1.k1.{}", "A".repeat(1600));
    assert_eq!(db.get_subject_key(&subject).await.unwrap(), None);
    assert!(db.insert_subject_key(&subject, &wrapped).await.unwrap());
    assert!(
        !db.insert_subject_key(&subject, "pxe1.k1.other")
            .await
            .unwrap(),
        "first wins"
    );
    assert_eq!(
        db.get_subject_key(&subject).await.unwrap().as_deref(),
        Some(wrapped.as_str())
    );
    // Subjects compare exactly.
    assert_eq!(
        db.get_subject_key(&subject.to_uppercase()).await.unwrap(),
        None
    );
    // Trailing spaces make another subject (MySQL PAD SPACE, SQL Server's
    // `=`): neither reads nor deletes the key of `subject`.
    let padded = format!("{subject} ");
    assert_eq!(db.get_subject_key(&padded).await.unwrap(), None);
    assert!(!db.delete_subject_key(&padded).await.unwrap());
    assert_eq!(
        db.get_subject_key(&subject).await.unwrap().as_deref(),
        Some(wrapped.as_str())
    );
    assert!(db.delete_subject_key(&subject).await.unwrap());
    assert!(!db.delete_subject_key(&subject).await.unwrap());
    assert_eq!(db.get_subject_key(&subject).await.unwrap(), None);
}

#[cfg(phurax_db_tx)]
async fn outbox(db: &Db, run: &str) {
    use phurax::core::db::{OutboxRecord, OutboxStore};

    db.create_outbox().await.unwrap();
    db.create_outbox().await.unwrap();
    // Start from an empty outbox (the Dev Service is reused across runs).
    loop {
        let batch = db.claim_outbox(1000, i32::MAX).await.unwrap();
        let ids: Vec<i64> = batch.rows().iter().map(|r| r.id).collect();
        batch.finish(&ids).await.unwrap();
        if ids.is_empty() {
            break;
        }
    }

    let record = |topic: &'static str, id: &'static str| OutboxRecord {
        topic,
        key: Some(b"k\x00\xff"),
        trace: r#"[["traceparent","00-abc-def-01"]]"#,
        payload: b"{\"n\":1}",
        message_id: id,
        delay_secs: 0.0,
    };
    let mut tx = db.begin().await.unwrap();
    phurax::db::write_outbox(&mut tx, record("orders.placed", "o1"))
        .await
        .unwrap();
    phurax::db::write_outbox(
        &mut tx,
        OutboxRecord {
            key: None,
            ..record("orders.paid", "o2")
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut tx = db.begin().await.unwrap();
    phurax::db::write_outbox(&mut tx, record("orders.lost", "o3"))
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    let backlog = db.outbox_backlog(5).await.unwrap();
    assert_eq!((backlog.pending, backlog.failed), (2, 0));
    assert!(backlog.oldest_pending_age_secs >= 0.0 && backlog.oldest_pending_age_secs < 120.0);

    let mut batch = db.claim_outbox(10, 5).await.unwrap();
    let rows = batch.rows().to_vec();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows[0].id < rows[1].id, "insertion order");
    assert_eq!(rows[0].topic, "orders.placed");
    assert_eq!(rows[0].key.as_deref(), Some(&b"k\x00\xff"[..]));
    assert_eq!(rows[1].key, None);
    let trace: serde_json::Value = serde_json::from_str(&rows[0].trace).unwrap();
    assert_eq!(trace, serde_json::json!([["traceparent", "00-abc-def-01"]]));
    assert_eq!(rows[0].payload, b"{\"n\":1}");
    assert_eq!((rows[0].message_id.as_str(), rows[0].attempts), ("o1", 0));
    if phurax::db::KIND != "sqlite" {
        // Claimed rows are skipped by other relays, not waited for.
        let other = tokio::time::timeout(Duration::from_secs(10), db.claim_outbox(10, 5))
            .await
            .expect("a second relay must not block")
            .unwrap();
        assert!(other.rows().is_empty(), "{:?}", other.rows());
        other.finish(&[]).await.unwrap();
    }
    batch.failed(rows[0].id, 0.0, "broker down").await.unwrap();
    batch.finish(&[rows[1].id]).await.unwrap();

    let entries = db.outbox_entries(10).await.unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let e = &entries[0];
    assert_eq!((e.id, e.attempts, e.payload_bytes), (rows[0].id, 1, 7));
    assert_eq!(e.last_error.as_deref(), Some("broker down"));
    assert_eq!(e.message_id, "o1");
    assert!(
        e.created_at.ends_with('Z') && e.created_at.len() == 20,
        "{}",
        e.created_at
    );
    let _ = run;

    // With max_attempts = 1 the row is given up.
    let backlog = db.outbox_backlog(1).await.unwrap();
    assert_eq!((backlog.pending, backlog.failed), (0, 1));
    let batch = db.claim_outbox(10, 1).await.unwrap();
    assert!(batch.rows().is_empty());
    batch.finish(&[]).await.unwrap();

    // Retried later with its attempts counted.
    let batch = db.claim_outbox(10, 5).await.unwrap();
    assert_eq!(batch.rows().len(), 1);
    assert_eq!(batch.rows()[0].attempts, 1);
    let id = batch.rows()[0].id;
    batch.finish(&[id]).await.unwrap();
    assert_eq!(db.outbox_backlog(5).await.unwrap().pending, 0);

    // A delayed row waits: pending, but not claimed before it is due.
    let mut tx = db.begin().await.unwrap();
    phurax::db::write_outbox(
        &mut tx,
        OutboxRecord {
            delay_secs: 3.0,
            ..record("phurax.tasks.later", "o4")
        },
    )
    .await
    .unwrap();
    phurax::db::write_outbox(
        &mut tx,
        OutboxRecord {
            delay_secs: 0.5,
            ..record("phurax.tasks.soon", "o5")
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(db.outbox_backlog(5).await.unwrap().pending, 2);
    let batch = db.claim_outbox(10, 5).await.unwrap();
    assert!(batch.rows().is_empty(), "{:?}", batch.rows());
    batch.finish(&[]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let batch = db.claim_outbox(10, 5).await.unwrap();
    let due: Vec<_> = batch.rows().iter().map(|r| r.message_id.clone()).collect();
    assert_eq!(due, ["o5"]);
    let id = batch.rows()[0].id;
    batch.finish(&[id]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2000)).await;
    let batch = db.claim_outbox(10, 5).await.unwrap();
    let due: Vec<_> = batch.rows().iter().map(|r| r.message_id.clone()).collect();
    assert_eq!(due, ["o4"]);
    let id = batch.rows()[0].id;
    batch.finish(&[id]).await.unwrap();
    assert_eq!(db.outbox_backlog(5).await.unwrap().pending, 0);

    outbox_order(db, &record).await;
}

/// Ordered rows never overtake an earlier one: not while it waits for its
/// retry, and not while another relay holds it. Independent rows (tasks,
/// webhooks, mail) are not held up.
#[cfg(phurax_db_tx)]
async fn outbox_order(
    db: &Db,
    record: &dyn Fn(&'static str, &'static str) -> phurax::core::db::OutboxRecord<'static>,
) {
    use phurax::core::db::OutboxStore;

    let mut tx = db.begin().await.unwrap();
    for (topic, id) in [
        ("orders.placed", "a"),
        ("orders.paid", "b"),
        ("phurax.tasks.x", "t"),
    ] {
        phurax::db::write_outbox(&mut tx, record(topic, id))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let message_ids = |b: &dyn phurax::core::db::OutboxBatch| -> Vec<String> {
        b.rows().iter().map(|r| r.message_id.clone()).collect()
    };

    if phurax::db::KIND != "sqlite" {
        // A relay holds `a`; a second one must not send `b` meanwhile.
        let first = db.claim_outbox(1, 5).await.unwrap();
        assert_eq!(message_ids(&*first), ["a"]);
        let second = tokio::time::timeout(Duration::from_secs(10), db.claim_outbox(10, 5))
            .await
            .expect("a second relay must not block")
            .unwrap();
        assert_eq!(message_ids(&*second), ["t"], "`b` overtook `a`");
        second.finish(&[]).await.unwrap();
        first.finish(&[]).await.unwrap();
    }

    // `a` fails and waits for its retry: `b` waits too, `t` does not.
    let mut batch = db.claim_outbox(10, 5).await.unwrap();
    assert_eq!(message_ids(&*batch), ["a", "b", "t"]);
    let a = batch.rows()[0].id;
    batch.failed(a, 1.0, "broker down").await.unwrap();
    batch.finish(&[]).await.unwrap();
    let batch = db.claim_outbox(10, 5).await.unwrap();
    assert_eq!(message_ids(&*batch), ["t"], "`b` overtook `a`");
    let t = batch.rows()[0].id;
    batch.finish(&[t]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let batch = db.claim_outbox(10, 5).await.unwrap();
    assert_eq!(message_ids(&*batch), ["a", "b"]);
    let ids: Vec<i64> = batch.rows().iter().map(|r| r.id).collect();
    batch.finish(&ids).await.unwrap();

    // A row given up (max_attempts reached) no longer holds up later ones.
    let mut tx = db.begin().await.unwrap();
    for (topic, id) in [("orders.placed", "c"), ("orders.paid", "d")] {
        phurax::db::write_outbox(&mut tx, record(topic, id))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let mut batch = db.claim_outbox(10, 1).await.unwrap();
    let c = batch.rows()[0].id;
    batch.failed(c, 0.0, "broker down").await.unwrap();
    batch.finish(&[]).await.unwrap();
    let batch = db.claim_outbox(10, 1).await.unwrap();
    assert_eq!(message_ids(&*batch), ["d"]);
    let d = batch.rows()[0].id;
    batch.finish(&[d]).await.unwrap();
    // With more attempts allowed it is sent again (and removed).
    let batch = db.claim_outbox(10, 5).await.unwrap();
    assert_eq!(message_ids(&*batch), ["c"]);
    batch.finish(&[c]).await.unwrap();
    assert_eq!(db.outbox_backlog(5).await.unwrap().pending, 0);
}
