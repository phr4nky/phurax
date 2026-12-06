//! Cassandra-specific behaviour, beyond the conformance test (`tests/db.rs`):
//! tenants partitioned by key, `find` and `ALLOW FILTERING`, value types,
//! lightweight transactions under concurrency, and CQL migrations.
//!
//! ```text
//! cargo test -p phurax --no-default-features --features cassandra,devservices,testing --test db_cassandra
//! ```
//!
//! Uses the Dev Service of the conformance test (same `app.name`) with its
//! own keyspaces; without Docker the tests are skipped.
#![cfg(phurax_db = "cassandra")]

use phurax::core::db::{ApiKeyRecord, ApiKeyStore, LockStore};
use phurax::db::Timestamp;
use phurax::prelude::*;
use phurax::testing::TestApp;

#[derive(Entity, Clone, Debug, PartialEq)]
#[entity(table = "partitioned_docs")]
struct PDoc {
    id: String,
    #[tenant]
    tenant: String,
    title: String,
}

#[derive(Entity, Clone, Debug, PartialEq)]
#[entity(table = "people")]
struct Person {
    id: String,
    #[tenant]
    tenant: String,
    email: String,
}

/// The same table without tenant scoping.
#[derive(Entity, Clone, Debug, PartialEq)]
#[entity(table = "people")]
struct Contact {
    id: String,
    tenant: String,
    email: String,
}

#[derive(Entity, Clone, Debug, PartialEq)]
#[entity(table = "typed_rows")]
struct Typed {
    id: uuid::Uuid,
    visits: i32,
    active: bool,
    score: f64,
    tags: Option<Vec<String>>,
    big: Option<i64>,
    at: Timestamp,
}

#[derive(Entity, Clone, Debug, PartialEq)]
#[entity(table = "wide_rows")]
struct Wide {
    id: String,
    part: String,
    v: String,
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

fn builder(keyspace: &str, migrations: &str) -> phurax::PhuraxBuilder {
    Phurax::builder()
        // The Dev Service of tests/db.rs.
        .set("app.name", "phurax-db-conformance")
        .set("db.keyspace", keyspace)
        .set("db.migrations", migrations)
}

async fn start() -> Option<(TestApp, Db)> {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return None;
    }
    let app = TestApp::start_with(builder(
        "phurax_cassandra_tests",
        "tests/db/cassandra/extra",
    ))
    .await;
    let db = (*app.container().get::<Db>().await.unwrap()).clone();
    Some((app, db))
}

#[phurax::test]
async fn cassandra_backend() {
    let Some((_app, db)) = start().await else {
        return;
    };
    let run = run_id();
    partitioned_tenants(&db, &run).await;
    find_and_filtering(&db, &run).await;
    value_types(&db).await;
    unsupported_keys(&db).await;
    concurrent_writes(&db, &run).await;
    api_keys_are_never_overwritten(&db, &run).await;
    migrations(&db, &run).await;
}

/// `PRIMARY KEY ((tenant), id)`: every operation addresses the tenant's
/// partition, and no tenant reaches another's rows.
async fn partitioned_tenants(db: &Db, run: &str) {
    let docs = Repository::<PDoc>::new(db.clone());
    let acme = Tenant::new_unchecked(format!("acme-{run}"));
    let globex = Tenant::new_unchecked(format!("globex-{run}"));
    let mine = docs.tenant(&acme);
    let other = docs.tenant(&globex);
    let doc = |id: &str, title: &str| PDoc {
        id: format!("{run}-{id}"),
        tenant: acme.id().to_string(),
        title: title.into(),
    };
    let b = doc("b", "second");
    let a = doc("a", "first");
    assert_eq!(mine.persist(&b).await.unwrap(), b);
    assert_eq!(mine.persist(&a).await.unwrap(), a);
    assert!(matches!(mine.persist(&a).await, Err(Error::Conflict(_))));
    // The same id in another tenant is another row.
    let theirs = PDoc {
        tenant: globex.id().to_string(),
        title: "theirs".into(),
        ..a.clone()
    };
    assert_eq!(other.persist(&theirs).await.unwrap(), theirs);
    assert!(matches!(
        mine.persist(&theirs).await,
        Err(Error::Forbidden(_))
    ));

    assert_eq!(mine.list_all().await.unwrap(), vec![a.clone(), b.clone()]);
    assert_eq!(mine.count().await.unwrap(), 2);
    assert_eq!(mine.page(1, 1).await.unwrap(), vec![b.clone()]);
    assert_eq!(other.list_all().await.unwrap(), vec![theirs.clone()]);
    assert_eq!(other.get(&a.id).await.unwrap(), theirs);
    assert_eq!(other.find_by_id(&b.id).await.unwrap(), None);

    // globex cannot change or delete acme's row b (it has no row b).
    let stolen = PDoc {
        tenant: globex.id().to_string(),
        title: "stolen".into(),
        ..b.clone()
    };
    assert!(matches!(
        other.update(&stolen).await,
        Err(Error::NotFound(_))
    ));
    assert!(!other.delete_by_id(&b.id).await.unwrap());
    assert_eq!(mine.get(&b.id).await.unwrap(), b);
    // …and an update by globex does not create the row either.
    assert_eq!(other.find_by_id(&b.id).await.unwrap(), None);

    let renamed = PDoc {
        title: "renamed".into(),
        ..a.clone()
    };
    assert_eq!(mine.update(&renamed).await.unwrap(), renamed);
    assert_eq!(other.get(&a.id).await.unwrap(), theirs, "untouched");

    // find within the partition: by key, and with filtering.
    let found = mine.find("id = ?").bind(b.id.clone()).one().await.unwrap();
    assert_eq!(found, b);
    let found = mine
        .find("title = ?")
        .bind("renamed")
        .allow_filtering()
        .all()
        .await
        .unwrap();
    assert_eq!(found, vec![renamed.clone()]);
    assert!(
        other
            .find("title = ?")
            .bind("renamed")
            .allow_filtering()
            .all()
            .await
            .unwrap()
            .is_empty()
    );

    assert!(mine.delete_by_id(&a.id).await.unwrap());
    assert!(mine.delete_by_id(&b.id).await.unwrap());
    assert!(other.delete_by_id(&a.id).await.unwrap());
    assert!(mine.list_all().await.unwrap().is_empty());
}

/// `find` binds values; the tenant filter comes first and cannot be cut
/// off; scans need `allow_filtering` (added for tenants automatically).
async fn find_and_filtering(db: &Db, run: &str) {
    let people = Repository::<Person>::new(db.clone());
    let contacts = Repository::<Contact>::new(db.clone());
    let acme = Tenant::new_unchecked(format!("acme-{run}"));
    let globex = Tenant::new_unchecked(format!("globex-{run}"));
    let email = format!("ann-{run}@example.com");
    let ann = Person {
        id: format!("{run}-ann"),
        tenant: acme.id().to_string(),
        email: email.clone(),
    };
    people.tenant(&acme).persist(&ann).await.unwrap();

    // Unscoped: a scan must be asked for.
    assert!(contacts.find("email = ?").bind(&email).all().await.is_err());
    let c = contacts
        .find("email = ?")
        .bind(&email)
        .allow_filtering()
        .one()
        .await
        .unwrap();
    assert_eq!(c.id, ann.id);
    // A value is a value, never CQL.
    let none = contacts
        .find("email = ?")
        .bind("x' OR email != '")
        .allow_filtering()
        .all()
        .await
        .unwrap();
    assert!(none.is_empty());

    // Scoped: the tenant's filter needs a scan with PRIMARY KEY (id); it
    // is added.
    let mine = people.tenant(&acme);
    let other = people.tenant(&globex);
    assert_eq!(
        mine.find("email = ?").bind(&email).one().await.unwrap(),
        ann
    );
    assert_eq!(
        other
            .find("email = ?")
            .bind(&email)
            .optional()
            .await
            .unwrap(),
        None
    );
    assert_eq!(mine.find("id = ?").bind(&ann.id).one().await.unwrap(), ann);
    assert_eq!(
        other.find("id = ?").bind(&ann.id).optional().await.unwrap(),
        None
    );
    // Clauses that could leave their place (comments, including CQL's
    // `//`, `$$` strings, parentheses) are refused before they run.
    for clause in [
        "id = ? --",
        "id = ? /*",
        "id = ? //",
        "id = $$?$$",
        "id = ?) OR (1=1",
    ] {
        let cut = other.find(clause).bind(&ann.id).all().await;
        assert!(matches!(&cut, Err(Error::Internal(_))), "{clause}: {cut:?}");
    }
    let cut = mine
        .find("id = ?")
        .order_by("id --")
        .bind(&ann.id)
        .all()
        .await;
    assert!(matches!(&cut, Err(Error::Internal(_))), "{cut:?}");

    assert!(mine.delete_by_id(&ann.id).await.unwrap());
}

async fn value_types(db: &Db) {
    let rows = Repository::<Typed>::new(db.clone());
    let full = Typed {
        id: uuid::Uuid::new_v4(),
        visits: -12,
        active: true,
        score: 0.25,
        tags: Some(vec!["a".into(), "b".into()]),
        big: Some(i64::MIN),
        at: Timestamp::from(jiff::Timestamp::from_millisecond(1_796_000_000_123).unwrap()),
    };
    assert_eq!(rows.persist(&full).await.unwrap(), full);
    let empty = Typed {
        id: uuid::Uuid::new_v4(),
        tags: None,
        big: None,
        ..full.clone()
    };
    assert_eq!(rows.persist(&empty).await.unwrap(), empty);
    let changed = Typed {
        visits: 13,
        active: false,
        tags: None,
        ..full.clone()
    };
    assert_eq!(rows.update(&changed).await.unwrap(), changed);
    assert_eq!(rows.get(&full.id).await.unwrap(), changed);
    assert!(rows.delete_by_id(&full.id).await.unwrap());
    assert!(rows.delete_by_id(&empty.id).await.unwrap());
}

/// A key the entity does not map is refused with the layouts that work.
async fn unsupported_keys(db: &Db) {
    let wide = Repository::<Wide>::new(db.clone());
    let err = wide.list_all().await.unwrap_err().to_string();
    assert!(err.contains("PRIMARY KEY (id)"), "{err}");
    let err = wide.get(&"x".to_string()).await.unwrap_err().to_string();
    assert!(err.contains("wide_rows"), "{err}");
}

/// Lightweight transactions: of concurrent inserts of one key exactly one
/// succeeds, and of concurrent lock attempts exactly one wins.
async fn concurrent_writes(db: &Db, run: &str) {
    let contacts = Repository::<Contact>::new(db.clone());
    let id = format!("{run}-race");
    let tasks: Vec<_> = (0..6)
        .map(|n| {
            let contacts = contacts.clone();
            let c = Contact {
                id: id.clone(),
                tenant: "t".into(),
                email: format!("{n}@example.com"),
            };
            tokio::spawn(async move { contacts.persist(&c).await })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(Error::Conflict(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(ok, 1, "exactly one insert wins");
    assert!(contacts.delete_by_id(&id).await.unwrap());

    db.create_locks().await.unwrap();
    let job = format!("race-{run}");
    let tasks: Vec<_> = (0..6)
        .map(|n| {
            let db = db.clone();
            let job = job.clone();
            tokio::spawn(async move { db.try_lock(&job, &format!("o{n}"), 30.0).await })
        })
        .collect();
    let mut won = 0;
    for t in tasks {
        won += usize::from(t.await.unwrap().unwrap());
    }
    assert_eq!(won, 1, "exactly one instance takes the lock");
}

/// Issuing a key with an existing id fails instead of replacing its secret.
async fn api_keys_are_never_overwritten(db: &Db, run: &str) {
    db.create_api_keys().await.unwrap();
    let key = ApiKeyRecord {
        id: format!("{:0>16}", &run[run.len().saturating_sub(16)..]),
        name: "first".into(),
        secret_hash: "sha256:aa".into(),
        subject: "api-key:first".into(),
        roles: vec![],
        permissions: vec![],
        tenant: None,
        expires_at: None,
        revoked: false,
    };
    db.insert_api_key(&key, None).await.unwrap();
    let evil = ApiKeyRecord {
        secret_hash: "sha256:bb".into(),
        ..key.clone()
    };
    assert!(matches!(
        db.insert_api_key(&evil, None).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(db.get_api_key(&key.id).await.unwrap().unwrap(), key);
    // Touching an unknown key does not make it valid.
    db.touch_api_key("0000000000000000").await.unwrap();
    assert_eq!(db.get_api_key("0000000000000000").await.unwrap(), None);
    assert!(!db.revoke_api_key("0000000000000000").await.unwrap());
}

/// Applied migrations may not change or disappear.
async fn migrations(db: &Db, run: &str) {
    let keyspace = "phurax_cassandra_migrations";
    db.session()
        .get_session()
        .query_unpaged(format!("DROP KEYSPACE IF EXISTS {keyspace}"), ())
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("phurax-cql-{run}"));
    std::fs::create_dir_all(&dir).unwrap();
    let first = dir.join("1_create.cql");
    let original = "CREATE TABLE IF NOT EXISTS t1 (id text PRIMARY KEY);\n\
                    -- a second statement\nCREATE TABLE IF NOT EXISTS t2 (id text PRIMARY KEY);\n";
    std::fs::write(&first, original).unwrap();
    let start = || TestApp::try_start_with(builder(keyspace, dir.to_str().unwrap()));

    let app = start().await.unwrap();
    let db2 = (*app.container().get::<Db>().await.unwrap()).clone();
    assert_eq!(db2.keyspace(), keyspace);
    drop(app);
    // Again: nothing to do.
    drop(start().await.unwrap());

    std::fs::write(&first, format!("{original}-- edited\n")).unwrap();
    let err = start()
        .await
        .err()
        .expect("an edited migration")
        .to_string();
    assert!(
        err.contains("1_create.cql") && err.contains("changed"),
        "{err}"
    );
    std::fs::write(&first, original).unwrap();

    std::fs::write(dir.join("2_more.cql"), "ALTER TABLE t1 ADD note text;").unwrap();
    drop(start().await.unwrap());
    std::fs::remove_file(&first).unwrap();
    let err = start()
        .await
        .err()
        .expect("a missing migration")
        .to_string();
    assert!(
        err.contains("migration 1") && err.contains("missing"),
        "{err}"
    );

    // A failing statement names the file and the statement.
    std::fs::write(&first, original).unwrap();
    std::fs::write(
        dir.join("3_bad.cql"),
        "CREATE TABLE t1 (id text PRIMARY KEY);",
    )
    .unwrap();
    let err = start()
        .await
        .err()
        .expect("a failing migration")
        .to_string();
    assert!(
        err.contains("3_bad.cql") && err.contains("statement 1"),
        "{err}"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}
