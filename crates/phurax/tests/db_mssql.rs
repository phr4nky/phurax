//! SQL Server specifics of `phurax::db`, beyond the shared conformance test
//! (`tests/db.rs`): numbered `@Pn` parameters, tenant filters that a `find`
//! clause cannot widen, transactions that never leak to the next user of a
//! connection, `claim_message` inside a transaction, migrations, and
//! timestamps from every date and time type.
//!
//! ```text
//! cargo test -p phurax --no-default-features --features mssql,devservices,testing --test db_mssql
//! ```
//!
//! Needs Docker (skipped otherwise).
#![cfg(all(phurax_db = "mssql", feature = "testing"))]

use std::time::Duration;

use phurax::PhuraxBuilder;
use phurax::core::db::ProcessedStore;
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

#[derive(Entity, Serialize, Clone, Debug, PartialEq)]
#[entity(table = "conformance_docs")]
struct Doc {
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

fn builder() -> PhuraxBuilder {
    Phurax::builder()
        // The container of the conformance test, with its schema.
        .set("app.name", "phurax-db-conformance")
        .set("db.migrations", "tests/db/mssql")
}

async fn start(builder: PhuraxBuilder) -> Option<(TestApp, Db)> {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return None;
    }
    let app = TestApp::start_with(builder).await;
    let db = app.container().get::<Db>().await.unwrap();
    Some((app, (*db).clone()))
}

fn item(id: String, name: &str, amount: i64) -> Item {
    Item {
        id,
        name: name.into(),
        amount,
        note: None,
    }
}

#[phurax::test]
async fn find_binds_numbered_parameters() {
    let Some((_app, db)) = start(builder()).await else {
        return;
    };
    let run = run_id();
    let items = Repository::<Item>::new(db.clone());
    let name = format!("find-{run}");
    let a = items
        .persist(&item(format!("{run}-a"), &name, 1))
        .await
        .unwrap();
    let b = items
        .persist(&item(format!("{run}-b"), &name, 2))
        .await
        .unwrap();

    let found = items
        .find("name = @P1 AND amount > @P2")
        .bind(name.as_str())
        .bind(1i64)
        .all()
        .await
        .unwrap();
    assert_eq!(found, vec![b.clone()]);

    // A parameter may appear twice; ORDER BY is a literal too.
    let found = items
        .find("name = @P1 OR id = @P1")
        .bind(name.as_str())
        .order_by("amount DESC")
        .all()
        .await
        .unwrap();
    assert_eq!(found, vec![b.clone(), a.clone()]);

    // Values are parameters, never SQL.
    let none = items
        .find("name = @P1")
        .bind("x' OR '1'='1")
        .optional()
        .await
        .unwrap();
    assert_eq!(none, None);
    assert!(matches!(
        items.find("name = @P1").bind("nobody").one().await,
        Err(Error::NotFound(_))
    ));

    // Hand-written queries take literals with @Pn as well.
    let rows = db
        .query(
            "SELECT COUNT_BIG(*) AS n FROM conformance_items WHERE name = @P1",
            &[&name],
        )
        .await
        .unwrap();
    assert_eq!(phurax::db::column::<i64>(&rows[0], "n").unwrap(), 2);

    // A duplicate is a conflict without driver details.
    match items.persist(&a).await {
        Err(Error::Conflict(msg)) => assert_eq!(msg, "resource already exists"),
        other => panic!("expected a conflict, got {other:?}"),
    }

    items.delete_by_id(&a.id).await.unwrap();
    items.delete_by_id(&b.id).await.unwrap();
}

#[phurax::test]
async fn timestamps_read_every_date_time_type() {
    use phurax::db::{Timestamp, column};
    let Some((_app, db)) = start(builder()).await else {
        return;
    };
    let ts = |text: &str| text.parse::<Timestamp>().unwrap();
    // DATETIMEOFFSET with any offset is the instant; the others are UTC.
    let rows = db
        .query(
            "SELECT CAST('2026-12-05T11:11:12.3456789+01:00' AS DATETIMEOFFSET(7)) AS dto,
                    CAST('2026-12-05T10:11:12.3456789' AS DATETIME2(7)) AS dt2,
                    CAST('2026-12-05T10:11:12.5' AS DATETIME) AS dt,
                    CAST('2026-12-05T10:11:00' AS SMALLDATETIME) AS sdt,
                    CAST(NULL AS DATETIMEOFFSET) AS missing",
            &[],
        )
        .await
        .unwrap();
    let row = &rows[0];
    let want = ts("2026-12-05T10:11:12.3456789Z");
    assert_eq!(column::<Timestamp>(row, "dto").unwrap(), want);
    assert_eq!(column::<Timestamp>(row, "dt2").unwrap(), want);
    assert_eq!(
        column::<Timestamp>(row, "dt").unwrap(),
        ts("2026-12-05T10:11:12.5Z")
    );
    assert_eq!(
        column::<Timestamp>(row, "sdt").unwrap(),
        ts("2026-12-05T10:11:00Z")
    );
    assert_eq!(column::<Option<Timestamp>>(row, "missing").unwrap(), None);
    assert!(column::<Timestamp>(row, "missing").is_err());

    // A parameter is DATETIMEOFFSET with offset 0, kept to 100 ns.
    let rows = db
        .query(
            "SELECT @P1 AS t, DATEPART(TZOFFSET, @P1) AS tz,
                    CAST(CASE WHEN @P1 = CAST('2026-12-05T10:11:12.3456789Z' AS DATETIMEOFFSET(7))
                         THEN 1 ELSE 0 END AS INT) AS same",
            &[&want],
        )
        .await
        .unwrap();
    assert_eq!(column::<Timestamp>(&rows[0], "t").unwrap(), want);
    assert_eq!(column::<i32>(&rows[0], "tz").unwrap(), 0);
    assert_eq!(column::<i32>(&rows[0], "same").unwrap(), 1);

    // Before the year 1 SQL Server has no date: the statement fails.
    let ancient = ts("-000005-01-01T00:00:00Z");
    assert!(
        db.query("SELECT CAST(@P1 AS DATETIMEOFFSET) AS t", &[&ancient])
            .await
            .is_err()
    );
}

#[phurax::test]
async fn a_tenant_find_cannot_be_widened() {
    let Some((_app, db)) = start(builder()).await else {
        return;
    };
    let run = run_id();
    let docs = Repository::<Doc>::new(db);
    let acme = Tenant::new_unchecked(format!("acme-{run}"));
    let globex = Tenant::new_unchecked(format!("globex-{run}"));
    let secret = Doc {
        id: format!("{run}-secret"),
        tenant: acme.id().to_string(),
        title: "secret".into(),
    };
    docs.tenant(&acme).persist(&secret).await.unwrap();

    let other = docs.tenant(&globex);
    for clause in ["id = @P1 OR 1=1", "1=1 OR id = @P1", "(id = @P1) OR (1=1)"] {
        let found = other
            .find(clause)
            .bind(secret.id.as_str())
            .all()
            .await
            .unwrap();
        assert!(found.is_empty(), "{clause}: {found:?}");
    }
    // Clauses that would escape the parentheses or comment out the tenant
    // filter are refused before they reach the database.
    for clause in [
        "id = @P1) OR (1=1",
        "id = @P1 --",
        "id = @P1 /*",
        "1=1; DELETE FROM conformance_docs",
    ] {
        let result = other.find(clause).bind(secret.id.as_str()).all().await;
        assert!(result.is_err(), "{clause}: {result:?}");
    }
    let mine = docs
        .tenant(&acme)
        .find("id = @P1 OR 1=1")
        .bind(secret.id.as_str())
        .all()
        .await
        .unwrap();
    assert_eq!(mine, vec![secret.clone()]);
    assert!(docs.tenant(&acme).delete_by_id(&secret.id).await.unwrap());
}

#[phurax::test]
async fn a_dropped_transaction_never_reaches_the_next_user() {
    // One connection: the next query gets the same one.
    let Some((_app, db)) = start(builder().set("db.max_connections", 1i64)).await else {
        return;
    };
    let run = run_id();
    let id = format!("{run}-dropped");
    {
        let mut tx = db.begin().await.unwrap();
        tx.execute(
            "INSERT INTO conformance_items (id, name, amount) VALUES (@P1, N'dropped', 1)",
            &[&id],
        )
        .await
        .unwrap();
        // Dropped without commit (an early return, a panic, a `?`).
    }
    let rows = db.query("SELECT @@TRANCOUNT AS n", &[]).await.unwrap();
    assert_eq!(phurax::db::column::<i32>(&rows[0], "n").unwrap(), 0);
    let items = Repository::<Item>::new(db.clone());
    assert_eq!(items.find_by_id(&id).await.unwrap(), None);

    // Explicit rollback and commit.
    let mut tx = db.begin().await.unwrap();
    tx.execute(
        "INSERT INTO conformance_items (id, name, amount) VALUES (@P1, N'kept', 1)",
        &[&id],
    )
    .await
    .unwrap();
    assert!(tx.in_transaction());
    tx.rollback().await.unwrap();
    assert_eq!(items.find_by_id(&id).await.unwrap(), None);
    let mut tx = db.begin().await.unwrap();
    tx.execute(
        "INSERT INTO conformance_items (id, name, amount) VALUES (@P1, N'kept', 1)",
        &[&id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(items.delete_by_id(&id).await.unwrap());
}

#[phurax::test]
async fn session_state_never_reaches_the_next_user() {
    // One connection: the next user gets the same one, unless the pool
    // closed it.
    let Some((_app, db)) = start(builder().set("db.max_connections", 1i64)).await else {
        return;
    };
    // The server reuses session ids (@@SPID): the connection id tells a
    // new connection from the old one.
    let context = "SELECT CAST(SESSION_CONTEXT(N'phurax_tenant') AS NVARCHAR(50)) AS t, \
         (SELECT CONVERT(NVARCHAR(36), connection_id) FROM sys.dm_exec_connections \
          WHERE session_id = @@SPID) AS spid";
    let read = |rows: Vec<phurax::db::Row>| {
        (
            phurax::db::column::<Option<String>>(&rows[0], "t").unwrap(),
            phurax::db::column::<String>(&rows[0], "spid").unwrap(),
        )
    };
    let before = read(db.query(context, &[]).await.unwrap());
    assert_eq!(before.0, None);
    {
        let mut conn = db.connection().await.unwrap();
        conn.execute("EXEC sp_set_session_context N'phurax_tenant', N'acme'", &[])
            .await
            .unwrap();
        let (tenant, _) = read(conn.query(context, &[]).await.unwrap());
        assert_eq!(tenant.as_deref(), Some("acme"));
    }
    let (tenant, _) = read(db.query(context, &[]).await.unwrap());
    assert_eq!(tenant, None, "the session context of the previous user");

    // Set inside a procedure (the usual row-level-security wrapper) or
    // through dynamic SQL: the pool cannot see it, so it closes the
    // connection after any procedure call.
    let procedure = format!("phurax_set_tenant_{}", run_id());
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    db.execute(
        leak(format!(
            "EXEC (N'CREATE PROCEDURE {procedure} @t NVARCHAR(50) AS \
             EXEC sp_set_session_context N''phurax_tenant'', @t')"
        )),
        &[],
    )
    .await
    .unwrap();
    let calls = [
        leak(format!("EXEC {procedure} @P1")),
        leak(format!("{procedure} @P1")),
        "EXEC sp_executesql N'EXEC sp_set_session_context N''phurax_tenant'', @t', \
         N'@t NVARCHAR(50)', @P1",
    ];
    for call in calls {
        {
            let mut conn = db.connection().await.unwrap();
            conn.execute(call, &[&"acme"]).await.unwrap();
            let (tenant, _) = read(conn.query(context, &[]).await.unwrap());
            assert_eq!(tenant.as_deref(), Some("acme"), "{call}");
        }
        let (tenant, _) = read(db.query(context, &[]).await.unwrap());
        assert_eq!(
            tenant, None,
            "{call}: the session context of the previous user"
        );
    }
    // `Db::execute`/`Db::query` take a pooled connection themselves: the
    // same rule applies to them.
    db.execute(leak(format!("EXEC {procedure} @P1")), &[&"acme"])
        .await
        .unwrap();
    let (tenant, _) = read(db.query(context, &[]).await.unwrap());
    assert_eq!(
        tenant, None,
        "Db::execute: the session context of the previous user"
    );
    // A transaction opened after another statement of the text must not
    // stay open for the next user.
    {
        let mut conn = db.connection().await.unwrap();
        let _ = conn.execute("SELECT 1; BEGIN TRANSACTION", &[]).await;
    }
    let rows = db.query("SELECT @@TRANCOUNT AS n", &[]).await.unwrap();
    assert_eq!(
        phurax::db::column::<i32>(&rows[0], "n").unwrap(),
        0,
        "a transaction of the previous user"
    );
    // An option after the first statement.
    let spid = {
        let mut conn = db.connection().await.unwrap();
        conn.execute("SELECT 1; SET LANGUAGE Deutsch", &[])
            .await
            .unwrap();
        read(conn.query(context, &[]).await.unwrap()).1
    };
    let (_, next) = read(db.query(context, &[]).await.unwrap());
    assert_ne!(
        next, spid,
        "SET after the first statement: connection closed"
    );
    let rows = db.query("SELECT @@LANGUAGE AS l", &[]).await.unwrap();
    assert_eq!(
        phurax::db::column::<String>(&rows[0], "l").unwrap(),
        "us_english"
    );
    db.execute(leak(format!("DROP PROCEDURE {procedure}")), &[])
        .await
        .unwrap();

    // A connection whose raw client was handed out is not reused either.
    let spid = {
        let mut conn = db.connection().await.unwrap();
        let _ = conn.client();
        read(conn.query(context, &[]).await.unwrap()).1
    };
    let (_, next) = read(db.query(context, &[]).await.unwrap());
    assert_ne!(next, spid, "the pool closed the connection");
    // Ordinary statements keep the connection pooled.
    let (_, again) = read(db.query(context, &[]).await.unwrap());
    assert_eq!(again, next);
}

#[phurax::test]
async fn claim_message_leaves_the_transaction_usable() {
    let Some((_app, db)) = start(builder()).await else {
        return;
    };
    db.create_processed().await.unwrap();
    let run = run_id();
    let consumer = format!("billing-{run}");
    let id = format!("{run}-claimed");
    let mut tx = db.begin().await.unwrap();
    assert!(
        phurax::db::claim_message(&mut tx, &consumer, "m1")
            .await
            .unwrap()
    );
    assert!(
        !phurax::db::claim_message(&mut tx, &consumer, "m1")
            .await
            .unwrap()
    );
    // The duplicate did not doom the transaction.
    tx.execute(
        "INSERT INTO conformance_items (id, name, amount) VALUES (@P1, N'after', 1)",
        &[&id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(db.processed_contains(&consumer, "m1").await.unwrap());
    let items = Repository::<Item>::new(db.clone());
    assert!(items.delete_by_id(&id).await.unwrap());
}

#[phurax::test]
async fn a_concurrent_claim_waits_for_the_first_transaction() {
    let Some((_app, db)) = start(builder()).await else {
        return;
    };
    db.create_processed().await.unwrap();
    let consumer = format!("race-{}", run_id());

    for (commit, second_wins) in [(true, false), (false, true)] {
        let message = if commit { "committed" } else { "rolled-back" };
        let mut first = db.begin().await.unwrap();
        assert!(
            phurax::db::claim_message(&mut first, &consumer, message)
                .await
                .unwrap()
        );
        let second = tokio::spawn({
            let db = db.clone();
            let consumer = consumer.clone();
            async move {
                let mut tx = db.begin().await.unwrap();
                let claimed = phurax::db::claim_message(&mut tx, &consumer, message)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                claimed
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!second.is_finished(), "the second claim waits on the key");
        if commit {
            first.commit().await.unwrap();
        } else {
            first.rollback().await.unwrap();
        }
        let claimed = tokio::time::timeout(Duration::from_secs(10), second)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed, second_wins, "{message}");
    }
}

#[phurax::test]
async fn migrations_refuse_edited_or_missing_files() {
    let Some((app, db)) = start(builder()).await else {
        return;
    };
    let run = run_id();
    // A database of its own, so that other migrations do not interfere.
    let database = format!("phurax_mig_{run}");
    db.execute(
        "DECLARE @sql NVARCHAR(400) = N'CREATE DATABASE ' + QUOTENAME(@P1); EXEC (@sql)",
        &[&database],
    )
    .await
    .unwrap();
    let url: String = app.container().config().get("db.url").unwrap();
    let url = url.replacen("/phurax?", &format!("/{database}?"), 1);
    let dir = std::env::temp_dir().join(format!("phurax-mssql-mig-{run}"));
    std::fs::create_dir_all(&dir).unwrap();
    let start = |dir: &std::path::Path| {
        TestApp::try_start_with(
            Phurax::builder()
                .set("app.name", "phurax-db-conformance")
                .set("db.url", url.clone())
                // One connection: the migration's is the next one used,
                // unless the pool closed it.
                .set("db.max_connections", 1i64)
                .set("db.migrations", dir.display().to_string()),
        )
    };
    let error = |r: Result<TestApp>| match r {
        Ok(_) => panic!("the application started"),
        Err(e) => e.to_string(),
    };

    std::fs::write(
        dir.join("1_init.sql"),
        "CREATE TABLE notes (id INT PRIMARY KEY, text NVARCHAR(100));\n\
         SET LANGUAGE Deutsch;\n\
         CREATE PROCEDURE add_note @id INT AS INSERT INTO notes (id, text) VALUES (@id, N'x');",
    )
    .unwrap();
    let (_app2, db2) = {
        let app = start(&dir).await.unwrap();
        let db = app.container().get::<Db>().await.unwrap();
        let db = (*db).clone();
        (app, db)
    };
    // A migration's `SET` option stays with its session, which is closed.
    let rows = db2.query("SELECT @@LANGUAGE AS l", &[]).await.unwrap();
    assert_eq!(
        phurax::db::column::<String>(&rows[0], "l").unwrap(),
        "us_english",
        "the session options of a migration"
    );
    db2.execute("EXEC add_note @P1", &[&1i32]).await.unwrap();
    // Applied migrations are not applied again.
    drop(start(&dir).await.unwrap());

    // A failing migration is rolled back and named.
    std::fs::write(
        dir.join("2_bad.sql"),
        "CREATE TABLE half (x INT);\nSELECT * FROM does_not_exist;",
    )
    .unwrap();
    let e = error(start(&dir).await);
    assert!(e.contains("2_bad.sql"), "{e}");
    let rows = db2
        .query(
            "SELECT CAST(CASE WHEN OBJECT_ID(N'half') IS NULL THEN 0 ELSE 1 END AS INT) AS n",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(phurax::db::column::<i32>(&rows[0], "n").unwrap(), 0);
    std::fs::remove_file(dir.join("2_bad.sql")).unwrap();

    // An edited migration stops the start, naming the file.
    std::fs::write(dir.join("1_init.sql"), "CREATE TABLE notes (id BIGINT);").unwrap();
    let e = error(start(&dir).await);
    assert!(e.contains("1_init.sql") && e.contains("changed"), "{e}");

    // So does a deleted one.
    std::fs::remove_file(dir.join("1_init.sql")).unwrap();
    let e = error(start(&dir).await);
    assert!(e.contains("missing"), "{e}");

    std::fs::remove_dir_all(&dir).ok();
    db.execute(
        "DECLARE @sql NVARCHAR(800) = N'ALTER DATABASE ' + QUOTENAME(@P1)
             + N' SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE ' + QUOTENAME(@P1);
         EXEC (@sql)",
        &[&database],
    )
    .await
    .unwrap();
}
