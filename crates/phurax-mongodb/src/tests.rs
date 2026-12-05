use serde::{Deserialize, Serialize};

use super::*;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Note {
    id: String,
    tenant: String,
    title: String,
    rank: i32,
    tag: Option<String>,
}

impl Entity for Note {
    type Id = String;
    const TABLE: &'static str = "phurax_test_notes";
    const ID_COLUMN: &'static str = "id";
    const COLUMNS: &'static [&'static str] = &["id", "tenant", "title", "rank", "tag"];
    const TENANT_COLUMN: Option<&'static str> = Some("tenant");

    fn id(&self) -> &String {
        &self.id
    }
    fn tenant(&self) -> Option<&str> {
        Some(&self.tenant)
    }
    fn bind_columns(&self, b: &mut Binder) -> Result<()> {
        b.bind("id", &self.id)?;
        b.bind("tenant", &self.tenant)?;
        b.bind("title", &self.title)?;
        b.bind("rank", &self.rank)?;
        b.bind("tag", &self.tag)?;
        Ok(())
    }
    fn from_row(row: &Row) -> Result<Self> {
        Ok(Self {
            id: column(row, "id")?,
            tenant: column(row, "tenant")?,
            title: column(row, "title")?,
            rank: column(row, "rank")?,
            tag: column(row, "tag")?,
        })
    }
}

impl TenantScoped for Note {}

fn note(id: &str, tenant: &str, title: &str, rank: i32) -> Note {
    Note {
        id: id.into(),
        tenant: tenant.into(),
        title: title.into(),
        rank,
        tag: None,
    }
}

#[test]
fn documents_store_the_key_as_id() {
    let n = note("n1", "acme", "hello", 3);
    let d = to_document(&n).unwrap();
    assert_eq!(d.keys().next().map(String::as_str), Some("_id"));
    assert_eq!(d.get_str("_id").unwrap(), "n1");
    assert!(!d.contains_key("id"));
    assert_eq!(d.get("tag"), Some(&Bson::Null));
    assert_eq!(from_document::<Note>(d).unwrap(), n);
}

#[test]
fn missing_fields_read_as_none() {
    let d = doc! { "_id": "n1", "tenant": "t", "title": "x", "rank": 1 };
    assert_eq!(from_document::<Note>(d).unwrap().tag, None);
    let bad = doc! { "_id": "n1", "tenant": "t", "title": 5, "rank": 1 };
    let err = from_document::<Note>(bad).unwrap_err().to_string();
    assert!(err.contains("internal") || !err.is_empty());
}

#[tokio::test]
async fn urls_are_checked() {
    for bad in ["postgres://x/y", "localhost:27017", "mongodb://"] {
        let e = client_options(bad, None, 10).await.unwrap_err();
        assert!(
            matches!(e, Error::Config(ref m) if m.contains("mongodb://")),
            "{bad}: {e}"
        );
    }
    let (o, db) = client_options("mongodb://u:p@localhost:27017/app", Some("rotated"), 7)
        .await
        .unwrap();
    assert_eq!(db, "app");
    assert_eq!(o.max_pool_size, Some(7));
    assert_eq!(o.credential.unwrap().password.as_deref(), Some("rotated"));
    let (o, db) = client_options("mongodb://localhost:27017", None, 10)
        .await
        .unwrap();
    assert_eq!(db, DEFAULT_DATABASE);
    assert_eq!(o.default_database.as_deref(), Some(DEFAULT_DATABASE));
    // A password needs a user name.
    let e = client_options("mongodb://localhost:27017/app", Some("p"), 10)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Config(ref m) if m.contains("db.password")));
}

#[tokio::test]
async fn tenant_finds_wrap_the_filter() {
    let db = Db::new(
        Client::with_options(ClientOptions::default()).unwrap(),
        "unused",
    );
    let repo = Repository::<Note>::new(db);
    let acme = Tenant::new_unchecked("acme");
    let f = repo
        .tenant(&acme)
        .find(doc! { "$or": [{ "title": "a" }, { "tenant": "globex" }] })
        .filter()
        .unwrap();
    assert_eq!(
        f,
        doc! { "$and": [
            { "$or": [{ "title": "a" }, { "tenant": "globex" }] },
            { "tenant": "acme" },
        ] }
    );
}

#[cfg(feature = "devservices")]
mod with_mongodb {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use phurax_core::db::{LockStore, OutboxRecord, OutboxRow, OutboxStore, ProcessedStore};
    use phurax_core::{Config, Profile};

    use super::*;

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

    /// A `Db` on the Dev Service, or `None` without Docker.
    async fn db() -> Option<Db> {
        if !docker_available() {
            eprintln!("skipped: Docker is not available");
            return None;
        }
        let config =
            Config::from_toml_str("[app]\nname = \"phurax-mongodb-tests\"\n", Profile::Test)
                .unwrap();
        let url = dev::dev_url(&config)
            .await
            .unwrap()
            .expect("Dev Services on");
        let db = Db::connect(&url, None, 10).await.unwrap();
        db.ping().await.unwrap();
        Some(db)
    }

    #[tokio::test]
    async fn or_in_a_tenant_find_cannot_widen_it() {
        let Some(db) = db().await else { return };
        let run = run_id();
        let repo = Repository::<Note>::new(db);
        let (acme, globex) = (format!("acme-{run}"), format!("globex-{run}"));
        let acme_t = Tenant::new_unchecked(acme.clone());
        let globex_t = Tenant::new_unchecked(globex.clone());
        let mine = note(&format!("{run}-1"), &acme, "mine", 1);
        let theirs = note(&format!("{run}-2"), &globex, "theirs", 2);
        repo.tenant(&acme_t).persist(&mine).await.unwrap();
        repo.tenant(&globex_t).persist(&theirs).await.unwrap();

        let found = repo
            .tenant(&acme_t)
            .find(doc! { "$or": [
                { "title": "theirs" },
                { "tenant": &globex },
                { "_id": { "$exists": true } },
            ] })
            .all()
            .await
            .unwrap();
        assert_eq!(found, vec![mine.clone()]);
        // A value starting with `$` is compared literally.
        let none = repo
            .tenant(&acme_t)
            .find(doc! { "title": "$title" })
            .all()
            .await
            .unwrap();
        assert!(none.is_empty());
        assert!(matches!(
            repo.tenant(&acme_t)
                .find(doc! { "title": "theirs" })
                .one()
                .await,
            Err(Error::NotFound(_))
        ));
        // Duplicate keys conflict.
        assert!(matches!(
            repo.tenant(&acme_t).persist(&mine).await,
            Err(Error::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn finds_sort_and_limit() {
        let Some(db) = db().await else { return };
        let run = run_id();
        let repo = Repository::<Note>::new(db);
        let t = Tenant::new_unchecked(format!("sort-{run}"));
        for (i, rank) in [(1, 20), (2, 10), (3, 30)] {
            let n = note(&format!("{run}-{i}"), t.id(), "x", rank);
            repo.tenant(&t).persist(&n).await.unwrap();
        }
        let ranks = |v: Vec<Note>| v.into_iter().map(|n| n.rank).collect::<Vec<_>>();
        let all = repo
            .tenant(&t)
            .find(doc! {})
            .sort(doc! { "rank": -1 })
            .all()
            .await
            .unwrap();
        assert_eq!(ranks(all), vec![30, 20, 10]);
        let two = repo
            .tenant(&t)
            .find(doc! { "rank": { "$gte": 15 } })
            .sort(doc! { "rank": 1 })
            .limit(1)
            .all()
            .await
            .unwrap();
        assert_eq!(ranks(two), vec![20]);
        let first = repo
            .tenant(&t)
            .find(doc! {})
            .sort(doc! { "rank": 1 })
            .one()
            .await
            .unwrap();
        assert_eq!(first.rank, 10);
        // list_all is ordered by `_id`.
        let ids: Vec<String> = repo
            .tenant(&t)
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .map(|n| n.id)
            .collect();
        assert_eq!(
            ids,
            vec![format!("{run}-1"), format!("{run}-2"), format!("{run}-3")]
        );
    }

    #[tokio::test]
    async fn concurrent_run_once_runs_the_handler_once() {
        let Some(db) = db().await else { return };
        db.create_processed().await.unwrap();
        let consumer = format!("race-{}", run_id());
        let ran = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let db = db.clone();
            let ran = ran.clone();
            let consumer = consumer.clone();
            tasks.push(tokio::spawn(async move {
                let handler = Box::pin(async move {
                    ran.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(())
                });
                db.run_once(&consumer, "same", handler).await
            }));
        }
        let mut firsts = 0;
        for t in tasks {
            if t.await.unwrap().unwrap() {
                firsts += 1;
            }
        }
        assert_eq!(firsts, 1, "exactly one run claims the message");
        assert_eq!(ran.load(Ordering::SeqCst), 1, "the handler ran once");
        assert!(db.processed_contains(&consumer, "same").await.unwrap());
    }

    #[tokio::test]
    async fn a_failed_handler_lets_a_waiting_run_take_over() {
        let Some(db) = db().await else { return };
        db.create_processed().await.unwrap();
        let consumer = format!("takeover-{}", run_id());
        let first = {
            let db = db.clone();
            let consumer = consumer.clone();
            tokio::spawn(async move {
                let handler = Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Err(Error::internal(anyhow::anyhow!("boom")))
                });
                db.run_once(&consumer, "m", handler).await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ran = AtomicUsize::new(0);
        let second = db
            .run_once(
                &consumer,
                "m",
                Box::pin(async {
                    ran.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
            )
            .await
            .unwrap();
        assert!(first.await.unwrap().is_err());
        assert!(second);
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dropped_transactions_do_not_commit() {
        let Some(db) = db().await else { return };
        db.create_processed().await.unwrap();
        let consumer = format!("drop-{}", run_id());
        {
            let mut tx = db.begin().await.unwrap();
            assert!(claim_message(&mut tx, &consumer, "d").await.unwrap());
            assert!(!claim_message(&mut tx, &consumer, "d").await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!db.processed_contains(&consumer, "d").await.unwrap());
        // The aborted claim does not block a new one.
        let mut tx = db.begin().await.unwrap();
        assert!(claim_message(&mut tx, &consumer, "d").await.unwrap());
        tx.commit().await.unwrap();
        assert!(db.processed_contains(&consumer, "d").await.unwrap());
    }

    #[tokio::test]
    async fn values_starting_with_dollar_stay_literal() {
        let Some(db) = db().await else { return };
        db.create_locks().await.unwrap();
        let job = format!("literal-{}", run_id());
        assert!(db.try_lock(&job, "$locked_at", 30.0).await.unwrap());
        let stored = db
            .collection::<Document>("phurax_job_locks")
            .find_one(doc! { "_id": &job })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.get_str("locked_by").unwrap(), "$locked_at");
        db.unlock(&job, "$locked_at", 0.0).await.unwrap();
        assert!(db.try_lock(&job, "other", 30.0).await.unwrap());
    }

    /// The outbox tests claim every due message: one at a time.
    static OUTBOX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn outbox_ids_increase_and_leases_are_exclusive() {
        let Some(db) = db().await else { return };
        let _serial = OUTBOX.lock().await;
        db.create_outbox().await.unwrap();
        let run = run_id();
        let ids: Vec<String> = (0..3).map(|i| format!("{run}-{i}")).collect();
        let mut tx = db.begin().await.unwrap();
        for id in &ids {
            write_outbox(
                &mut tx,
                OutboxRecord {
                    topic: "t",
                    key: None,
                    trace: "[]",
                    payload: b"x",
                    message_id: id,
                },
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        let batch = db.claim_outbox(10_000, i32::MAX).await.unwrap();
        let mine: Vec<OutboxRow> = batch
            .rows()
            .iter()
            .filter(|r| ids.contains(&r.message_id))
            .cloned()
            .collect();
        assert_eq!(mine.len(), 3);
        assert!(mine.windows(2).all(|w| w[0].id < w[1].id), "{mine:?}");
        // A second relay gets none of the leased documents.
        let other = db.claim_outbox(10_000, i32::MAX).await.unwrap();
        assert!(other.rows().iter().all(|r| !ids.contains(&r.message_id)));
        other.finish(&[]).await.unwrap();
        let sent: Vec<i64> = mine.iter().map(|r| r.id).collect();
        batch.finish(&sent).await.unwrap();
    }

    #[tokio::test]
    async fn a_dropped_batch_releases_its_lease() {
        let Some(db) = db().await else { return };
        let _serial = OUTBOX.lock().await;
        db.create_outbox().await.unwrap();
        let mut tx = db.begin().await.unwrap();
        let id = format!("drop-{}", run_id());
        write_outbox(
            &mut tx,
            OutboxRecord {
                topic: "dropped",
                key: Some(b"k"),
                trace: "[]",
                payload: b"x",
                message_id: &id,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let find = |rows: &[OutboxRow]| rows.iter().any(|r| r.message_id == id);
        let batch = db.claim_outbox(10_000, i32::MAX).await.unwrap();
        assert!(find(batch.rows()));
        drop(batch);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let batch = db.claim_outbox(10_000, i32::MAX).await.unwrap();
        assert!(find(batch.rows()), "released on drop");
        let ids: Vec<i64> = batch
            .rows()
            .iter()
            .filter(|r| r.message_id == id)
            .map(|r| r.id)
            .collect();
        batch.finish(&ids).await.unwrap();
    }
}
