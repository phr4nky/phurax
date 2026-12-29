//! `[knowledge] store = "postgres"`: pgvector, filtered by tenant and
//! readers in the query, with an HNSW index or exact. Skipped without
//! Docker.

use phurax::PhuraxBuilder;
use phurax::knowledge::{Document, Knowledge};
use phurax::prelude::*;
use phurax::testing::TestApp;

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn caller(tenant: &str, roles: &[&str]) -> Principal {
    let mut p = Principal::new("sam", roles.iter().copied());
    p.tenant = Some(tenant.into());
    p
}

async fn start(index: &str) -> TestApp {
    TestApp::start_with(builder(index)).await
}

fn builder(index: &str) -> PhuraxBuilder {
    Phurax::builder()
        // Own container: the image differs from the other tests'.
        .set("app.name", "phurax-knowledge-pg")
        .set("devservices.postgres.image", "pgvector/pgvector:pg17")
        .set("llm.default", "echo")
        .set("llm.embedding", "vectors")
        .set("llm.models.echo.provider", "mock")
        .set("llm.models.echo.model", "echo-1")
        .set("llm.models.vectors.provider", "mock")
        .set("llm.models.vectors.model", "bow")
        .set("knowledge.store", "postgres")
        .set("knowledge.index", index)
        // Few candidates per index visit: the filters must not starve
        // the results (iterative scans).
        .set("knowledge.ef_search", 10i64)
        .set("knowledge.min_score", 0.0)
}

/// Tenants of this run: the container is reused.
fn run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    // The clock can return the same value to tests running in parallel
    // (microsecond resolution on macOS): a counter keeps the ids apart.
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{nanos:x}{n:x}")
}

#[phurax::test]
async fn pgvector_store() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    for index in ["hnsw", "exact"] {
        let app = start(index).await;
        let k = app.container().get::<Knowledge>().await.unwrap();
        filters_replaces_and_removes(&k).await;
    }
}

async fn filters_replaces_and_removes(k: &Knowledge) {
    let id = run_id();
    let (a, b) = (format!("a{id}"), format!("b{id}"));
    let ta = Tenant::new_unchecked(a.clone());
    let tb = Tenant::new_unchecked(b.clone());
    k.add(
        Document::new(
            "refunds",
            "Refunds",
            "Refunds are paid within five business days.",
        )
        .tenant(&ta)
        .roles(["support"]),
    )
    .await
    .unwrap();
    k.add(
        Document::new(
            "refunds",
            "Refunds B",
            "Refunds are paid within thirty days.",
        )
        .tenant(&tb)
        .permissions(["handbook:read"]),
    )
    .await
    .unwrap();

    let hits = k
        .search(Some(&caller(&a, &["support"])), "refunds paid", 10)
        .await
        .unwrap();
    assert!(hits.iter().any(|h| h.title == "Refunds"), "{hits:?}");
    assert!(hits.iter().all(|h| h.title != "Refunds B"), "{hits:?}");
    assert!(hits[0].score > 0.3, "{hits:?}");

    // Permissions with wildcards, decided in the query.
    let mut reader = caller(&b, &["user"]);
    assert!(
        k.search(Some(&reader), "refunds paid", 10)
            .await
            .unwrap()
            .iter()
            .all(|h| h.title != "Refunds B")
    );
    reader.permissions.insert("handbook:*".into());
    let hits = k.search(Some(&reader), "refunds paid", 10).await.unwrap();
    assert!(hits.iter().any(|h| h.title == "Refunds B"), "{hits:?}");
    assert!(hits.iter().all(|h| h.title != "Refunds"), "{hits:?}");

    // Replace and remove, per tenant.
    k.add(
        Document::new("refunds", "Refunds", "Refunds are paid within two days.")
            .tenant(&ta)
            .roles(["support"]),
    )
    .await
    .unwrap();
    let hits = k
        .search(Some(&caller(&a, &["support"])), "refunds paid", 10)
        .await
        .unwrap();
    assert!(hits.iter().any(|h| h.text.contains("two days")), "{hits:?}");
    assert!(hits.iter().all(|h| !h.text.contains("five")), "{hits:?}");
    assert!(k.remove(Some(&ta), "refunds").await.unwrap());
    assert!(k.remove(Some(&tb), "refunds").await.unwrap());
    assert!(!k.remove(Some(&tb), "refunds").await.unwrap());
}

#[phurax::test]
async fn hnsw_index_serves_filtered_searches() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    // By meaning only: this is about the vector index.
    let app = TestApp::start_with(builder("hnsw").set("knowledge.search", "vector")).await;
    let k = app.container().get::<Knowledge>().await.unwrap();
    let id = run_id();
    let (mine, other) = (format!("m{id}"), format!("o{id}"));
    let (tm, to) = (
        Tenant::new_unchecked(mine.clone()),
        Tenant::new_unchecked(other.clone()),
    );
    // Another tenant's passages are all closer to the question than the
    // caller's only one. (Distinct texts: the mock ignores short words, and
    // HNSW handles identical vectors badly.)
    for i in 0..300 {
        k.add(
            Document::new(
                format!("p{i}"),
                "Payroll",
                format!("When is payroll paid out? Batch b{i}x."),
            )
            .tenant(&to)
            .roles(["support"]),
        )
        .await
        .unwrap();
    }
    k.add(
        Document::new("mine", "Mine", "Payroll questions go to the finance desk.")
            .tenant(&tm)
            .roles(["support"]),
    )
    .await
    .unwrap();

    let db = app.container().get::<phurax::db::Db>().await.unwrap();
    let def: String = phurax::db::sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'phurax_knowledge_hnsw_256'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert!(
        def.contains("USING hnsw") && def.contains("WHERE (dims = 256)"),
        "{def}"
    );

    // The search's shape can use the index. (With so few rows of one
    // tenant the planner rightly prefers the (model, tenant) index and an
    // exact sort; HNSW pays off for tenants with many passages.)
    let mut tx = db.pool().begin().await.unwrap();
    // Only in this transaction: without the other paths the planner must
    // take the HNSW index if the statement can use it.
    for sql in [
        "SET LOCAL enable_seqscan = off",
        "SET LOCAL enable_bitmapscan = off",
        "DROP INDEX phurax_knowledge_model",
    ] {
        phurax::db::sqlx::query(sql)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let plan: Vec<String> = phurax::db::sqlx::query_scalar(
        "EXPLAIN SELECT doc_id FROM phurax_knowledge
         WHERE model = $2 AND dims = 256 AND (tenant = '' OR tenant = $3)
         ORDER BY embedding::vector(256) <=> $1::vector(256) LIMIT 20",
    )
    .bind(format!("[{}]", vec!["0.0625"; 256].join(",")))
    .bind("vectors")
    .bind(&mine)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    assert!(
        plan.iter().any(|l| l.contains("phurax_knowledge_hnsw_256")),
        "{:#?}",
        plan.iter()
            .map(|l| &l[..l.len().min(120)])
            .collect::<Vec<_>>()
    );

    // Why searches scan iteratively: the index's 10 nearest are all the
    // other tenant's, so a plain scan filters them away and finds nothing.
    let llm = app.container().get::<Llm>().await.unwrap();
    let vectors = llm
        .embed(phurax::llm::Embed::query("When is payroll paid out?"))
        .await
        .unwrap()
        .vectors;
    let question = format!(
        "[{}]",
        vectors[0]
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    for (iterative, expected) in [("off", 0), ("relaxed_order", 1)] {
        let mut tx = db.pool().begin().await.unwrap();
        for set in [
            "SET LOCAL enable_seqscan = off".to_string(),
            "SET LOCAL enable_bitmapscan = off".to_string(),
            "DROP INDEX phurax_knowledge_model".to_string(),
            "SET LOCAL hnsw.ef_search = 10".to_string(),
            format!("SET LOCAL hnsw.iterative_scan = {iterative}"),
        ] {
            phurax::db::sqlx::query(phurax::db::sqlx::AssertSqlSafe(set))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        let found: Vec<String> = phurax::db::sqlx::query_scalar(
            "SELECT doc_id FROM phurax_knowledge
             WHERE model = $2 AND dims = 256 AND (tenant = '' OR tenant = $3)
             ORDER BY embedding::vector(256) <=> $1::vector(256) LIMIT 3",
        )
        .bind(&question)
        .bind("vectors")
        .bind(&mine)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(
            found.len(),
            expected,
            "iterative_scan = {iterative}: {found:?}"
        );
    }

    let mut caller = caller(&mine, &["support"]);
    let hits = k
        .search(Some(&caller), "When is payroll paid out?", 3)
        .await
        .unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].doc_id, "mine");
    caller.tenant = Some(other.clone());
    let hits = k
        .search(Some(&caller), "When is payroll paid out?", 5)
        .await
        .unwrap();
    assert_eq!(hits.len(), 5);
    assert!(hits.iter().all(|h| h.doc_id != "mine"), "{hits:?}");
    assert!(
        hits.windows(2).all(|w| w[0].score >= w[1].score),
        "{hits:?}"
    );

    phurax::db::sqlx::query("DELETE FROM phurax_knowledge WHERE tenant IN ($1, $2)")
        .bind(&mine)
        .bind(&other)
        .execute(db.pool())
        .await
        .unwrap();
    // Deleted rows stay in the HNSW graph until a vacuum; the container is
    // reused by the next run.
    phurax::db::sqlx::query("VACUUM phurax_knowledge")
        .execute(db.pool())
        .await
        .unwrap();
}

/// A new, empty database on the test server: its name and URL.
async fn new_database(app: &TestApp) -> (String, String) {
    let db = app.container().get::<phurax::db::Db>().await.unwrap();
    let database = format!("phurax_kn_{}", run_id());
    // A name of letters, digits and `_` (run_id is hex).
    phurax::db::sqlx::query(phurax::db::sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {database}"
    )))
    .execute(db.pool())
    .await
    .unwrap();
    let url: String = app.container().config().get("db.url").unwrap();
    let (base, query) = url
        .split_once('?')
        .map_or((url.as_str(), ""), |(b, q)| (b, q));
    let (server, _) = base.rsplit_once('/').unwrap();
    let url = if query.is_empty() {
        format!("{server}/{database}")
    } else {
        format!("{server}/{database}?{query}")
    };
    (database, url)
}

async fn drop_database(app: &TestApp, database: &str) {
    let db = app.container().get::<phurax::db::Db>().await.unwrap();
    phurax::db::sqlx::query(phurax::db::sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {database} WITH (FORCE)"
    )))
    .execute(db.pool())
    .await
    .unwrap();
}

/// Instances that start together on a new database: CREATE EXTENSION and
/// CREATE TABLE IF NOT EXISTS race unless the setup is serialised.
#[phurax::test]
async fn instances_start_together_on_a_new_database() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let app = start("hnsw").await;
    let (database, url) = new_database(&app).await;
    let start = || TestApp::try_start_with(builder("hnsw").set("db.url", url.clone()));
    let (a, b, c, d) = tokio::join!(start(), start(), start(), start());
    for r in [a, b, c, d] {
        let app = r.unwrap_or_else(|e| panic!("an instance did not start: {e}"));
        drop(app);
    }
    drop_database(&app, &database).await;
}

/// Full-text search in PostgreSQL: stemmed by `text_search`, filtered like
/// vector searches, and split again when the setting changes.
#[phurax::test]
async fn full_text_search_in_postgres() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    // Its own database: other tests' instances would split the rows with
    // their own `text_search`.
    let server = start("exact").await;
    let (database, url) = new_database(&server).await;
    let id = run_id();
    let (mine, other) = (format!("m{id}"), format!("o{id}"));
    // So strict that only full text finds anything.
    let strict = |b: PhuraxBuilder| {
        b.set("knowledge.min_score", 0.99)
            .set("db.url", url.clone())
    };
    {
        let app = TestApp::start_with(strict(builder("exact"))).await;
        let k = app.container().get::<Knowledge>().await.unwrap();
        k.add(
            Document::new(
                "pay",
                "Payroll",
                "Salaries are transferred on the last banking day.",
            )
            .tenant(&Tenant::new_unchecked(mine.clone()))
            .roles(["support"]),
        )
        .await
        .unwrap();
        k.add(
            Document::new(
                "pay",
                "Payroll",
                "Salaries are transferred on the first day.",
            )
            .tenant(&Tenant::new_unchecked(other.clone()))
            .roles(["support"]),
        )
        .await
        .unwrap();
        let me = caller(&mine, &["support"]);
        let hits = k.search(Some(&me), "salaries", 5).await.unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].text.contains("last banking day"));
        // `simple` does not stem: "transfer" is not "transferred".
        assert!(k.search(Some(&me), "transfer", 5).await.unwrap().is_empty());
        // Words that look like query syntax are only words.
        for q in [
            "salaries' | '' & !",
            "salaries:* <-> (x",
            "'; DROP TABLE phurax_knowledge; --",
        ] {
            k.search(Some(&me), q, 5).await.unwrap();
        }
        // Another role, nothing.
        assert!(
            k.search(Some(&caller(&mine, &["user"])), "salaries", 5)
                .await
                .unwrap()
                .is_empty()
        );
    }
    // English stems: the rows are split again at startup.
    let app =
        TestApp::start_with(strict(builder("exact")).set("knowledge.text_search", "english")).await;
    let k = app.container().get::<Knowledge>().await.unwrap();
    let me = caller(&mine, &["support"]);
    let hits = k.search(Some(&me), "transfer", 5).await.unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].text.contains("last banking day"));

    let err =
        TestApp::try_start_with(strict(builder("exact")).set("knowledge.text_search", "klingon"))
            .await
            .err()
            .unwrap()
            .to_string();
    assert!(
        err.contains("knowledge.text_search") && err.contains("klingon"),
        "{err}"
    );

    drop(app);
    drop_database(&server, &database).await;
}

/// F-008: passages guarded by permissions the caller lacks are filtered in
/// the query, before its `LIMIT` (four times the candidates): many of them
/// closer to the question do not crowd out the one passage the caller may
/// read (by a wildcard grant), by meaning or by words.
#[phurax::test]
async fn unreadable_passages_do_not_crowd_out_readable_ones() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    for (index, search) in [("exact", "vector"), ("exact", "hybrid"), ("hnsw", "vector")] {
        let app = TestApp::start_with(builder(index).set("knowledge.search", search)).await;
        let k = app.container().get::<Knowledge>().await.unwrap();
        let id = run_id();
        let tenant = Tenant::new_unchecked(format!("p{id}"));
        for i in 0..150 {
            k.add(
                Document::new(
                    format!("secret{i}"),
                    "Payroll",
                    format!("When is payroll paid out? Batch b{i}x."),
                )
                .tenant(&tenant)
                .permissions(["secret:read"]),
            )
            .await
            .unwrap();
        }
        k.add(
            Document::new(
                "handbook",
                "Handbook",
                "Payroll questions go to the finance desk.",
            )
            .tenant(&tenant)
            .permissions(["handbook:read"]),
        )
        .await
        .unwrap();

        let mut reader = caller(&format!("p{id}"), &["user"]);
        reader.permissions.insert("handbook:*".into());
        let hits = k
            .search(Some(&reader), "When is payroll paid out?", 3)
            .await
            .unwrap();
        assert_eq!(hits.len(), 1, "{index} {search}: {hits:?}");
        assert_eq!(hits[0].doc_id, "handbook", "{index} {search}");
        // Exact grants and `*` read the guarded passages.
        reader.permissions.insert("secret:read".into());
        let hits = k
            .search(Some(&reader), "When is payroll paid out?", 3)
            .await
            .unwrap();
        assert!(
            hits.iter().any(|h| h.doc_id.starts_with("secret")),
            "{hits:?}"
        );
        let mut all = caller(&format!("p{id}"), &["user"]);
        all.permissions.insert("*".into());
        let hits = k
            .search(Some(&all), "When is payroll paid out?", 3)
            .await
            .unwrap();
        assert_eq!(hits.len(), 3, "{hits:?}");
        // No permission, nothing.
        assert!(
            k.search(
                Some(&caller(&format!("p{id}"), &["user"])),
                "When is payroll paid out?",
                3
            )
            .await
            .unwrap()
            .is_empty()
        );

        let db = app.container().get::<phurax::db::Db>().await.unwrap();
        phurax::db::sqlx::query("DELETE FROM phurax_knowledge WHERE tenant = $1")
            .bind(format!("p{id}"))
            .execute(db.pool())
            .await
            .unwrap();
        phurax::db::sqlx::query("VACUUM phurax_knowledge")
            .execute(db.pool())
            .await
            .unwrap();
    }
}
