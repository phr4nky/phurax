//! `[knowledge] store = "postgres"`: pgvector, filtered by tenant and
//! readers in the query. Skipped without Docker.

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

#[phurax::test]
async fn pgvector_store() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let app = TestApp::start_with(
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
            .set("knowledge.min_score", 0.0),
    )
    .await;
    let k = app.container().get::<Knowledge>().await.unwrap();
    // Tenants of this run: the container is reused.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let (a, b) = (format!("a{nanos:x}"), format!("b{nanos:x}"));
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

    // Permissions with wildcards, decided outside SQL.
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
