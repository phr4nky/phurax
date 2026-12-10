//! ETags and conditional requests: 304 for If-None-Match, 412/428 for If-Match.

use std::sync::Mutex;

use phurax::prelude::*;
use phurax::{Config, Profile};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Doc {
    title: String,
}

/// (version, document) of `/c/doc`.
static DOC: Mutex<(u64, String)> = Mutex::new((1, String::new()));
/// The body of `/c/auto`.
static AUTO: Mutex<String> = Mutex::new(String::new());
/// The tests share the resources above: one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[service]
struct Api;

#[controller("/c")]
impl Api {
    #[get("/doc")]
    #[permit_all]
    async fn doc(&self) -> Result<Tagged<Doc>> {
        let (v, title) = DOC.lock().unwrap().clone();
        Ok(Tagged(ETag::from_version(v), Doc { title }))
    }

    #[put("/doc")]
    #[permit_all]
    async fn update(&self, if_match: IfMatch, body: Json<Doc>) -> Result<Tagged<Doc>> {
        let mut doc = DOC.lock().unwrap();
        if_match.check(&ETag::from_version(doc.0))?;
        *doc = (doc.0 + 1, body.0.title.clone());
        Ok(Tagged(ETag::from_version(doc.0), body.0))
    }

    #[patch("/doc")]
    #[permit_all]
    async fn touch(&self, if_match: IfMatch) -> Result<()> {
        let mut doc = DOC.lock().unwrap();
        if_match.check_if_present(&ETag::from_version(doc.0))?;
        doc.0 += 1;
        Ok(())
    }

    #[get("/auto")]
    #[permit_all]
    async fn auto(&self) -> Result<Doc> {
        Ok(Doc {
            title: AUTO.lock().unwrap().clone(),
        })
    }

    #[put("/auto")]
    #[permit_all]
    async fn update_auto(&self, if_match: IfMatch, body: Json<Doc>) -> Result<Doc> {
        let mut auto = AUTO.lock().unwrap();
        if_match.check(&ETag::of(&Doc {
            title: auto.clone(),
        })?)?;
        *auto = body.0.title.clone();
        Ok(body.0)
    }

    #[get("/big")]
    #[permit_all]
    async fn big(&self) -> Result<String> {
        Ok("x".repeat(4096))
    }

    #[get("/cookie")]
    #[permit_all]
    async fn cookie(&self) -> Result<([(&'static str, &'static str); 1], String)> {
        Ok(([("set-cookie", "seen=1; Secure; HttpOnly")], "hello".into()))
    }

    #[get("/missing")]
    #[permit_all]
    async fn missing(&self) -> Result<String> {
        Err(Error::not_found("nothing here"))
    }
}

async fn serve(toml: &str) -> String {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str(toml, Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    format!("http://{addr}")
}

fn etag(res: &reqwest::Response) -> String {
    res.headers()["etag"].to_str().unwrap().to_string()
}

#[tokio::test]
async fn conditional_get_answers_304_without_body() {
    let _serial = SERIAL.lock().await;
    let base = serve("[http.etags]\nmax_body_bytes = 1024\n").await;
    let client = reqwest::Client::new();
    *AUTO.lock().unwrap() = "first".into();

    let res = client.get(format!("{base}/c/auto")).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let tag = etag(&res);
    // Strong, 22 base64url characters of SHA-256.
    assert!(tag.starts_with('"') && tag.len() == 24, "{tag}");
    assert_eq!(res.text().await.unwrap(), r#"{"title":"first"}"#);

    let res = client
        .get(format!("{base}/c/auto"))
        .header("if-none-match", &tag)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 304);
    assert_eq!(etag(&res), tag);
    assert!(res.headers().get("content-type").is_none());
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert!(res.bytes().await.unwrap().is_empty());

    // Weak comparison, lists and `*`.
    for header in [format!("W/{tag}"), format!("\"x\", {tag}"), "*".to_string()] {
        let res = client
            .get(format!("{base}/c/auto"))
            .header("if-none-match", header.as_str())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 304, "{header}");
    }
    // A malformed header is ignored: the full response.
    let res = client
        .get(format!("{base}/c/auto"))
        .header("if-none-match", "not-a-tag")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);

    // HEAD: same ETag and length, no body; conditional HEAD → 304.
    let res = client.head(format!("{base}/c/auto")).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(etag(&res), tag);
    assert_eq!(res.headers()["content-length"], "17");
    let res = client
        .head(format!("{base}/c/auto"))
        .header("if-none-match", &tag)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 304);

    // The resource changes: a new ETag and the full body.
    *AUTO.lock().unwrap() = "second".into();
    let res = client
        .get(format!("{base}/c/auto"))
        .header("if-none-match", &tag)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert_ne!(etag(&res), tag);
    assert_eq!(res.text().await.unwrap(), r#"{"title":"second"}"#);
}

#[tokio::test]
async fn responses_left_alone() {
    let _serial = SERIAL.lock().await;
    let base = serve("[http.etags]\nmax_body_bytes = 1024\n").await;
    let client = reqwest::Client::new();
    // Bodies above the limit get no ETag.
    let res = client.get(format!("{base}/c/big")).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert!(res.headers().get("etag").is_none());
    // Errors are untouched, also with `If-None-Match: *`.
    let res = client
        .get(format!("{base}/c/missing"))
        .header("if-none-match", "*")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 404);
    assert!(res.headers().get("etag").is_none());
    // A response that sets a cookie is always sent in full.
    let res = client.get(format!("{base}/c/cookie")).send().await.unwrap();
    let tag = etag(&res);
    let res = client
        .get(format!("{base}/c/cookie"))
        .header("if-none-match", &tag)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert!(res.headers().get("set-cookie").is_some());
    // Unsafe methods get no automatic ETag.
    let res = client
        .put(format!("{base}/c/auto"))
        .header("if-match", "*")
        .json(&Doc { title: "t".into() })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert!(res.headers().get("etag").is_none());

    // Turned off: no ETags, no 304.
    let off = serve("[http.etags]\nenabled = false\n").await;
    let res = client.get(format!("{off}/c/auto")).send().await.unwrap();
    assert!(res.headers().get("etag").is_none());
    let res = client
        .get(format!("{off}/c/auto"))
        .header("if-none-match", "*")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
}

#[tokio::test]
async fn if_match_prevents_lost_updates() {
    let _serial = SERIAL.lock().await;
    let base = serve("").await;
    let client = reqwest::Client::new();
    let put = |if_match: Option<&str>, title: &str| {
        let mut req = client.put(format!("{base}/c/doc")).json(&Doc {
            title: title.into(),
        });
        if let Some(v) = if_match {
            req = req.header("if-match", v);
        }
        req.send()
    };

    let res = client.get(format!("{base}/c/doc")).send().await.unwrap();
    let v1 = etag(&res);
    assert_eq!(v1, format!("\"{}\"", DOC.lock().unwrap().0));

    // Missing If-Match: 428, nothing changed.
    let res = put(None, "blind").await.unwrap();
    assert_eq!(res.status().as_u16(), 428);
    assert_eq!(res.headers()["content-type"], "application/problem+json");
    assert!(res.text().await.unwrap().contains("If-Match"));

    // Current ETag: 200 and the new ETag.
    let res = put(Some(&v1), "alice").await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let v2 = etag(&res);
    assert_ne!(v1, v2);

    // A second writer with the stale ETag: 412, the first update survives.
    let res = put(Some(&v1), "bob").await.unwrap();
    assert_eq!(res.status().as_u16(), 412);
    assert!(res.text().await.unwrap().contains("GET it again"));
    // Weak and malformed tags fail closed.
    for bad in [format!("W/{v2}"), "garbage".into(), format!("{v2}, *")] {
        let res = put(Some(&bad), "mallory").await.unwrap();
        assert_eq!(res.status().as_u16(), 412, "{bad}");
    }
    let res = client.get(format!("{base}/c/doc")).send().await.unwrap();
    assert_eq!(etag(&res), v2);
    assert_eq!(
        res.json::<Doc>().await.unwrap(),
        Doc {
            title: "alice".into()
        }
    );

    // Optional check: no If-Match passes, a stale one does not.
    let touch = |v: Option<&str>| {
        let mut req = client.patch(format!("{base}/c/doc"));
        if let Some(v) = v {
            req = req.header("if-match", v);
        }
        req.send()
    };
    assert_eq!(touch(None).await.unwrap().status().as_u16(), 204);
    assert_eq!(touch(Some(&v2)).await.unwrap().status().as_u16(), 412);

    // `ETag::of` matches the automatic ETag of the same JSON.
    *AUTO.lock().unwrap() = "auto".into();
    let res = client.get(format!("{base}/c/auto")).send().await.unwrap();
    let auto = etag(&res);
    let res = client
        .put(format!("{base}/c/auto"))
        .header("if-match", &auto)
        .json(&Doc {
            title: "next".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let res = client
        .put(format!("{base}/c/auto"))
        .header("if-match", &auto)
        .json(&Doc {
            title: "stale".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 412);
}

#[tokio::test]
async fn openapi_documents_if_match() {
    let routes = phurax::web::routes();
    let update = routes
        .iter()
        .find(|r| r.path == "/c/doc" && r.method == "PUT")
        .unwrap();
    assert!(update.if_match);
    let get = routes
        .iter()
        .find(|r| r.path == "/c/doc" && r.method == "GET")
        .unwrap();
    assert!(!get.if_match);
    #[cfg(feature = "openapi")]
    {
        let config = Config::from_toml_str("", Profile::Test).unwrap();
        let doc = phurax::openapi::build_document(&config, &routes).unwrap();
        let op = &doc["paths"]["/c/doc"]["put"];
        assert_eq!(op["parameters"][0]["name"], "If-Match", "{op}");
        assert_eq!(op["parameters"][0]["in"], "header");
        assert!(op["responses"]["412"].is_object(), "{op}");
        assert!(op["responses"]["428"].is_object(), "{op}");
        assert!(doc["paths"]["/c/doc"]["get"]["responses"]["412"].is_null());
    }
}
