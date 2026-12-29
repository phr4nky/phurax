//! File uploads: streamed to disk, limited while reading, types checked by
//! their bytes, client paths never used.

use phurax::prelude::*;
use phurax::testing::TestApp;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n-some-pixels-";

/// A directory per test (they run in parallel).
fn dir(bucket: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("phurax-uploads-{}-{bucket}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[service]
struct Files;

#[controller("/files")]
impl Files {
    /// Stores every file, returns what was stored.
    #[post("/in/{bucket}")]
    #[permit_all]
    async fn upload(&self, bucket: String, mut uploads: Uploads) -> Result<Vec<Saved>> {
        if !bucket.chars().all(|c| c.is_ascii_lowercase()) {
            return Err(Error::bad_request("bucket"));
        }
        let mut saved = Vec::new();
        while let Some(part) = uploads.next().await? {
            if part.is_file() {
                saved.push(part.save(dir(&bucket)).await?);
            }
        }
        Ok(saved)
    }

    /// Only images; returns the text field `note` and the image sizes.
    #[post("/avatar")]
    #[permit_all]
    async fn avatar(&self, uploads: Uploads) -> Result<String> {
        let mut uploads = uploads.accept(["image/png", "image/jpeg"]);
        let mut out = Vec::new();
        while let Some(mut part) = uploads.next().await? {
            if part.is_file() {
                out.push(format!(
                    "{}:{}",
                    part.content_type(),
                    part.bytes().await?.len()
                ));
            } else {
                let name = part.name().to_string();
                out.push(format!("{name}={}", part.text().await?));
            }
        }
        Ok(out.join(","))
    }

    /// Not an upload endpoint: JSON keeps http.max_body_bytes.
    #[post("/json")]
    #[permit_all]
    async fn json(&self, body: Json<serde_json::Value>) -> Result<String> {
        Ok(body.to_string().len().to_string())
    }

    /// `#[idempotent]` reads the body before the handler: it must not read
    /// the upload limit's worth because a client claimed to upload.
    #[post("/idempotent")]
    #[permit_all]
    #[idempotent]
    async fn idempotent(&self, body: Json<serde_json::Value>) -> Result<String> {
        Ok(body.to_string().len().to_string())
    }
}

/// A part: field, file name, content type, bytes.
type Part<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a [u8]);

/// A multipart body.
fn multipart(parts: &[Part<'_>]) -> (String, Vec<u8>) {
    let boundary = "XphuraxBoundary7";
    let mut body = Vec::new();
    for (name, file, ty, bytes) in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        let mut disposition = format!("Content-Disposition: form-data; name=\"{name}\"");
        if let Some(f) = file {
            disposition.push_str(&format!("; filename=\"{f}\""));
        }
        body.extend_from_slice(format!("{disposition}\r\n").as_bytes());
        if let Some(t) = ty {
            body.extend_from_slice(format!("Content-Type: {t}\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

async fn post(app: &TestApp, path: &str, parts: &[Part<'_>]) -> (u16, String) {
    let (ty, body) = multipart(parts);
    let res = reqwest::Client::new()
        .post(app.url(path))
        .header("content-type", ty)
        .body(body)
        .send()
        .await
        .unwrap();
    (res.status().as_u16(), res.text().await.unwrap())
}

async fn start() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("http.max_body_bytes", 1024i64)
            .set("http.uploads.max_file_bytes", 4096i64)
            .set("http.uploads.max_request_bytes", 16384i64)
            .set("http.uploads.max_files", 3i64),
    )
    .await
}

#[phurax::test]
async fn files_are_stored_under_random_names() {
    let app = start().await;
    let big_text = vec![b'a'; 3000];
    let (status, body) = post(
        &app,
        "/files/in/stored",
        &[
            ("doc", Some("../../etc/passwd"), Some("image/png"), PNG),
            (
                "notes",
                Some("C:\\temp\\notes.txt"),
                Some("text/plain"),
                &big_text,
            ),
        ],
    )
    .await;
    // Larger than http.max_body_bytes, still accepted: it is an upload.
    assert_eq!(status, 200, "{body}");
    let saved: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(saved.len(), 2);
    assert_eq!(saved[0]["file_name"], "passwd");
    assert_eq!(saved[0]["content_type"], "image/png");
    assert_eq!(saved[0]["bytes"], PNG.len());
    assert_eq!(saved[1]["file_name"], "notes.txt");
    let id = saved[0]["id"].as_str().unwrap();
    assert!(id.chars().all(|c| c.is_ascii_hexdigit()) && id.len() == 32);
    assert_eq!(std::fs::read(dir("stored").join(id)).unwrap(), PNG);
    assert!(
        !body.contains(dir("stored").to_str().unwrap()),
        "no server paths in answers"
    );
    // An octet-stream claim takes the type of the bytes.
    let (status, body) = post(
        &app,
        "/files/in/stored",
        &[("f", Some("x"), Some("application/octet-stream"), PNG)],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("image/png"));
}

#[phurax::test]
async fn types_are_checked_by_their_bytes() {
    let app = start().await;
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
    let html = b"<!DOCTYPE html><html><script>steal()</script>";
    let exe = b"MZ\x90\x00\x03\x00\x00\x00binary";
    for (name, ty, bytes) in [
        // Active content, also when it claims to be an image or text.
        ("a.svg", "image/svg+xml", &svg[..]),
        ("a.png", "image/png", &svg[..]),
        ("a.txt", "text/plain", &html[..]),
        // Markup that does not start the file, or uses other tags.
        (
            "b.txt",
            "text/plain",
            &b"Dear user,\n<img src=x onerror=steal()>"[..],
        ),
        (
            "c.csv",
            "text/csv",
            &b"name\n<Details open ontoggle=steal()>"[..],
        ),
        (
            "d.txt",
            "application/octet-stream",
            &b"hi <a href=javascript:steal()>x</a>"[..],
        ),
        // A claim that does not match the bytes.
        ("a.pdf", "application/pdf", PNG),
        // Not recognised at all.
        ("a.exe", "application/octet-stream", &exe[..]),
        ("a.bin", "application/x-msdownload", &exe[..]),
    ] {
        let (status, body) = post(
            &app,
            "/files/in/types",
            &[("f", Some(name), Some(ty), bytes)],
        )
        .await;
        assert_eq!(status, 415, "{name}: {body}");
    }
    // Narrower per endpoint: a PDF is allowed in general, not as an avatar.
    let (status, _) = post(
        &app,
        "/files/avatar",
        &[("f", Some("a.pdf"), None, b"%PDF-1.7 ...")],
    )
    .await;
    assert_eq!(status, 415);
    let (status, body) = post(
        &app,
        "/files/avatar",
        &[
            ("note", None, None, b"hello"),
            ("f", Some("me.png"), Some("image/png"), PNG),
        ],
    )
    .await;
    assert_eq!((status, body.as_str()), (200, "note=hello,image/png:21"));
    // Nothing was left behind by refused files.
    let left = std::fs::read_dir(dir("types")).unwrap().count();
    let (status, _) = post(
        &app,
        "/files/in/types",
        &[("f", Some("a.svg"), Some("image/svg+xml"), &svg[..])],
    )
    .await;
    assert_eq!(status, 415);
    assert_eq!(std::fs::read_dir(dir("types")).unwrap().count(), left);
}

#[phurax::test]
async fn limits_apply_while_reading() {
    let app = start().await;
    // One file too large: 413, and the partial file is removed.
    let before = std::fs::read_dir(dir("limits")).unwrap().count();
    let mut big = PNG.to_vec();
    big.resize(5000, 0);
    let (status, body) = post(
        &app,
        "/files/in/limits",
        &[("f", Some("big.png"), Some("image/png"), &big)],
    )
    .await;
    assert_eq!(status, 413, "{body}");
    assert_eq!(std::fs::read_dir(dir("limits")).unwrap().count(), before);
    // Too many files.
    let parts: Vec<_> = (0..4)
        .map(|_| ("f", Some("a.png"), Some("image/png"), PNG))
        .collect();
    let (status, body) = post(&app, "/files/in/limits", &parts).await;
    assert_eq!(status, 413, "{body}");
    assert!(body.contains("at most 3 files"), "{body}");
    // The whole request: refused before reading by its length.
    let huge = vec![b'a'; 20000];
    let (status, _) = post(
        &app,
        "/files/in/limits",
        &[("f", Some("a.txt"), Some("text/plain"), &huge)],
    )
    .await;
    assert_eq!(status, 413);
    // Other endpoints keep http.max_body_bytes, even when called as multipart.
    let res = reqwest::Client::new()
        .post(app.url("/files/json"))
        .header("content-type", "application/json")
        .body(format!("\"{}\"", "a".repeat(2000)))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 413);
    // Not multipart: 415. Malformed multipart: 400.
    let res = reqwest::Client::new()
        .post(app.url("/files/in/limits"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 415);
    let res = reqwest::Client::new()
        .post(app.url("/files/in/limits"))
        .header("content-type", "multipart/form-data; boundary=zzz")
        .body("--zzz\r\nnot a part")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 400);
}

#[phurax::test]
async fn a_multipart_claim_does_not_raise_the_limit_of_other_endpoints() {
    let app = start().await;
    // 8 KiB: below the upload limit (16 KiB), above http.max_body_bytes (1 KiB).
    let (ty, body) = multipart(&[("f", Some("a.txt"), Some("text/plain"), &[b'a'; 8000])]);
    for path in ["/files/idempotent", "/files/json"] {
        let res = reqwest::Client::new()
            .post(app.url(path))
            .header("content-type", &ty)
            .header("idempotency-key", "marker-1")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 413, "{path}");
    }
    // The upload endpoint still takes it.
    let (status, body) = post(
        &app,
        "/files/in/claim",
        &[
            ("f", Some("a.txt"), Some("text/plain"), &[b'a'; 4000]),
            ("g", Some("b.txt"), Some("text/plain"), &[b'b'; 4000]),
        ],
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

#[phurax::test]
async fn markup_deep_in_a_text_file_is_refused() {
    let app = start().await;
    // Harmless text first (past the bytes the type is decided on), then
    // markup, split across the network chunks the server reads.
    let mut text = b"line of text\n".repeat(200);
    text.extend_from_slice(b"<script>steal()</script>\n");
    let before = std::fs::read_dir(dir("deep")).unwrap().count();
    let (status, body) = post(
        &app,
        "/files/in/deep",
        &[("f", Some("notes.txt"), Some("text/plain"), &text)],
    )
    .await;
    assert_eq!(status, 415, "{body}");
    assert_eq!(std::fs::read_dir(dir("deep")).unwrap().count(), before);
    // Plain text of the same size is fine.
    let text = b"a < b, c > d, <ada@example.com>\n".repeat(100);
    let (status, body) = post(
        &app,
        "/files/in/deep",
        &[("f", Some("notes.txt"), Some("text/plain"), &text)],
    )
    .await;
    assert_eq!(status, 200, "{body}");
}
