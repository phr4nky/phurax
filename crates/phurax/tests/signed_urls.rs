//! Signed URLs: a valid link opens its `#[signed_url]` endpoint and nothing
//! else; altered, expired, foreign and over-long links are refused with the
//! same `403`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use phurax::prelude::*;
use phurax::signed_urls::SignedUrlsExtension;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::{Config, Profile, SignedUrlGrant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const K1: [u8; 32] = [1; 32];
const K2: [u8; 32] = [2; 32];
const MAX_TTL: u64 = 3600;

#[service]
struct Files;

#[controller("/files")]
impl Files {
    #[get("/{id}")]
    #[signed_url]
    async fn download(
        &self,
        id: u32,
        grant: SignedUrlGrant,
        principal: Option<Principal>,
    ) -> Result<String> {
        let who = principal.map_or_else(|| "anyone".to_string(), |p| p.subject);
        Ok(format!("file {id} for {who} by {}", grant.key_id))
    }

    #[get("/{id}/meta")]
    #[signed_url]
    #[audited]
    async fn meta(&self, id: u32) -> Result<String> {
        Ok(format!("meta {id}"))
    }

    #[get("/{id}/public")]
    #[permit_all]
    async fn public(&self, id: u32) -> Result<String> {
        Ok(format!("public {id}"))
    }

    #[get("/{id}/mine")]
    #[authenticated]
    async fn mine(&self, id: u32, principal: Principal) -> Result<String> {
        Ok(format!("{id} of {}", principal.subject))
    }
}

async fn start() -> TestApp {
    let toml = format!(
        "[signed_urls]\ncurrent = \"k2\"\nmax_ttl_secs = {MAX_TTL}\n\
         [signed_urls.keys]\nk1 = \"{}\"\nk2 = \"{}\"\n",
        B64.encode(K1),
        B64.encode(K2)
    );
    TestApp::start_with(
        Phurax::builder_bare()
            .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
            .extension(TestIdentity)
            .extension(SignedUrlsExtension),
    )
    .await
}

fn links(app: &TestApp) -> SignedUrls {
    app.container()
        .try_get::<SignedUrls>()
        .unwrap()
        .as_ref()
        .clone()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A link made outside the framework, by the documented format: to forge
/// expired, over-long and foreign links.
fn forge(key: &[u8], kid: &str, path: &str, exp: u64) -> String {
    let msg = format!("phurax-signed-url-v1\n{path}\nexp={exp}&kid={kid}");
    let sig =
        B64.encode(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg.as_bytes()).as_ref());
    format!("{path}?exp={exp}&kid={kid}&sig={sig}")
}

/// Sends the request target byte for byte (an HTTP client would normalize
/// `..`, `%2e` or `//`). Returns status and body.
async fn raw(app: &TestApp, method: &str, target: &str, extra: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(app.addr()).await.unwrap();
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\nContent-Length: 0\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let body = out
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

async fn get(app: &TestApp, target: &str) -> u16 {
    raw(app, "GET", target, "").await.0
}

#[phurax::test]
async fn a_valid_link_opens_its_endpoint() {
    let app = start().await;
    let link = links(&app)
        .sign("/files/7", Duration::from_secs(60))
        .unwrap();
    assert!(link.contains("kid=k2"), "{link}");
    let (status, body) = raw(&app, "GET", &link, "").await;
    assert_eq!((status, body.as_str()), (200, "file 7 for anyone by k2"));
    assert_eq!(raw(&app, "HEAD", &link, "").await.0, 200);
    // Through a real client too, and the response is kept out of shared caches.
    let res = reqwest::get(app.url(&link)).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["cache-control"], "private");

    // A link for a subject: the endpoint sees it as the principal.
    let link = links(&app)
        .sign_for("bob@example.com", "/files/8", Duration::from_secs(60))
        .unwrap();
    let (status, body) = raw(&app, "GET", &link, "").await;
    assert_eq!(
        (status, body.as_str()),
        (200, "file 8 for bob@example.com by k2")
    );
    // A logged-in caller does not change whom the link is for.
    let (status, body) = raw(
        &app,
        "GET",
        &link,
        &format!("{TEST_USER_HEADER}: eve;admin\r\n"),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (200, "file 8 for bob@example.com by k2")
    );
    // And a link without a subject drops the caller's identity.
    let link = links(&app)
        .sign("/files/9", Duration::from_secs(60))
        .unwrap();
    let (status, body) = raw(
        &app,
        "GET",
        &link,
        &format!("{TEST_USER_HEADER}: eve;admin\r\n"),
    )
    .await;
    assert_eq!((status, body.as_str()), (200, "file 9 for anyone by k2"));
}

#[phurax::test]
async fn without_a_valid_link_the_endpoint_is_closed() {
    let app = start().await;
    // No link, and a logged-in administrator: both refused.
    assert_eq!(get(&app, "/files/7").await, 403);
    let (status, body) = raw(
        &app,
        "GET",
        "/files/7",
        &format!("{TEST_USER_HEADER}: alice;admin\r\n"),
    )
    .await;
    assert_eq!(status, 403);
    // The answer says nothing about why.
    assert!(
        body.contains("the link is invalid or has expired"),
        "{body}"
    );
}

#[phurax::test]
async fn altered_links_are_refused() {
    let app = start().await;
    let s = links(&app);
    let link = s.sign("/files/7?v=a&w=b", Duration::from_secs(60)).unwrap();
    assert_eq!(get(&app, &link).await, 200);
    let refused = [
        // Tampered path and query value.
        link.replace("/files/7", "/files/8"),
        link.replace("v=a", "v=x"),
        // Added and removed parameters.
        format!("{link}&admin=1"),
        link.replace("v=a&", ""),
        // Duplicate parameter: the handler might read the second one.
        format!("{link}&v=x"),
        // The same name spelled differently.
        link.replace("v=a", "%76=a"),
        // Another expiry, key id or signature.
        link.replace("exp=", "exp=9"),
        link.replace("kid=k2", "kid=k1"),
        link.replace("kid=k2", "kid=k9"),
        link.replace("&sig=", "&sig=AAAA"),
        link.split("&sig=").next().unwrap().to_string(),
        // Replayed on another endpoint (same id).
        link.replace("/files/7", "/files/7/meta"),
        // Case and encoding tricks on the path.
        link.replace("/files/7", "/FILES/7"),
        link.replace("/files/7", "/files/%37"),
        link.replace("/files/7", "/files//7"),
        link.replace("/files/7", "/files/x/../7"),
        link.replace("/files/7", "/files/%2e%2e/files/7"),
        link.replace("/files/7", "/files%2F7"),
    ];
    for target in refused {
        let (status, body) = raw(&app, "GET", &target, "").await;
        assert!(status == 403 || status == 404, "{target}: {status}");
        assert!(!body.contains("file 7"), "{target}: {body}");
    }
    // A signed GET link never allows another method.
    assert_ne!(raw(&app, "POST", &link, "").await.0, 200);
    assert_ne!(raw(&app, "DELETE", &link, "").await.0, 200);
}

#[phurax::test]
async fn expiry_lifetime_and_keys() {
    let app = start().await;
    let now = now();
    // The test's own links are accepted (same format)...
    assert_eq!(
        get(&app, &forge(&K2, "k2", "/files/1", now + 60)).await,
        200
    );
    // ...and refused once expired.
    assert_eq!(get(&app, &forge(&K2, "k2", "/files/1", now - 1)).await, 403);
    assert_eq!(get(&app, &forge(&K2, "k2", "/files/1", now)).await, 403);
    // An expiry further out than max_ttl_secs, even correctly signed.
    assert_eq!(
        get(&app, &forge(&K2, "k2", "/files/1", now + MAX_TTL + 120)).await,
        403
    );
    // Rotation: links of the old key k1 still work while it is configured.
    assert_eq!(
        get(&app, &forge(&K1, "k1", "/files/1", now + 60)).await,
        200
    );
    // A key id with another key's signature, or an unknown key.
    assert_eq!(
        get(&app, &forge(&K1, "k2", "/files/1", now + 60)).await,
        403
    );
    assert_eq!(
        get(&app, &forge(&[3; 32], "k3", "/files/1", now + 60)).await,
        403
    );
    // Signing for longer than allowed fails in the application.
    assert!(
        links(&app)
            .sign("/files/1", Duration::from_secs(MAX_TTL + 1))
            .is_err()
    );
}

#[phurax::test]
async fn links_open_nothing_else() {
    let app = start().await;
    let link = links(&app)
        .sign_for("bob", "/files/7/mine", Duration::from_secs(60))
        .unwrap();
    // The subject of a link is not a login for other endpoints.
    assert_eq!(get(&app, &link).await, 401);
    // Public endpoints stay public with or without a signature.
    assert_eq!(get(&app, "/files/7/public").await, 200);
}

#[phurax::test]
async fn production_needs_a_key() {
    let err = Phurax::builder_bare()
        .config(Config::from_toml_str("", Profile::Prod).unwrap())
        .extension(SignedUrlsExtension)
        .build()
        .await
        .err()
        .expect("no key in prod")
        .to_string();
    assert!(err.contains("PHURAX_SIGNED_URLS__KEYS__K1"), "{err}");
}

/// A WebSocket opened through a signed link without a subject closes when
/// the link expires, although the client keeps it busy.
#[cfg(feature = "websockets")]
mod websockets {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use phurax::ws::{Message, Response, WsUpgrade};

    #[service]
    struct Feeds;

    #[controller("/feeds")]
    impl Feeds {
        #[get("/live")]
        #[signed_url]
        async fn live(&self, ws: WsUpgrade) -> Response {
            ws.on_upgrade(|mut socket| async move {
                while let Some(Ok(msg)) = socket.recv().await {
                    if let Message::Text(t) = msg
                        && socket.send(Message::text(t.as_str())).await.is_err()
                    {
                        break;
                    }
                }
            })
        }
    }

    #[phurax::test]
    async fn a_websocket_closes_when_its_signed_link_expires() {
        let app = start().await;
        let link = links(&app)
            .sign("/feeds/live", Duration::from_secs(2))
            .unwrap();
        let url = format!("{}{link}", app.url("")).replacen("http://", "ws://", 1);
        let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        ws.send(tokio_tungstenite::tungstenite::Message::text("hi"))
            .await
            .unwrap();
        assert!(matches!(ws.next().await, Some(Ok(m)) if m.to_text().unwrap() == "hi"));
        let started = std::time::Instant::now();
        let closed = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if ws
                    .send(tokio_tungstenite::tungstenite::Message::text("ping"))
                    .await
                    .is_err()
                {
                    return;
                }
                match tokio::time::timeout(Duration::from_millis(300), ws.next()).await {
                    Ok(None | Some(Err(_))) => return,
                    Ok(Some(Ok(m))) if m.is_close() => return,
                    _ => {}
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "the socket outlived its signed link");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
