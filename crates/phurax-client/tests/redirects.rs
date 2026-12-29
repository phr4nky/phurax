//! Redirects to another origin never carry what the caller meant for the
//! first one: custom headers, the client's token or a request body.

use std::sync::{Arc, Mutex};

use phurax_client::{ClientConfig, RestClient};
use phurax_core::Profile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A server that answers `/to/<status>/<url>` with that redirect and
/// anything else with `200 landed`, recording every request it sees
/// (head and body).
async fn server() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let record = record.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut read = 0;
                let head_end = loop {
                    if let Some(i) = buf[..read].windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match tcp.read(&mut buf[read..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read += n,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while read < head_end + length {
                    match tcp.read(&mut buf[read..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => read += n,
                    }
                }
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                let target = request
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                record.lock().unwrap().push(request);
                let answer = match target.split_once("/to/").map(|(_, rest)| rest) {
                    Some(rest) => {
                        let (status, location) = rest.split_once('/').unwrap();
                        format!(
                            "HTTP/1.1 {status} Redirect\r\nlocation: {location}\r\n\
                             content-length: 0\r\nconnection: close\r\n\r\n"
                        )
                    }
                    None => {
                        "HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\nlanded"
                            .to_string()
                    }
                };
                let _ = tcp.write_all(answer.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), seen)
}

/// The default client (no base_url, no allowed_hosts): it may reach any
/// host, so a redirect to another origin is checked only for what it
/// carries. Loopback is allowed for the test servers.
fn default_client() -> RestClient {
    let cfg = ClientConfig {
        allow_private_networks: Some(true),
        ..Default::default()
    };
    RestClient::new("default", &cfg, Profile::Test).unwrap()
}

/// F-002 / K02: a credential header set with `.header()` is not resent to
/// the host a redirect names.
#[tokio::test]
async fn a_custom_header_does_not_follow_a_redirect_to_another_origin() {
    let (first, _) = server().await;
    let (other, seen) = server().await;
    let client = default_client();
    for status in [302, 307] {
        let err = client
            .get(&format!("{first}/to/{status}/{other}/marker"))
            .header("x-api-key", "secret-for-first")
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status().as_u16(), 400, "{status}: {err}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "{:?}",
        seen.lock().unwrap()
    );
}

/// F-002 / K02: a body sent with 307/308 is not resent to another origin.
#[tokio::test]
async fn a_body_does_not_follow_a_redirect_to_another_origin() {
    let (first, _) = server().await;
    let (other, seen) = server().await;
    let client = default_client();
    for status in [307, 308] {
        let err = client
            .post(&format!("{first}/to/{status}/{other}/marker"))
            .json(&serde_json::json!({ "audit": "for-first-only" }))
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status().as_u16(), 400, "{status}: {err}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "{:?}",
        seen.lock().unwrap()
    );
}

/// Plain requests still follow redirects to other origins, and requests
/// with headers follow redirects inside their own origin, headers kept.
#[tokio::test]
async fn harmless_redirects_are_still_followed() {
    let (first, first_seen) = server().await;
    let (other, other_seen) = server().await;
    let client = default_client();
    let res = client
        .get(&format!("{first}/to/302/{other}/plain"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(res.text(), "landed");
    assert_eq!(other_seen.lock().unwrap().len(), 1);

    let res = client
        .post(&format!("{first}/to/307/{first}/same"))
        .header("x-api-key", "secret-for-first")
        .json(&serde_json::json!({ "a": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.text(), "landed");
    let seen = first_seen.lock().unwrap();
    let landed = seen.last().unwrap();
    assert!(landed.starts_with("POST /same "), "{landed}");
    assert!(landed.contains("x-api-key: secret-for-first"), "{landed}");
    assert!(landed.ends_with("{\"a\":1}"), "{landed}");
}

/// The same holds for a named client whose allowed_hosts lists another
/// host: the redirect may go there, the caller's header may not.
#[tokio::test]
async fn allowed_hosts_do_not_receive_the_callers_headers() {
    let (first, _) = server().await;
    let (other, seen) = server().await;
    let other = other.replace("127.0.0.1", "localhost");
    let cfg = ClientConfig {
        base_url: Some(format!("{first}/api")),
        allowed_hosts: Some(vec!["localhost".into()]),
        allow_private_networks: Some(true),
        ..Default::default()
    };
    let client = RestClient::new("partner", &cfg, Profile::Test).unwrap();
    let err = client
        .get(&format!("/to/307/{other}/marker"))
        .header("x-session", "for-first")
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 400, "{err}");
    assert!(seen.lock().unwrap().is_empty());
    let res = client
        .get(&format!("/to/307/{other}/plain"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.text(), "landed");
}

/// F-001: only the origin of base_url (scheme, host and port) skips the
/// address check. The same host on another port, reached with an absolute
/// URL that allowed_hosts lets through, is checked like any other host.
#[tokio::test]
async fn the_base_host_is_trusted_on_its_own_origin_only() {
    let (base, base_seen) = server().await;
    let (other, other_seen) = server().await;
    for (base, other, host) in [
        (base.clone(), other.clone(), "127.0.0.1"),
        (
            base.replace("127.0.0.1", "localhost"),
            other.replace("127.0.0.1", "localhost"),
            "localhost",
        ),
    ] {
        let cfg = ClientConfig {
            base_url: Some(format!("{base}/api")),
            allowed_hosts: Some(vec![host.into()]),
            ..Default::default()
        };
        let client = RestClient::new("internal", &cfg, Profile::Test).unwrap();
        // The base origin itself stays reachable.
        assert_eq!(client.get("/x").send().await.unwrap().text(), "landed");
        // Another port of the same host is not.
        let err = client
            .get(&format!("{other}/admin"))
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status().as_u16(), 400, "{host}: {err}");
        assert!(err.to_string().contains("loopback"), "{host}: {err}");
        // Nor by a redirect from the base origin.
        let err = client
            .get(&format!("/to/302/{other}/admin"))
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status().as_u16(), 400, "{host}: {err}");
    }
    assert!(
        other_seen.lock().unwrap().is_empty(),
        "{:?}",
        other_seen.lock().unwrap()
    );
    assert_eq!(base_seen.lock().unwrap().len(), 4);
}
