//! Token exchange (RFC 8693) against a token endpoint: calls as the user,
//! with a token per user, and the caller's own token never passed on.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use phurax_client::{ClientConfig, RestClient, TokenExchangeConfig, UpstreamRejected};
use phurax_core::{AccessToken, Principal, Profile};
use phurax_http::Router;
use phurax_http::http::{HeaderMap, StatusCode};
use phurax_http::routing::{get, post};

/// base64("orders:s3cret").
const BASIC: &str = "Basic b3JkZXJzOnMzY3JldA==";

#[derive(Default)]
struct Seen {
    /// Bodies sent to the token endpoint.
    token_requests: Vec<String>,
    /// Authorization headers the service received.
    service: Vec<String>,
}

fn form(body: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

fn field(body: &str, name: &str) -> Option<String> {
    form(body)
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

/// A token endpoint and the service behind it.
async fn servers(seen: Arc<Mutex<Seen>>) -> SocketAddr {
    let at_token = seen.clone();
    let at_service = seen.clone();
    let at_rotated = seen.clone();
    let router = Router::new()
        .route(
            "/token",
            post(move |headers: HeaderMap, body: String| {
                let seen = at_token.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if auth != BASIC {
                        return (StatusCode::UNAUTHORIZED, r#"{"error":"invalid_client"}"#.into());
                    }
                    let n = {
                        let mut seen = seen.lock().unwrap();
                        seen.token_requests.push(body.clone());
                        seen.token_requests.len()
                    };
                    let grant = field(&body, "grant_type").unwrap_or_default();
                    if grant == "client_credentials" {
                        return (
                            StatusCode::OK,
                            r#"{"access_token":"app-token","token_type":"Bearer","expires_in":3600}"#
                                .into(),
                        );
                    }
                    assert_eq!(grant, "urn:ietf:params:oauth:grant-type:token-exchange");
                    assert_eq!(
                        field(&body, "subject_token_type").as_deref(),
                        Some("urn:ietf:params:oauth:token-type:access_token")
                    );
                    let user = match field(&body, "subject_token").as_deref() {
                        Some("alice-token") => "alice",
                        Some("bob-token") => "bob",
                        // The description echoes the token, as some
                        // providers do: it must not reach the caller.
                        Some(other) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                format!(
                                    r#"{{"error":"invalid_grant","error_description":"bad token {other}"}}"#
                                ),
                            );
                        }
                        None => return (StatusCode::BAD_REQUEST, r#"{"error":"invalid_request"}"#.into()),
                    };
                    (
                        StatusCode::OK,
                        format!(
                            r#"{{"access_token":"{user}-for-inventory-{n}","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":300}}"#
                        ),
                    )
                }
            }),
        )
        .route(
            "/v1/whoami",
            get(move |headers: HeaderMap| {
                let seen = at_service.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    seen.lock().unwrap().service.push(auth.clone());
                    auth
                }
            }),
        )
        .route(
            // Refuses the first token of each user, as after a revocation.
            "/v1/rotated",
            get(move |headers: HeaderMap| {
                let seen = at_rotated.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    seen.lock().unwrap().service.push(auth.clone());
                    let first = seen.lock().unwrap().service.len() == 1;
                    if first {
                        (StatusCode::UNAUTHORIZED, String::new())
                    } else {
                        (StatusCode::OK, auth)
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    addr
}

fn exchange(addr: SocketAddr, actor: bool) -> TokenExchangeConfig {
    TokenExchangeConfig {
        token_url: format!("http://127.0.0.1:{}/token", addr.port()),
        client_id: "orders".into(),
        client_secret: "s3cret".into(),
        audience: Some("inventory".into()),
        scope: Some("stock:read".into()),
        actor,
        ..Default::default()
    }
}

fn client(addr: SocketAddr, exchange: Option<TokenExchangeConfig>) -> RestClient {
    let cfg = ClientConfig {
        base_url: Some(format!("http://127.0.0.1:{}/v1", addr.port())),
        allowed_hosts: Some(vec!["localhost".into()]),
        allow_private_networks: Some(true),
        token_exchange: exchange,
        ..Default::default()
    };
    RestClient::new("inventory", &cfg, Profile::Test).unwrap()
}

fn user(name: &str) -> Principal {
    let mut p = Principal::new(name, ["user"]);
    p.access_token = Some(AccessToken::new(format!("{name}-token")));
    p
}

#[tokio::test]
async fn calls_as_each_user_with_their_own_token() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let addr = servers(seen.clone()).await;
    let inventory = client(addr, Some(exchange(addr, true)));
    let whoami = async |p: &Principal| {
        inventory
            .get("/whoami")
            .on_behalf_of(p)
            .send()
            .await
            .unwrap()
            .text()
    };

    // The actor token first (client credentials), then the exchange.
    assert_eq!(whoami(&user("alice")).await, "Bearer alice-for-inventory-2");
    // Cached per user.
    assert_eq!(whoami(&user("alice")).await, "Bearer alice-for-inventory-2");
    // Another user never gets alice's token.
    assert_eq!(whoami(&user("bob")).await, "Bearer bob-for-inventory-3");

    let seen = seen.lock().unwrap();
    assert_eq!(seen.token_requests.len(), 3, "{:?}", seen.token_requests);
    let alice = &seen.token_requests[1];
    assert_eq!(
        field(alice, "subject_token").as_deref(),
        Some("alice-token")
    );
    assert_eq!(field(alice, "audience").as_deref(), Some("inventory"));
    assert_eq!(field(alice, "scope").as_deref(), Some("stock:read"));
    assert_eq!(
        field(alice, "requested_token_type").as_deref(),
        Some("urn:ietf:params:oauth:token-type:access_token")
    );
    // The application is the actor.
    assert_eq!(field(alice, "actor_token").as_deref(), Some("app-token"));
    // The client credentials token was asked for without the exchange's
    // audience and scope.
    let app = &seen.token_requests[0];
    assert_eq!(
        field(app, "grant_type").as_deref(),
        Some("client_credentials")
    );
    assert_eq!(field(app, "audience"), None);
    // The users' own tokens never reached the service.
    assert!(
        seen.service.iter().all(|a| !a.contains("-token")),
        "{:?}",
        seen.service
    );
}

#[tokio::test]
async fn a_refused_token_is_exchanged_again() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let addr = servers(seen.clone()).await;
    let inventory = client(addr, Some(exchange(addr, false)));
    let res = inventory
        .get("/rotated")
        .on_behalf_of(&user("alice"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.text(), "Bearer alice-for-inventory-2");
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.service,
        [
            "Bearer alice-for-inventory-1",
            "Bearer alice-for-inventory-2"
        ]
    );
    // Without `actor`, no actor token.
    assert!(
        seen.token_requests
            .iter()
            .all(|b| field(b, "actor_token").is_none())
    );
}

#[tokio::test]
async fn the_callers_token_is_never_passed_on() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let addr = servers(seen.clone()).await;

    // A client without token_exchange refuses instead of forwarding the
    // caller's token.
    let plain = client(addr, None);
    let err = plain
        .get("/whoami")
        .on_behalf_of(&user("alice"))
        .send()
        .await
        .unwrap_err();
    assert!(err.to_string().contains("token_exchange"), "{err}");

    let inventory = client(addr, Some(exchange(addr, false)));
    // Not to another origin, even an allowed one.
    let err = inventory
        .get(&format!("http://localhost:{}/v1/whoami", addr.port()))
        .on_behalf_of(&user("alice"))
        .send()
        .await
        .unwrap_err();
    assert!(err.to_string().contains("own origin"), "{err}");
    // A caller without an access token (API key, test identity) cannot be
    // represented.
    let err = inventory
        .get("/whoami")
        .on_behalf_of(&Principal::new("svc", ["user"]))
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
    // An exchange-only client does not call anonymously by mistake.
    let err = inventory.get("/whoami").send().await.unwrap_err();
    assert!(err.to_string().contains("on_behalf_of"), "{err}");

    // A refused exchange: the OAuth2 error code in the log message, never
    // the token the endpoint echoed (status: see below).
    let mut mallory = Principal::new("mallory", ["user"]);
    mallory.access_token = Some(AccessToken::new("mallory-secret-token"));
    let err = inventory
        .get("/whoami")
        .on_behalf_of(&mallory)
        .send()
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("invalid_grant"), "{msg}");
    assert!(!msg.contains("mallory-secret"), "{msg}");

    // The service saw no request at all.
    assert!(seen.lock().unwrap().service.is_empty());
    // Debug output hides the token and the secret.
    assert!(!format!("{:?}", user("alice")).contains("alice-token"));
    assert!(!format!("{:?}", exchange(addr, true)).contains("s3cret"));
}

/// F-016 sibling: the token endpoint refusing the caller's own token
/// (`400 invalid_grant`) is caused by the caller: a `500` marked
/// `UpstreamRejected`, so `#[retry]` does not repeat it and a shared
/// `#[circuit_breaker]` does not count it. A refusal of the application's
/// own client credentials (`invalid_client`) is the service's fault for
/// every caller and stays `503`.
#[tokio::test]
async fn a_refused_callers_token_is_the_callers_fault() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let addr = servers(seen.clone()).await;
    let inventory = client(addr, Some(exchange(addr, false)));
    let mut mallory = Principal::new("mallory", ["user"]);
    mallory.access_token = Some(AccessToken::new("mallory-secret-token"));
    let err = inventory
        .get("/whoami")
        .on_behalf_of(&mallory)
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR, "{err}");
    let phurax_core::Error::Internal(inner) = &err else {
        panic!("{err:?}")
    };
    let rejected = inner.downcast_ref::<UpstreamRejected>().expect("marked");
    assert_eq!(rejected.status().as_u16(), 400);
    assert!(rejected.is_rejection());
    assert!(!err.to_string().contains("mallory-secret"), "{err}");

    // The application's own credentials refused: every caller fails alike.
    for actor in [false, true] {
        let mut wrong = exchange(addr, actor);
        wrong.client_secret = "wrong".into();
        let err = client(addr, Some(wrong))
            .get("/whoami")
            .on_behalf_of(&user("alice"))
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE, "{err}");
        assert!(err.to_string().contains("invalid_client"), "{err}");
    }
    assert!(seen.lock().unwrap().service.is_empty());
}

#[test]
fn token_exchange_configuration_is_checked() {
    let cfg = ClientConfig {
        token_exchange: Some(TokenExchangeConfig {
            token_url: "https://sso.example.com/token".into(),
            client_id: "orders".into(),
            client_secret: "x".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let err = RestClient::new("inventory", &cfg, Profile::Test)
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("token_exchange needs base_url"),
        "{err}"
    );

    let missing = ClientConfig {
        base_url: Some("https://inventory.example.com".into()),
        token_exchange: Some(TokenExchangeConfig {
            token_url: "https://sso.example.com/token".into(),
            client_id: "orders".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let err = RestClient::new("inventory", &missing, Profile::Test)
        .err()
        .unwrap();
    assert!(
        err.to_string()
            .contains("token_exchange.client_secret is missing"),
        "{err}"
    );

    let config = phurax_core::Config::from_toml_str(
        "[rest_client.token_exchange]\ntoken_url = \"https://sso.example.com/token\"",
        Profile::Test,
    )
    .unwrap();
    let err = phurax_client::clients_from_config(&config).err().unwrap();
    assert!(
        err.to_string()
            .contains("token_exchange under [rest_clients"),
        "{err}"
    );
}
