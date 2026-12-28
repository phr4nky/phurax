//! CORS (Fetch standard, 3.2): which other sites' scripts may read
//! responses, by `[http.cors]`.
//!
//! An origin that is not allowed gets no CORS header at all, so the browser
//! keeps the response from the site's script.

use std::sync::Arc;

use phurax_http::BoxFuture;
use phurax_http::extract::Request;
use phurax_http::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use phurax_http::middleware::{Layer, Next};
use phurax_http::response::{IntoResponse, Response};

/// Middleware that answers preflight requests and marks responses.
#[derive(Clone, Debug)]
pub(crate) struct Cors(Arc<Rules>);

#[derive(Debug)]
pub(crate) struct Rules {
    /// `None`: every origin, never with credentials.
    pub origins: Option<Vec<HeaderValue>>,
    pub credentials: bool,
    pub methods: Vec<Method>,
    pub headers: Vec<HeaderName>,
    pub exposed: Vec<HeaderName>,
    pub max_age_secs: u64,
}

/// `a,b`; `None` for an empty list.
fn list<T: AsRef<str>>(values: &[T]) -> Option<HeaderValue> {
    let names: Vec<&str> = values.iter().map(AsRef::as_ref).collect();
    let list = HeaderValue::from_str(&names.join(",")).ok()?;
    (!list.is_empty()).then_some(list)
}

impl Rules {
    /// The value of `Access-Control-Allow-Origin`, if the origin is allowed.
    fn allowed(&self, origin: Option<&HeaderValue>) -> Option<HeaderValue> {
        match &self.origins {
            None => Some(HeaderValue::from_static("*")),
            Some(list) => origin.filter(|o| list.contains(o)).cloned(),
        }
    }

    fn mark(&self, origin: HeaderValue, headers: &mut HeaderMap) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        // `*` with credentials is refused at startup; never send both.
        if self.credentials && self.origins.is_some() {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
    }

    fn preflight(&self, origin: Option<HeaderValue>) -> Response {
        let mut res = StatusCode::OK.into_response();
        let headers = res.headers_mut();
        if let Some(origin) = origin {
            self.mark(origin, headers);
            if let Some(methods) = list(&self.methods) {
                headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, methods);
            }
            if let Some(names) = list(&self.headers) {
                headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, names);
            }
            headers.insert(header::ACCESS_CONTROL_MAX_AGE, self.max_age_secs.into());
        }
        res
    }
}

impl Cors {
    pub(crate) fn new(rules: Rules) -> Self {
        Self(Arc::new(rules))
    }
}

/// Caches must not answer one origin with the response for another.
const VARY: HeaderValue = HeaderValue::from_static("origin");

impl Layer for Cors {
    fn call(&self, req: Request, next: Next) -> BoxFuture<Response> {
        let rules = self.0.clone();
        let origin = rules.allowed(req.headers().get(header::ORIGIN));
        // Only a real preflight: another OPTIONS is a request like any other.
        let preflight = *req.method() == Method::OPTIONS
            && req.headers().contains_key(header::ORIGIN)
            && (req.headers()).contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
        Box::pin(async move {
            let mut res = if preflight {
                rules.preflight(origin)
            } else {
                let mut res = next.run(req).await;
                if let Some(origin) = origin {
                    rules.mark(origin, res.headers_mut());
                    if let Some(names) = list(&rules.exposed) {
                        res.headers_mut()
                            .insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, names);
                    }
                }
                res
            };
            res.headers_mut().append(header::VARY, VARY);
            res
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_http::body::Body;
    use phurax_http::{Router, routing::get};

    fn rules(origins: Option<&[&'static str]>, credentials: bool) -> Rules {
        Rules {
            origins: origins.map(|o| o.iter().map(|o| HeaderValue::from_static(o)).collect()),
            credentials,
            methods: vec![Method::GET, Method::POST],
            headers: vec![header::CONTENT_TYPE],
            exposed: vec![header::ETAG],
            max_age_secs: 60,
        }
    }

    async fn send(rules: Rules, method: &str, headers: &[(&str, &str)]) -> Response {
        let app: Router = Router::new()
            .route("/", get(|| async { "secret" }))
            .layer(Cors::new(rules));
        let mut req = Request::builder().method(method).uri("/");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
    }

    fn cors_headers(res: &Response) -> Vec<String> {
        let mut found: Vec<String> = (res.headers().iter())
            .filter(|(n, _)| n.as_str().starts_with("access-control-"))
            .map(|(n, v)| format!("{}={}", &n.as_str()[15..], v.to_str().unwrap()))
            .collect();
        found.sort();
        found
    }

    const SHOP: &str = "https://shop.example";
    const PREFLIGHT: (&str, &str) = ("access-control-request-method", "POST");

    #[tokio::test]
    async fn allowed_origins_may_read() {
        let res = send(rules(Some(&[SHOP]), true), "GET", &[("origin", SHOP)]).await;
        assert_eq!(
            cors_headers(&res),
            [
                "allow-credentials=true",
                "allow-origin=https://shop.example",
                "expose-headers=etag"
            ]
        );
        assert!(res.headers()["vary"].to_str().unwrap().contains("origin"));
        let asked = [("origin", SHOP), PREFLIGHT];
        let res = send(rules(Some(&[SHOP]), true), "OPTIONS", &asked).await;
        assert_eq!(res.status(), 200);
        assert_eq!(
            cors_headers(&res),
            [
                "allow-credentials=true",
                "allow-headers=content-type",
                "allow-methods=GET,POST",
                "allow-origin=https://shop.example",
                "max-age=60"
            ]
        );
    }

    #[tokio::test]
    async fn other_origins_get_nothing() {
        for origin in [
            "https://evil.example",
            "https://shop.example.evil.example",
            "https://evil-shop.example",
            "http://shop.example",
            "https://shop.example:8443",
            "https://shop.example/",
            "HTTPS://SHOP.EXAMPLE",
            "null",
            "*",
            "",
        ] {
            for (method, more) in [("GET", None), ("OPTIONS", Some(PREFLIGHT))] {
                let headers: Vec<_> = [("origin", origin)].into_iter().chain(more).collect();
                let res = send(rules(Some(&[SHOP]), true), method, &headers).await;
                assert_eq!(cors_headers(&res), [""; 0], "{method} {origin}");
                assert!(res.headers().contains_key("vary"));
            }
        }
        let res = send(rules(Some(&[SHOP]), true), "GET", &[]).await;
        assert_eq!(cors_headers(&res), [""; 0]);
    }

    #[tokio::test]
    async fn any_origin_never_with_credentials() {
        let res = send(rules(None, true), "GET", &[("origin", "https://a.example")]).await;
        assert_eq!(
            cors_headers(&res),
            ["allow-origin=*", "expose-headers=etag"]
        );
    }

    #[tokio::test]
    async fn other_options_requests_reach_the_routes() {
        let res = send(rules(Some(&[SHOP]), false), "OPTIONS", &[("origin", SHOP)]).await;
        assert_eq!(res.status(), 405);
    }
}
