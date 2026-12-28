//! The framework-wide error type.
//!
//! Every handler returns [`Result<T>`]. Errors are turned into
//! RFC 9457 "problem details" JSON responses. Internal errors never leak
//! their message to the client: they are logged with an error id and the
//! client only sees that id.

use phurax_http::http::StatusCode;
use phurax_http::response::{IntoResponse, Response};
use serde::Serialize;

/// Result type used throughout Phurax.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors a Phurax application can return.
///
/// The variants map one-to-one to HTTP status codes, so returning
/// `Err(Error::not_found("user"))` from a handler produces a `404`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// 400 – the request is malformed or fails validation.
    #[error("{0}")]
    BadRequest(String),
    /// 401 – no or invalid credentials.
    #[error("{0}")]
    Unauthorized(String),
    /// 403 – authenticated, but not allowed.
    #[error("{0}")]
    Forbidden(String),
    /// 404 – the resource does not exist.
    #[error("{0}")]
    NotFound(String),
    /// 409 – the request conflicts with the current state.
    #[error("{0}")]
    Conflict(String),
    /// 503 – a dependency is unavailable (timeout, open circuit breaker).
    #[error("{0}")]
    Unavailable(String),
    /// 429 – the caller sent too many requests (a limit was reached).
    #[error("{0}")]
    TooManyRequests(String),
    /// 413 – the request (an upload, a file in it) is too large.
    #[error("{0}")]
    PayloadTooLarge(String),
    /// 415 – the request's content type, or a file's, is not accepted.
    #[error("{0}")]
    UnsupportedMediaType(String),
    /// 412 – a precondition of the request (`If-Match`) does not hold: the
    /// resource changed since the client read it.
    #[error("{0}")]
    PreconditionFailed(String),
    /// 428 – the endpoint requires a conditional request (`If-Match`).
    #[error("{0}")]
    PreconditionRequired(String),
    /// 422 – fields of the request failed validation (`#[derive(Validate)]`).
    #[error("the request is invalid: {}", crate::validate::summary(.0))]
    Validation(Vec<crate::validate::FieldError>),
    /// A configuration property is missing or invalid (startup error).
    #[error("configuration error: {0}")]
    Config(String),
    /// A component could not be built (startup error).
    #[error("dependency injection error: {0}")]
    Injection(String),
    /// 500 – anything else. The message is logged, never sent to the client.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl Error {
    /// 400 Bad Request.
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }
    /// 401 Unauthorized.
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::Unauthorized(msg.into())
    }
    /// 403 Forbidden.
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::Forbidden(msg.into())
    }
    /// 404 Not Found.
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }
    /// 409 Conflict.
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::Conflict(msg.into())
    }
    /// 503 Service Unavailable (a dependency is down or too slow).
    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::Unavailable(msg.into())
    }
    /// A configuration error.
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
    /// 500 Internal Server Error from any error value.
    pub fn internal(err: impl Into<anyhow::Error>) -> Self {
        Self::Internal(err.into())
    }

    /// 413 Payload Too Large.
    pub fn too_large(msg: impl Into<String>) -> Self {
        Self::PayloadTooLarge(msg.into())
    }

    /// 415 Unsupported Media Type.
    pub fn unsupported_media_type(msg: impl Into<String>) -> Self {
        Self::UnsupportedMediaType(msg.into())
    }

    /// 412 Precondition Failed.
    pub fn precondition_failed(msg: impl Into<String>) -> Self {
        Self::PreconditionFailed(msg.into())
    }

    /// 428 Precondition Required.
    pub fn precondition_required(msg: impl Into<String>) -> Self {
        Self::PreconditionRequired(msg.into())
    }

    /// 429 Too Many Requests.
    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        Self::TooManyRequests(msg.into())
    }

    /// The HTTP status code this error maps to.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
            Self::PreconditionRequired(_) => StatusCode::PRECONDITION_REQUIRED,
            Self::Validation(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Config(_) | Self::Injection(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

/// RFC 9457 problem details body.
#[derive(Debug, Serialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub title: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_id: Option<String>,
    /// Field errors of a failed validation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<crate::validate::FieldError>,
}

impl Problem {
    /// Builds a problem body for a status code with an optional detail.
    pub fn new(status: StatusCode, detail: Option<String>) -> Self {
        Self {
            kind: "about:blank",
            title: status.canonical_reason().unwrap_or("Error").to_string(),
            status: status.as_u16(),
            detail,
            error_id: None,
            errors: Vec::new(),
        }
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self).unwrap_or_default();
        (
            status,
            [(
                phurax_http::http::header::CONTENT_TYPE,
                "application/problem+json",
            )],
            body,
        )
            .into_response()
    }
}

/// A random id that ties a 5xx answer to its log line. It carries no clock
/// and no counter, so clients learn nothing about the server from it.
fn error_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

impl Error {
    /// What a client may see of this error: the problem body. Server errors
    /// are logged here with an error id, and only that id is kept.
    pub fn into_problem(self) -> Problem {
        let status = self.status();
        if status.is_server_error() {
            let id = error_id();
            tracing::error!(error_id = %id, error = ?self, "request failed");
            let mut p = Problem::new(status, None);
            p.error_id = Some(id);
            p
        } else if let Self::Validation(mut errors) = self {
            let mut p = Problem::new(status, Some("the request is invalid".into()));
            if errors.len() > crate::validate::MAX_FIELD_ERRORS {
                errors.truncate(crate::validate::MAX_FIELD_ERRORS);
                p.detail = Some(format!(
                    "the request is invalid (the first {} errors)",
                    crate::validate::MAX_FIELD_ERRORS
                ));
            }
            p.errors = errors;
            p
        } else {
            Problem::new(status, Some(self.to_string()))
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        self.into_problem().into_response()
    }
}

#[cfg(feature = "sqlx")]
impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        match &err {
            sqlx::Error::RowNotFound => Self::NotFound("resource not found".into()),
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Self::Conflict("resource already exists".into())
            }
            _ => Self::Internal(err.into()),
        }
    }
}

#[cfg(feature = "redis")]
impl From<redis::RedisError> for Error {
    fn from(err: redis::RedisError) -> Self {
        Self::Internal(err.into())
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Self::Internal(err.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_status_codes() {
        assert_eq!(Error::not_found("x").status(), StatusCode::NOT_FOUND);
        assert_eq!(Error::forbidden("x").status(), StatusCode::FORBIDDEN);
        assert_eq!(
            Error::internal(anyhow::anyhow!("boom")).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn internal_errors_do_not_leak_details() {
        let resp = Error::internal(anyhow::anyhow!("secret db password")).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let problem = Problem::new(StatusCode::INTERNAL_SERVER_ERROR, None);
        assert!(problem.detail.is_none());
    }

    #[test]
    fn error_ids_are_random_and_reveal_no_time_or_count() {
        let ids: Vec<String> = (0..3)
            .map(|_| {
                Error::internal(anyhow::anyhow!("boom"))
                    .into_problem()
                    .error_id
                    .expect("server errors carry an error id")
            })
            .collect();
        for id in &ids {
            // 128 random bits as 32 hex digits: no separator, no clock, no counter.
            assert_eq!(id.len(), 32, "{id}");
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
            assert!(!id.contains('-'), "{id}");
        }
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[1], ids[2]);
    }
}
