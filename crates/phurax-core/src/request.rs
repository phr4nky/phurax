//! Per-request values that the framework puts into request extensions.

/// The id of an HTTP request: the caller's `X-Request-Id` when it is a plain
/// token (letters, digits, `-`, `_`, `.`, `:`, at most 64 characters),
/// otherwise a new random id. It is in the request's log span
/// (`request.id`) and in the `X-Request-Id` response header, and available
/// to middleware and endpoints as a request extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestId(String);

impl RequestId {
    /// The header that carries it, in requests and responses.
    pub const HEADER: &'static str = "x-request-id";

    /// The caller's id if it is acceptable, else `None`.
    pub fn from_header(value: &str) -> Option<Self> {
        let ok = (1..=64).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
        ok.then(|| Self(value.to_string()))
    }

    /// A random id (UUID v4), as 32 hex digits.
    pub fn random() -> Self {
        Self(uuid::Uuid::new_v4().simple().to_string())
    }

    /// The id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_tokens_only() {
        assert!(RequestId::from_header("abc-123_x.y:z").is_some());
        assert!(RequestId::from_header("").is_none());
        assert!(RequestId::from_header(&"a".repeat(65)).is_none());
        assert!(RequestId::from_header("a b").is_none());
        assert!(RequestId::from_header("a\nlevel=error").is_none());
        assert!(RequestId::from_header("ä").is_none());
    }

    #[test]
    fn random_ids_differ() {
        let a = RequestId::random();
        assert_eq!(a.as_str().len(), 32);
        assert_ne!(a, RequestId::random());
    }
}
