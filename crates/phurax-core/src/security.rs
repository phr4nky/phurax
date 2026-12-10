//! The security model.
//!
//! Phurax is **deny by default**: every endpoint must declare its access rule
//! with `#[permit_all]`, `#[authenticated]` or `#[roles_allowed("role")]`,
//! otherwise the build fails. The rule is stored as an [`Access`] value and
//! checked against the request's [`Principal`] before the handler runs.

use std::collections::BTreeSet;

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::request::Parts;
use serde::Serialize;

use crate::{Error, Result};

/// The access rule of an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "values", rename_all = "snake_case")]
pub enum Access {
    /// Anyone, without credentials (`#[permit_all]`).
    Public,
    /// Any authenticated caller (`#[authenticated]`).
    Authenticated,
    /// Callers with at least one of the roles (`#[roles_allowed(..)]`).
    Roles(&'static [&'static str]),
    /// Callers with at least one of the permissions (`#[permissions_allowed(..)]`).
    Permissions(&'static [&'static str]),
}

impl Access {
    /// Checks the rule. `401` without a principal, `403` without a role.
    pub fn check(&self, principal: Option<&Principal>) -> Result<()> {
        match self {
            Access::Public => Ok(()),
            Access::Authenticated => principal
                .map(|_| ())
                .ok_or_else(|| Error::unauthorized("authentication required")),
            Access::Roles(roles) => {
                let p = principal.ok_or_else(|| Error::unauthorized("authentication required"))?;
                if p.has_any_role(roles) {
                    Ok(())
                } else {
                    Err(Error::forbidden("missing required role"))
                }
            }
            Access::Permissions(perms) => {
                let p = principal.ok_or_else(|| Error::unauthorized("authentication required"))?;
                if perms.iter().any(|perm| p.has_permission(perm)) {
                    Ok(())
                } else {
                    Err(Error::forbidden("missing required permission"))
                }
            }
        }
    }

    /// A short human-readable form, used in logs and the Security Dev UI.
    pub fn describe(&self) -> String {
        match self {
            Access::Public => "public".into(),
            Access::Authenticated => "authenticated".into(),
            Access::Roles(r) => format!("roles: {}", r.join(", ")),
            Access::Permissions(p) => format!("permissions: {}", p.join(", ")),
        }
    }
}

/// The authenticated caller. Put it into a handler's parameter list to get
/// it; the request is rejected with `401` if nobody is logged in. Use
/// `Option<Principal>` on public endpoints.
#[derive(Clone, Debug, Serialize)]
pub struct Principal {
    /// The subject (`sub` claim).
    pub subject: String,
    /// A display name (`preferred_username` or `name`), if present.
    pub name: Option<String>,
    /// The caller's roles.
    pub roles: BTreeSet<String>,
    /// The tenant the caller belongs to, if multi-tenancy is configured.
    pub tenant: Option<String>,
    /// Granted permissions, e.g. `documents:read` or `documents:*`: from the
    /// `[auth.permissions]` role mapping and the token's permissions claim.
    pub permissions: BTreeSet<String>,
    /// All token claims.
    #[serde(skip)]
    pub claims: serde_json::Value,
    /// The access token the caller presented (bearer token or browser
    /// session); `None` for API keys and test identities. Only a REST client
    /// with `token_exchange` uses it, to get a token for another service
    /// ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)); it is never
    /// serialized or printed.
    #[serde(skip)]
    pub access_token: Option<AccessToken>,
}

/// An access token, kept out of logs: `Debug` prints `AccessToken(***)`.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken(std::sync::Arc<str>);

impl AccessToken {
    /// Wraps a token.
    pub fn new(token: impl Into<std::sync::Arc<str>>) -> Self {
        Self(token.into())
    }

    /// The token itself, to send it to a token endpoint.
    pub fn secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessToken(***)")
    }
}

impl Principal {
    /// A principal with a subject and roles (useful in tests).
    pub fn new(
        subject: impl Into<String>,
        roles: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            subject: subject.into(),
            name: None,
            roles: roles.into_iter().map(Into::into).collect(),
            tenant: None,
            permissions: BTreeSet::new(),
            claims: serde_json::Value::Null,
            access_token: None,
        }
    }

    /// `true` if the principal has the role.
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.contains(role)
    }

    /// `true` if the principal has at least one of the roles.
    pub fn has_any_role(&self, roles: &[&str]) -> bool {
        roles.iter().any(|r| self.has_role(r))
    }

    /// `true` if a granted permission covers `required`. Grants may end in
    /// `*`: `documents:*` covers `documents:read`, `*` covers everything.
    pub fn has_permission(&self, required: &str) -> bool {
        self.permissions
            .iter()
            .any(|granted| permission_matches(granted, required))
    }

    /// Fails with `403` unless the principal has the permission.
    pub fn require_permission(&self, permission: &str) -> Result<()> {
        if self.has_permission(permission) {
            Ok(())
        } else {
            Err(Error::forbidden("missing required permission"))
        }
    }

    /// Checks a [`Policy`] for a resource; a denial is recorded in the audit
    /// log with the policy's name and answered with `403`.
    pub fn authorize<R: ?Sized, P: Policy<R>>(&self, resource: &R, policy: &P) -> Result<()> {
        if policy.allows(self, resource) {
            Ok(())
        } else {
            let name = std::any::type_name::<P>();
            let name = name.rsplit("::").next().unwrap_or(name);
            tracing::warn!(
                target: "phurax::audit",
                action = "policy.denied",
                policy = name,
                subject = %self.subject,
                tenant = self.tenant.as_deref(),
                outcome = "denied",
                "policy denied access"
            );
            Err(Error::forbidden(format!("denied by policy {name}")))
        }
    }

    /// Fails with `403` unless the principal has the role. For checks that
    /// depend on data, e.g. "owner or admin".
    pub fn require_role(&self, role: &str) -> Result<()> {
        if self.has_role(role) {
            Ok(())
        } else {
            Err(Error::forbidden("missing required role"))
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Principal {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .ok_or_else(|| Error::unauthorized("authentication required"))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for Principal {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> std::result::Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Principal>().cloned())
    }
}

/// `true` if the granted permission covers the required one.
fn permission_matches(granted: &str, required: &str) -> bool {
    if granted == required || granted == "*" {
        return true;
    }
    match granted.strip_suffix('*') {
        // `documents:*` covers `documents:read` but not `documents` or `documentsX:read`.
        Some(prefix) if prefix.ends_with(':') => {
            required.starts_with(prefix) && required.len() > prefix.len()
        }
        _ => false,
    }
}

/// An attribute-based access rule for a resource: "only the author or an
/// editor may change a document". Implement it on a small, named type, so
/// rules are testable and show up by name in the audit log.
///
/// ```
/// use phurax_core::{Principal, security::Policy};
///
/// struct Document { author: String }
///
/// struct EditDocument;
/// impl Policy<Document> for EditDocument {
///     fn allows(&self, p: &Principal, doc: &Document) -> bool {
///         doc.author == p.subject || p.has_permission("documents:edit-any")
///     }
/// }
///
/// let alice = Principal::new("alice", ["user"]);
/// assert!(alice.authorize(&Document { author: "alice".into() }, &EditDocument).is_ok());
/// assert!(alice.authorize(&Document { author: "bob".into() }, &EditDocument).is_err());
/// ```
pub trait Policy<R: ?Sized> {
    /// `true` if `principal` may act on `resource`.
    fn allows(&self, principal: &Principal, resource: &R) -> bool;
}

/// Maps roles to permissions (`[auth.permissions]` in `phurax.toml`):
///
/// ```toml
/// [auth.permissions]
/// admin = ["*"]
/// editor = ["documents:*"]
/// user = ["documents:read"]
/// ```
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(transparent)]
pub struct PermissionMap(std::collections::BTreeMap<String, Vec<String>>);

impl PermissionMap {
    /// Adds the permissions of the principal's roles to the principal.
    pub fn apply(&self, principal: &mut Principal) {
        for role in &principal.roles {
            if let Some(perms) = self.0.get(role) {
                principal.permissions.extend(perms.iter().cloned());
            }
        }
    }

    /// `true` if no role has permissions.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The caller's tenant, for multi-tenant data access.
///
/// Put it into a handler's parameter list. It only comes from a verified
/// [`Principal`] (the `tenant_claim` of the token): `401` without a login,
/// `403` if the caller has no tenant. Pass it to `repo.tenant(&tenant)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Tenant(String);

impl Tenant {
    /// The tenant of an authenticated principal (`403` if it has none).
    pub fn from_principal(principal: &Principal) -> Result<Self> {
        principal
            .tenant
            .clone()
            .filter(|t| !t.is_empty())
            .map(Tenant)
            .ok_or_else(|| Error::forbidden("no tenant assigned to the caller"))
    }

    /// A tenant from a trusted source that is not a request, e.g. a
    /// background job or a test. Never build it from request input.
    pub fn new_unchecked(id: impl Into<String>) -> Self {
        Tenant(id.into())
    }

    /// The tenant id.
    pub fn id(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Tenant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Tenant {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self> {
        let principal = parts
            .extensions
            .get::<Principal>()
            .ok_or_else(|| Error::unauthorized("authentication required"))?;
        Tenant::from_principal(principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_rules() {
        let admin = Principal::new("alice", ["admin"]);
        let user = Principal::new("bob", ["user"]);
        let rule = Access::Roles(&["admin"]);
        assert!(rule.check(Some(&admin)).is_ok());
        assert!(matches!(rule.check(Some(&user)), Err(Error::Forbidden(_))));
        assert!(matches!(rule.check(None), Err(Error::Unauthorized(_))));
        assert!(Access::Authenticated.check(Some(&user)).is_ok());
        assert!(Access::Public.check(None).is_ok());
    }

    #[test]
    fn permission_wildcards() {
        assert!(permission_matches("documents:*", "documents:read"));
        assert!(permission_matches("*", "anything:at-all"));
        assert!(permission_matches("documents:read", "documents:read"));
        assert!(!permission_matches("documents:read", "documents:write"));
        assert!(!permission_matches("documents:*", "documentsx:read"));
        assert!(!permission_matches("documents:*", "documents:"));
        assert!(!permission_matches("doc*", "documents:read"));
    }

    #[test]
    fn permission_rules_and_mapping() {
        let mut p = Principal::new("ed", ["editor"]);
        let rule = Access::Permissions(&["documents:write"]);
        assert!(matches!(rule.check(Some(&p)), Err(Error::Forbidden(_))));
        let map: PermissionMap = serde_json::from_value(serde_json::json!({
            "editor": ["documents:*"]
        }))
        .unwrap();
        map.apply(&mut p);
        assert!(rule.check(Some(&p)).is_ok());
        assert!(matches!(rule.check(None), Err(Error::Unauthorized(_))));
    }

    #[test]
    fn tenant_requires_assignment() {
        let mut p = Principal::new("alice", ["user"]);
        assert!(matches!(
            Tenant::from_principal(&p),
            Err(Error::Forbidden(_))
        ));
        p.tenant = Some("acme".into());
        assert_eq!(Tenant::from_principal(&p).unwrap().id(), "acme");
    }
}
