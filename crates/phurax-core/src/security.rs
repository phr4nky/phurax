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
#[serde(tag = "kind", content = "roles", rename_all = "snake_case")]
pub enum Access {
    /// Anyone, without credentials (`#[permit_all]`).
    Public,
    /// Any authenticated caller (`#[authenticated]`).
    Authenticated,
    /// Callers with at least one of the roles (`#[roles_allowed(..)]`).
    Roles(&'static [&'static str]),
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
        }
    }

    /// A short human-readable form, used in logs and the Security Dev UI.
    pub fn describe(&self) -> String {
        match self {
            Access::Public => "public".into(),
            Access::Authenticated => "authenticated".into(),
            Access::Roles(r) => format!("roles: {}", r.join(", ")),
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
    /// All token claims.
    #[serde(skip)]
    pub claims: serde_json::Value,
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
            claims: serde_json::Value::Null,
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
