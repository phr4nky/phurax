//! Passkeys (WebAuthn) for browser sessions: users who logged in once through
//! the identity provider register a passkey, and later log in with it, without
//! a password and without the identity provider.
//!
//! ```toml
//! [auth.passkeys]
//! enabled = true
//! rp_id = "example.com"                       # the site the passkeys belong to
//! origins = ["https://app.example.com"]       # pages that may use them
//! rp_name = "Example"
//! user_verification = "required"              # or "preferred"
//! snapshot_max_age_secs = 604800              # log in at the IdP at least weekly
//! register_max_auth_age_secs = 300            # adding/removing a passkey needs a login this recent
//! ```
//!
//! Endpoints under `[auth.session] path` (default `/auth`), see the session
//! module. Protection:
//! - Challenges are 256 random bits, valid for `timeout_secs`, usable once.
//! - Origin, ceremony type, relying party (hash of `rp_id`), user presence
//!   and, by default, user verification are checked on every ceremony.
//! - The login challenge is bound to the browser by a `__Host-` cookie, so a
//!   login cannot be forced on another browser (login CSRF).
//! - A signature counter that does not grow reveals a cloned authenticator:
//!   the login is refused and logged.
//! - Attestation is not requested (`none`): passkeys are accepted from any
//!   authenticator; the public key is what is trusted.
//! - The session runs as the principal of the user's last identity-provider
//!   login (roles, tenant, permissions), refreshed at every such login; a
//!   running passkey session reads it again at each request, so a newer
//!   identity-provider login (say, after a demotion) reaches it at once. A
//!   passkey login is refused, and a running passkey session ends (like an
//!   expired one, whatever `[auth.session] max_age_secs` says), once that
//!   login is older than `snapshot_max_age_secs` (default 7 days): the user
//!   logs in at the identity provider again, so a user disabled or demoted
//!   there loses the old roles. Passkey logins never make the snapshot
//!   younger.
//! - Adding or removing a passkey needs an authentication at the identity
//!   provider at most `register_max_auth_age_secs` old (default 5 minutes;
//!   `auth_time` of the access token or of the login's verified ID token,
//!   never later than the session's login; without `auth_time` it never
//!   counts as recent): a stolen session cookie neither becomes a lasting
//!   passkey nor removes the user's passkeys. `GET /auth/login?reauth=true`
//!   asks the identity provider to authenticate the user again (`max_age=0`,
//!   so the ID token carries `auth_time`).
//! - Removing a passkey ends the sessions started with it. Records are
//!   written back with compare-and-set: a login, renewal or registration
//!   running while a passkey is removed does not bring it back.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use phurax_core::{Error, Principal, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::session::SessionStore;
use crate::webauthn::{self, PublicKey, Refused};

/// Registered passkeys are kept this long after their last use.
const KEEP: Duration = Duration::from_secs(400 * 24 * 3600);

/// How often a change of a user record is tried again when the record
/// changed meanwhile.
const UPDATE_ATTEMPTS: usize = 8;

/// `[auth.passkeys]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasskeyConfig {
    /// Turns passkeys on (needs `[auth.session]`).
    pub enabled: bool,
    /// The relying party id: the registrable domain the passkeys belong to.
    pub rp_id: Option<String>,
    /// The name authenticators show.
    pub rp_name: String,
    /// Origins of the pages that run the ceremonies.
    pub origins: Vec<String>,
    /// `required` (default) or `preferred`.
    pub user_verification: String,
    /// How long a ceremony may take.
    pub timeout_secs: u64,
    /// Passkeys per user at most.
    pub max_per_user: usize,
    /// How old the user's last identity-provider login may be for a
    /// passkey login, in seconds (default 7 days).
    pub snapshot_max_age_secs: u64,
    /// How old the user's authentication at the identity provider may be
    /// to add or remove a passkey, in seconds (default 300).
    pub register_max_auth_age_secs: u64,
}

impl Default for PasskeyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rp_id: None,
            rp_name: "Phurax".into(),
            origins: Vec::new(),
            user_verification: "required".into(),
            timeout_secs: 300,
            max_per_user: 10,
            snapshot_max_age_secs: 7 * 24 * 3600,
            register_max_auth_age_secs: 300,
        }
    }
}

impl PasskeyConfig {
    /// Checks the settings; `dev_or_test` allows `http://localhost` origins.
    pub fn validate(&self, dev_or_test: bool) -> Result<()> {
        let err = |m: String| Err(Error::config(format!("auth.passkeys: {m}")));
        let Some(rp_id) = self.rp_id.as_deref().filter(|r| !r.is_empty()) else {
            return err(
                "rp_id is missing: the domain the passkeys belong to, e.g. \"example.com\"".into(),
            );
        };
        if !rp_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return err(format!(
                "rp_id `{rp_id}` must be a host name without scheme or port"
            ));
        }
        if self.origins.is_empty() {
            return err("origins is empty: add the origin of the login page, e.g. \"https://app.example.com\"".into());
        }
        for origin in &self.origins {
            let url = url::Url::parse(origin).map_err(|_| {
                Error::config(format!("auth.passkeys: origin `{origin}` is not a URL"))
            })?;
            let host = url.host_str().unwrap_or_default();
            let local = host == "localhost";
            let https = url.scheme() == "https" || (dev_or_test && local && url.scheme() == "http");
            if !https || url.path() != "/" || url.query().is_some() || origin.ends_with('/') {
                return err(format!(
                    "origin `{origin}` must be https://host[:port] (http://localhost only in dev/test)"
                ));
            }
            if host != rp_id && !host.ends_with(&format!(".{rp_id}")) {
                return err(format!("origin `{origin}` is not on rp_id `{rp_id}`"));
            }
        }
        if !matches!(self.user_verification.as_str(), "required" | "preferred") {
            return err("user_verification is \"required\" or \"preferred\"".into());
        }
        if !(30..=600).contains(&self.timeout_secs) {
            return err("timeout_secs must be 30 to 600".into());
        }
        if !(1..=100).contains(&self.max_per_user) {
            return err("max_per_user must be 1 to 100".into());
        }
        if !(60..=KEEP.as_secs()).contains(&self.snapshot_max_age_secs) {
            return err(format!(
                "snapshot_max_age_secs must be 60 to {} (400 days)",
                KEEP.as_secs()
            ));
        }
        if !(30..=86_400).contains(&self.register_max_auth_age_secs) {
            return err("register_max_auth_age_secs must be 30 to 86400".into());
        }
        Ok(())
    }
}

/// What a passkey session runs as: the principal of the user's last login
/// through the identity provider.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Snapshot {
    subject: String,
    name: Option<String>,
    roles: BTreeSet<String>,
    tenant: Option<String>,
    permissions: BTreeSet<String>,
    /// When it was taken (Unix seconds); 0 for snapshots stored before this
    /// was recorded, which counts as too old.
    #[serde(default)]
    taken: u64,
}

impl Snapshot {
    pub(crate) fn of(p: &Principal) -> Self {
        Self {
            subject: p.subject.clone(),
            name: p.name.clone(),
            roles: p.roles.clone(),
            tenant: p.tenant.clone(),
            permissions: p.permissions.clone(),
            taken: now(),
        }
    }

    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }

    /// Whether `p` carries exactly the roles, tenant and permissions of this
    /// snapshot.
    pub(crate) fn grants_same_as(&self, p: &Principal) -> bool {
        self.subject == p.subject
            && self.roles == p.roles
            && self.tenant == p.tenant
            && self.permissions == p.permissions
    }

    pub(crate) fn principal(&self) -> Principal {
        Principal {
            subject: self.subject.clone(),
            name: self.name.clone(),
            roles: self.roles.clone(),
            tenant: self.tenant.clone(),
            permissions: self.permissions.clone(),
            claims: json!({ "sub": self.subject, "amr": ["passkey"] }),
            access_token: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Credential {
    subject: String,
    key: PublicKey,
    sign_count: u32,
    created: u64,
    last_used: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct User {
    /// The WebAuthn user handle: random, not the subject.
    handle: String,
    credentials: Vec<String>,
    snapshot: Snapshot,
}

/// Passkey ceremonies and the registered passkeys.
pub struct Passkeys {
    cfg: PasskeyConfig,
    rp_id: String,
    store: Arc<dyn SessionStore>,
}

fn key(kind: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"phurax-passkey:");
    h.update(value.as_bytes());
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("passkey-{kind}:{hex}")
}

fn random() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the operating system's random generator failed");
    webauthn::b64(&b)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn str_at<'a>(v: &'a Value, path: &str) -> std::result::Result<&'a str, Refused> {
    v.pointer(path)
        .and_then(Value::as_str)
        .ok_or(Refused("missing field in the response"))
}

impl Passkeys {
    /// Passkeys kept in `store` (the session store: memory or Redis).
    pub fn new(
        cfg: PasskeyConfig,
        store: Arc<dyn SessionStore>,
        dev_or_test: bool,
    ) -> Result<Self> {
        cfg.validate(dev_or_test)?;
        let rp_id = cfg.rp_id.clone().unwrap_or_default();
        Ok(Self { cfg, rp_id, store })
    }

    fn ttl(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs)
    }

    pub(crate) fn register_max_auth_age_secs(&self) -> u64 {
        self.cfg.register_max_auth_age_secs
    }

    #[cfg(test)]
    pub(crate) fn snapshot_max_age_secs(&self) -> u64 {
        self.cfg.snapshot_max_age_secs
    }

    /// Whether passkey `id` is still registered for `subject`.
    #[cfg(test)]
    pub(crate) async fn is_active(&self, subject: &str, id: &str) -> Result<bool> {
        Ok(self.active_snapshot(subject, id).await?.is_some())
    }

    /// Whether `snapshot` (the user's last identity-provider login) is older
    /// than `snapshot_max_age_secs`: the user may have been disabled or
    /// demoted there since, so it no longer authorizes anything.
    fn too_old(&self, snapshot: &Snapshot) -> bool {
        now().saturating_sub(snapshot.taken) > self.cfg.snapshot_max_age_secs
    }

    /// When `snapshot` becomes too old (Unix seconds).
    pub(crate) fn snapshot_expires(&self, snapshot: &Snapshot) -> u64 {
        snapshot
            .taken
            .saturating_add(self.cfg.snapshot_max_age_secs)
    }

    /// The current snapshot of `subject` (from the user's latest login through
    /// the identity provider) if passkey `id` is still registered for them
    /// and that login is at most `snapshot_max_age_secs` old; `None` once the
    /// passkey was removed or the login is too old. Every use of a passkey
    /// session's principal goes through here, not only the passkey login.
    pub(crate) async fn active_snapshot(
        &self,
        subject: &str,
        id: &str,
    ) -> Result<Option<Snapshot>> {
        let Some(user) = self.get::<User>(&key("user", subject)).await? else {
            return Ok(None);
        };
        if !user.credentials.iter().any(|c| c == id) || user.snapshot.subject != subject {
            return Ok(None);
        }
        let registered = self
            .get::<Credential>(&key("cred", id))
            .await?
            .is_some_and(|c| c.subject == subject);
        if !registered {
            return Ok(None);
        }
        if self.too_old(&user.snapshot) {
            tracing::info!(target: "phurax::audit", action = "session.passkey_snapshot_expired", subject, "passkey session ended: the identity-provider login behind it is too old");
            return Ok(None);
        }
        Ok(Some(user.snapshot))
    }

    fn uv_required(&self) -> bool {
        self.cfg.user_verification == "required"
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, k: &str) -> Result<Option<T>> {
        Ok(self
            .store
            .get(k)
            .await?
            .and_then(|v| serde_json::from_slice(&v).ok()))
    }

    /// The record and its stored bytes (for [`Passkeys::replace`]).
    async fn get_raw<T: serde::de::DeserializeOwned>(
        &self,
        k: &str,
    ) -> Result<Option<(T, Vec<u8>)>> {
        Ok(self.store.get(k).await?.and_then(|raw| {
            let v = serde_json::from_slice(&raw).ok()?;
            Some((v, raw))
        }))
    }

    /// Writes back a record read as `current`; `false` if it was changed or
    /// removed meanwhile (nothing is written then).
    async fn replace<T: Serialize>(
        &self,
        k: &str,
        current: &[u8],
        v: &T,
        ttl: Duration,
    ) -> Result<bool> {
        self.store
            .replace(
                k,
                current,
                serde_json::to_vec(v).map_err(Error::internal)?,
                ttl,
            )
            .await
    }

    /// Changes the user record `k` with `change` and writes it back only if
    /// nobody changed it meanwhile, else reads it again: a passkey removed
    /// concurrently stays removed. `None` if there is no user record or
    /// `change` returns `false` (nothing to change).
    async fn update_user(
        &self,
        k: &str,
        mut change: impl FnMut(&mut User) -> Result<bool>,
    ) -> Result<Option<User>> {
        for _ in 0..UPDATE_ATTEMPTS {
            let Some((mut user, raw)) = self.get_raw::<User>(k).await? else {
                return Ok(None);
            };
            if !change(&mut user)? {
                return Ok(None);
            }
            if self.replace(k, &raw, &user, KEEP).await? {
                return Ok(Some(user));
            }
        }
        Err(Error::conflict(
            "the passkeys of this user changed meanwhile: try again",
        ))
    }

    /// Stores a new record: kept apart from sessions in a bounded store,
    /// so passkeys kept for months cannot refuse other users' logins.
    async fn put<T: Serialize>(&self, k: &str, v: &T, ttl: Duration) -> Result<()> {
        self.store
            .put_record(k, serde_json::to_vec(v).map_err(Error::internal)?, ttl)
            .await
    }

    /// A challenge: kept apart from sessions in a bounded store, so a flood
    /// of anonymous login options cannot fill it.
    async fn put_pending<T: Serialize>(&self, k: &str, v: &T, ttl: Duration) -> Result<()> {
        self.store
            .put_pending(k, serde_json::to_vec(v).map_err(Error::internal)?, ttl)
            .await
    }

    fn refuse(what: &str, Refused(reason): Refused) -> Error {
        tracing::warn!(target: "phurax::audit", action = "passkey.refused", ceremony = what, reason, "passkey refused");
        Error::unauthorized("the passkey was not accepted")
    }

    /// Updates the principal of a user who has passkeys (at each login
    /// through the identity provider).
    pub(crate) async fn refresh(&self, p: &Principal) -> Result<()> {
        self.update_user(&key("user", &p.subject), |user| {
            user.snapshot = Snapshot::of(p);
            Ok(true)
        })
        .await?;
        Ok(())
    }

    /// `PublicKeyCredentialCreationOptions` for the logged-in user.
    pub(crate) async fn registration_options(&self, p: &Principal) -> Result<Value> {
        let user: Option<User> = self.get(&key("user", &p.subject)).await?;
        let (handle, existing) = match &user {
            Some(u) => (u.handle.clone(), u.credentials.clone()),
            None => (random(), Vec::new()),
        };
        if existing.len() >= self.cfg.max_per_user {
            return Err(Error::conflict(format!(
                "at most {} passkeys per user: remove one first",
                self.cfg.max_per_user
            )));
        }
        let challenge = random();
        self.put_pending(
            &key("register", &challenge),
            &json!({ "subject": p.subject, "handle": handle }),
            self.ttl(),
        )
        .await?;
        Ok(json!({
            "publicKey": {
                "rp": { "id": self.rp_id, "name": self.cfg.rp_name },
                "user": {
                    "id": handle,
                    "name": p.name.clone().unwrap_or_else(|| p.subject.clone()),
                    "displayName": p.name.clone().unwrap_or_else(|| p.subject.clone()),
                },
                "challenge": challenge,
                "pubKeyCredParams": webauthn::ALGORITHMS
                    .iter()
                    .map(|alg| json!({ "type": "public-key", "alg": alg }))
                    .collect::<Vec<_>>(),
                "timeout": self.cfg.timeout_secs * 1000,
                "attestation": "none",
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": true,
                    "userVerification": self.cfg.user_verification,
                },
                "excludeCredentials": existing
                    .iter()
                    .map(|id| json!({ "type": "public-key", "id": id }))
                    .collect::<Vec<_>>(),
            }
        }))
    }

    /// Registers the passkey in `body` (the `PublicKeyCredential` as JSON)
    /// for the logged-in user; returns its id.
    pub(crate) async fn register(&self, p: &Principal, body: &Value) -> Result<String> {
        let refuse = |r| Self::refuse("registration", r);
        let client_json = webauthn::unb64(
            str_at(body, "/response/clientDataJSON").map_err(refuse)?,
            4096,
        )
        .map_err(refuse)?;
        let challenge = webauthn::client_data(&client_json, "webauthn.create", &self.cfg.origins)
            .map_err(refuse)?;
        let pending: Value = self
            .store
            .take(&key("register", &challenge))
            .await?
            .and_then(|v| serde_json::from_slice(&v).ok())
            .ok_or_else(|| refuse(Refused("unknown or expired challenge")))?;
        if pending["subject"].as_str() != Some(p.subject.as_str()) {
            return Err(refuse(Refused("challenge of another user")));
        }
        let object = webauthn::unb64(
            str_at(body, "/response/attestationObject").map_err(refuse)?,
            16384,
        )
        .map_err(refuse)?;
        let data = webauthn::attestation_auth_data(&object).map_err(refuse)?;
        let parsed = webauthn::auth_data(&data, &self.rp_id, self.uv_required()).map_err(refuse)?;
        let (id, public_key) = parsed
            .credential
            .ok_or_else(|| refuse(Refused("no credential in the registration")))?;
        let raw = webauthn::unb64(str_at(body, "/rawId").map_err(refuse)?, 1023).map_err(refuse)?;
        if raw != id {
            return Err(refuse(Refused(
                "rawId differs from the attested credential",
            )));
        }
        let id = webauthn::b64(&id);
        if self.store.get(&key("cred", &id)).await?.is_some() {
            return Err(refuse(Refused("credential already registered")));
        }
        let user_key = key("user", &p.subject);
        let max = self.cfg.max_per_user;
        let too_many = || Error::conflict("too many passkeys: remove one first");
        if self
            .get::<User>(&user_key)
            .await?
            .is_some_and(|u| u.credentials.len() >= max)
        {
            return Err(too_many());
        }
        let cred_key = key("cred", &id);
        self.put(
            &cred_key,
            &Credential {
                subject: p.subject.clone(),
                key: public_key,
                sign_count: parsed.sign_count,
                created: now(),
                last_used: None,
            },
            KEEP,
        )
        .await?;
        // Added to the user record as it is now: a passkey removed meanwhile
        // is not written back.
        let added = self
            .update_user(&user_key, |user| {
                if user.credentials.len() >= max {
                    return Err(too_many());
                }
                user.credentials.push(id.clone());
                user.snapshot = Snapshot::of(p);
                Ok(true)
            })
            .await;
        match added {
            Ok(Some(_)) => {}
            // The user's first passkey.
            Ok(None) => {
                let user = User {
                    handle: pending["handle"].as_str().unwrap_or_default().to_string(),
                    credentials: vec![id.clone()],
                    snapshot: Snapshot::of(p),
                };
                self.put(&user_key, &user, KEEP).await?;
            }
            Err(e) => {
                self.store.delete(&cred_key).await?;
                return Err(e);
            }
        }
        tracing::info!(target: "phurax::audit", action = "passkey.registered", subject = %phurax_core::log::text(&p.subject), "passkey registered");
        Ok(id)
    }

    /// `PublicKeyCredentialRequestOptions` and the browser binding (for the
    /// login cookie).
    pub(crate) async fn login_options(&self) -> Result<(Value, String)> {
        let challenge = random();
        let binding = random();
        self.put_pending(
            &key("login", &challenge),
            &key("binding", &binding),
            self.ttl(),
        )
        .await?;
        Ok((
            json!({
                "publicKey": {
                    "challenge": challenge,
                    "rpId": self.rp_id,
                    "timeout": self.cfg.timeout_secs * 1000,
                    "userVerification": self.cfg.user_verification,
                    "allowCredentials": [],
                }
            }),
            binding,
        ))
    }

    /// Checks the login assertion in `body` from the browser holding
    /// `binding`; returns the principal to log in and the passkey's id.
    pub(crate) async fn login(&self, body: &Value, binding: &str) -> Result<(Principal, String)> {
        let refuse = |r| Self::refuse("login", r);
        let client_json = webauthn::unb64(
            str_at(body, "/response/clientDataJSON").map_err(refuse)?,
            4096,
        )
        .map_err(refuse)?;
        let challenge = webauthn::client_data(&client_json, "webauthn.get", &self.cfg.origins)
            .map_err(refuse)?;
        let bound: String = self
            .store
            .take(&key("login", &challenge))
            .await?
            .and_then(|v| serde_json::from_slice(&v).ok())
            .ok_or_else(|| refuse(Refused("unknown or expired challenge")))?;
        if binding.is_empty() || bound != key("binding", binding) {
            return Err(refuse(Refused("challenge of another browser")));
        }
        let raw = webauthn::unb64(str_at(body, "/rawId").map_err(refuse)?, 1023).map_err(refuse)?;
        let id = webauthn::b64(&raw);
        let cred_key = key("cred", &id);
        let (mut cred, cred_raw): (Credential, _) = self
            .get_raw(&cred_key)
            .await?
            .ok_or_else(|| refuse(Refused("unknown credential")))?;
        let auth = webauthn::unb64(
            str_at(body, "/response/authenticatorData").map_err(refuse)?,
            4096,
        )
        .map_err(refuse)?;
        let signature = webauthn::unb64(str_at(body, "/response/signature").map_err(refuse)?, 1024)
            .map_err(refuse)?;
        let parsed = webauthn::auth_data(&auth, &self.rp_id, self.uv_required()).map_err(refuse)?;
        if !cred
            .key
            .verify(&webauthn::signed_bytes(&auth, &client_json), &signature)
        {
            return Err(refuse(Refused("invalid signature")));
        }
        let user_key = key("user", &cred.subject);
        let (user, user_raw): (User, _) = self
            .get_raw(&user_key)
            .await?
            .ok_or_else(|| refuse(Refused("credential without user")))?;
        if !user.credentials.contains(&id) {
            return Err(refuse(Refused("credential was removed")));
        }
        if let Some(handle) = body.pointer("/response/userHandle").and_then(Value::as_str)
            && !handle.is_empty()
            && handle != user.handle
        {
            return Err(refuse(Refused("user handle does not match")));
        }
        // A counter that does not grow: a cloned authenticator.
        if (parsed.sign_count != 0 || cred.sign_count != 0) && parsed.sign_count <= cred.sign_count
        {
            tracing::error!(target: "phurax::audit", action = "passkey.cloned", subject = %phurax_core::log::text(&cred.subject), "passkey signature counter went back: possible cloned authenticator");
            return Err(refuse(Refused("signature counter did not increase")));
        }
        // Roles from an old identity-provider login: the user may have been
        // disabled or demoted there since.
        if self.too_old(&user.snapshot) {
            tracing::info!(target: "phurax::audit", action = "passkey.refused", ceremony = "login", subject = %phurax_core::log::text(&cred.subject), reason = "identity-provider login too old", "passkey refused");
            return Err(Error::unauthorized(
                "your last login at the identity provider is too old for a passkey login: \
                 log in at the identity provider once, then the passkey works again",
            ));
        }
        cred.sign_count = parsed.sign_count;
        cred.last_used = Some(now());
        // Written back only if both are unchanged since they were checked: a
        // passkey removed meanwhile is neither registered again nor logs in,
        // and of two logins with the same counter only one succeeds.
        if !self.replace(&cred_key, &cred_raw, &cred, KEEP).await?
            || !self.replace(&user_key, &user_raw, &user, KEEP).await?
        {
            return Err(refuse(Refused(
                "the passkey was changed or removed during the login",
            )));
        }
        tracing::info!(target: "phurax::audit", action = "login", subject = %phurax_core::log::text(&cred.subject), "passkey login");
        Ok((user.snapshot.principal(), id))
    }

    /// The passkeys of `subject`.
    pub(crate) async fn list(&self, subject: &str) -> Result<Vec<Value>> {
        let Some(user) = self.get::<User>(&key("user", subject)).await? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for id in &user.credentials {
            if let Some(c) = self.get::<Credential>(&key("cred", id)).await? {
                out.push(json!({ "id": id, "created": c.created, "last_used": c.last_used }));
            }
        }
        Ok(out)
    }

    /// Removes passkey `id` of `subject`; `false` if it is not theirs.
    pub(crate) async fn remove(&self, subject: &str, id: &str) -> Result<bool> {
        let removed = self
            .update_user(&key("user", subject), |user| {
                let before = user.credentials.len();
                user.credentials.retain(|c| c != id);
                Ok(user.credentials.len() != before)
            })
            .await?;
        if removed.is_none() {
            return Ok(false);
        }
        self.store.delete(&key("cred", id)).await?;
        tracing::info!(target: "phurax::audit", action = "passkey.removed", subject, "passkey removed");
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::session::MemorySessionStore;
    use crate::session::tests::Gated;
    use crate::webauthn::Cbor;
    use crate::webauthn::tests::{Authenticator, client, enc};

    pub(crate) const ORIGIN: &str = "https://app.example.com";

    fn passkeys() -> Passkeys {
        Passkeys::new(
            PasskeyConfig {
                enabled: true,
                rp_id: Some("example.com".into()),
                origins: vec![ORIGIN.into()],
                ..Default::default()
            },
            Arc::new(MemorySessionStore::new(1000)),
            false,
        )
        .unwrap()
    }

    pub(crate) fn alice() -> Principal {
        Snapshot {
            subject: "alice".into(),
            name: Some("Alice".into()),
            roles: BTreeSet::from(["admin".to_string()]),
            tenant: Some("t1".into()),
            permissions: BTreeSet::new(),
            taken: now(),
        }
        .principal()
    }

    fn registration(a: &Authenticator, challenge: &str, origin: &str) -> Value {
        let object = enc(&Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
            (
                Cbor::Text("authData".into()),
                Cbor::Bytes(a.auth_data("example.com", 0x05, true)),
            ),
        ]));
        json!({
            "id": webauthn::b64(&a.id),
            "rawId": webauthn::b64(&a.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": webauthn::b64(&client("webauthn.create", challenge, origin)),
                "attestationObject": webauthn::b64(&object),
            }
        })
    }

    fn assertion(a: &Authenticator, challenge: &str, origin: &str) -> Value {
        let client_json = client("webauthn.get", challenge, origin);
        let auth = a.auth_data("example.com", 0x05, false);
        let sig = a.sign(&webauthn::signed_bytes(&auth, &client_json));
        json!({
            "id": webauthn::b64(&a.id),
            "rawId": webauthn::b64(&a.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": webauthn::b64(&client_json),
                "authenticatorData": webauthn::b64(&auth),
                "signature": webauthn::b64(&sig),
            }
        })
    }

    fn challenge(options: &Value) -> String {
        options["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .to_string()
    }

    pub(crate) async fn registered(pk: &Passkeys) -> Authenticator {
        let mut a = Authenticator::new();
        let options = pk.registration_options(&alice()).await.unwrap();
        pk.register(&alice(), &registration(&a, &challenge(&options), ORIGIN))
            .await
            .unwrap();
        a.count = 1;
        a
    }

    #[tokio::test]
    async fn register_and_log_in() {
        let pk = passkeys();
        let mut a = registered(&pk).await;
        let (options, binding) = pk.login_options().await.unwrap();
        let (p, id) = pk
            .login(&assertion(&a, &challenge(&options), ORIGIN), &binding)
            .await
            .unwrap();
        assert_eq!(p.subject, "alice");
        assert!(pk.is_active("alice", &id).await.unwrap());
        assert!(!pk.is_active("bob", &id).await.unwrap());
        assert!(p.roles.contains("admin"));
        assert_eq!(p.tenant.as_deref(), Some("t1"));
        // Again with a new challenge and a higher counter.
        a.count = 2;
        let (options, binding) = pk.login_options().await.unwrap();
        assert!(
            pk.login(&assertion(&a, &challenge(&options), ORIGIN), &binding)
                .await
                .is_ok()
        );
        assert_eq!(pk.list("alice").await.unwrap().len(), 1);
        // Removed: no longer active, so its sessions end.
        assert!(pk.remove("alice", &id).await.unwrap());
        assert!(!pk.is_active("alice", &id).await.unwrap());
    }

    /// Registered passkeys take no session places: a store full of them
    /// still starts sessions, and passkey logins still work.
    #[tokio::test]
    async fn passkeys_do_not_fill_the_session_store() {
        let store = Arc::new(MemorySessionStore::new(2));
        let pk = Passkeys::new(
            PasskeyConfig {
                enabled: true,
                rp_id: Some("example.com".into()),
                origins: vec![ORIGIN.into()],
                ..Default::default()
            },
            store.clone(),
            false,
        )
        .unwrap();
        let mut a = registered(&pk).await; // a credential and a user record
        let ttl = Duration::from_secs(600);
        for who in ["bob", "carol"] {
            store
                .put_new_session(&format!("session:{who}"), who, b"s".to_vec(), ttl)
                .await
                .unwrap();
        }
        a.count = 2;
        let (options, binding) = pk.login_options().await.unwrap();
        assert!(
            pk.login(&assertion(&a, &challenge(&options), ORIGIN), &binding)
                .await
                .is_ok()
        );
    }

    /// Sets when alice's snapshot was taken.
    pub(crate) async fn age_snapshot(pk: &Passkeys, taken: u64) {
        let k = key("user", "alice");
        let mut user: User = pk.get(&k).await.unwrap().unwrap();
        user.snapshot.taken = taken;
        pk.put(&k, &user, KEEP).await.unwrap();
    }

    #[tokio::test]
    async fn an_old_identity_provider_login_is_not_renewed_by_passkeys() {
        let pk = passkeys();
        let mut a = registered(&pk).await;
        let max = pk.cfg.snapshot_max_age_secs;
        // Logged in at the IdP almost too long ago: passkey logins work but
        // do not make the snapshot younger.
        let taken = now() - max + 30;
        age_snapshot(&pk, taken).await;
        a.count = 2;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        assert!(pk.login(&body, &binding).await.is_ok());
        let user: User = pk.get(&key("user", "alice")).await.unwrap().unwrap();
        assert_eq!(user.snapshot.taken, taken);
        // Too old (e.g. the user was disabled at the IdP since): refused.
        age_snapshot(&pk, now() - max - 1).await;
        a.count = 3;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        let err = pk.login(&body, &binding).await.unwrap_err();
        assert!(err.to_string().contains("identity provider"), "{err}");
        // Snapshots stored before the time was recorded count as too old.
        age_snapshot(&pk, 0).await;
        a.count = 4;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        assert!(pk.login(&body, &binding).await.is_err());
        // A fresh IdP login (with the IdP's current roles) renews it.
        let demoted = Principal {
            roles: BTreeSet::new(),
            ..alice()
        };
        pk.refresh(&demoted).await.unwrap();
        a.count = 5;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        let (p, _) = pk.login(&body, &binding).await.unwrap();
        assert!(p.roles.is_empty());
    }

    #[tokio::test]
    async fn a_flood_of_login_options_does_not_block_passkeys() {
        // The store holds 1000 sessions; anonymous challenges beyond that
        // only drop the oldest challenges.
        let pk = passkeys();
        let mut a = registered(&pk).await;
        for _ in 0..2500 {
            pk.login_options().await.unwrap();
        }
        a.count = 2;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        assert!(pk.login(&body, &binding).await.is_ok());
        assert!(pk.registration_options(&alice()).await.is_ok());
    }

    async fn login(pk: &Passkeys, a: &Authenticator, origin: &str) -> (Value, String) {
        let (options, binding) = pk.login_options().await.unwrap();
        (assertion(a, &challenge(&options), origin), binding)
    }

    #[tokio::test]
    async fn attacks_on_the_login_fail() {
        let pk = passkeys();
        let mut a = registered(&pk).await;
        // Phishing site.
        let (body, binding) = login(&pk, &a, "https://app.example.com.evil.test").await;
        assert!(pk.login(&body, &binding).await.is_err());
        // Another browser's challenge (login CSRF).
        let (body, _) = login(&pk, &a, ORIGIN).await;
        assert!(pk.login(&body, "someone-elses-binding").await.is_err());
        // Replay of a used challenge.
        a.count = 5;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        assert!(pk.login(&body, &binding).await.is_ok());
        a.count = 6;
        assert!(pk.login(&body, &binding).await.is_err());
        // A challenge never issued.
        let body = assertion(&a, "made-up", ORIGIN);
        assert!(pk.login(&body, &binding).await.is_err());
        // Another key claiming the credential id.
        let mut other = Authenticator::new();
        other.id = a.id.clone();
        other.count = 10;
        let (body, binding) = login(&pk, &other, ORIGIN).await;
        assert!(pk.login(&body, &binding).await.is_err());
        // A tampered signature.
        let (mut body, binding) = login(&pk, &a, ORIGIN).await;
        body["response"]["signature"] = json!(webauthn::b64(&[0x30, 0x06, 2, 1, 1, 2, 1, 1]));
        assert!(pk.login(&body, &binding).await.is_err());
        // A cloned authenticator: the counter does not grow past the last
        // login (5).
        a.count = 5;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        assert!(pk.login(&body, &binding).await.is_err());
        // A removed passkey.
        assert!(pk.remove("alice", &webauthn::b64(&a.id)).await.unwrap());
        a.count = 20;
        let (body, binding) = login(&pk, &a, ORIGIN).await;
        assert!(pk.login(&body, &binding).await.is_err());
    }

    fn gated_passkeys() -> (Arc<Gated>, Arc<Passkeys>) {
        let store = Arc::new(Gated::new());
        let pk = Passkeys::new(
            PasskeyConfig {
                enabled: true,
                rp_id: Some("example.com".into()),
                origins: vec![ORIGIN.into()],
                ..Default::default()
            },
            store.clone(),
            false,
        )
        .unwrap();
        (store, Arc::new(pk))
    }

    async fn credentials(pk: &Passkeys) -> Vec<String> {
        pk.get::<User>(&key("user", "alice"))
            .await
            .unwrap()
            .map(|u| u.credentials)
            .unwrap_or_default()
    }

    /// A login that read the passkey before it was removed must not bring
    /// it back when it stores the new counter (before: the removed passkey
    /// was registered again and kept working).
    #[tokio::test]
    async fn a_login_racing_a_removal_does_not_revive_the_passkey() {
        // Paused before the credential's write-back, then before the
        // user's; `None`: the control without a removal.
        for gate in [None, Some("passkey-cred:"), Some("passkey-user:")] {
            let (store, pk) = gated_passkeys();
            let mut a = registered(&pk).await;
            let id = webauthn::b64(&a.id);
            a.count = 2;
            let (body, binding) = login(&pk, &a, ORIGIN).await;
            store.arm(gate.unwrap_or("passkey-cred:"));
            let racing = {
                let pk = pk.clone();
                tokio::spawn(async move { pk.login(&body, &binding).await.is_ok() })
            };
            store.reached.notified().await;
            if gate.is_some() {
                assert!(pk.remove("alice", &id).await.unwrap());
            }
            store.release.notify_one();
            let logged_in = racing.await.unwrap();
            a.count = 3;
            let (body, binding) = login(&pk, &a, ORIGIN).await;
            let again = pk.login(&body, &binding).await.is_ok();
            if gate.is_none() {
                assert!(logged_in && again, "control: the passkey works");
                assert!(pk.is_active("alice", &id).await.unwrap());
                continue;
            }
            assert!(!logged_in, "{gate:?}: login succeeded on a removed passkey");
            assert!(!again, "{gate:?}: the removed passkey logs in");
            assert!(!pk.is_active("alice", &id).await.unwrap(), "{gate:?}");
            assert!(pk.list("alice").await.unwrap().is_empty(), "{gate:?}");
            assert!(credentials(&pk).await.is_empty(), "{gate:?}");
        }
    }

    /// Renewing the snapshot (an IdP login) or registering another passkey
    /// while one is removed keeps it removed.
    #[tokio::test]
    async fn user_updates_racing_a_removal_keep_it_removed() {
        for registering in [false, true] {
            let (store, pk) = gated_passkeys();
            let a = registered(&pk).await;
            let id = webauthn::b64(&a.id);
            let b = Authenticator::new();
            let options = pk.registration_options(&alice()).await.unwrap();
            store.arm("passkey-user:");
            let racing = {
                let pk = pk.clone();
                let body = registration(&b, &challenge(&options), ORIGIN);
                tokio::spawn(async move {
                    if registering {
                        pk.register(&alice(), &body).await.map(|_| ())
                    } else {
                        pk.refresh(&alice()).await
                    }
                })
            };
            store.reached.notified().await;
            assert!(pk.remove("alice", &id).await.unwrap());
            store.release.notify_one();
            racing.await.unwrap().unwrap();
            let left = credentials(&pk).await;
            assert!(!left.contains(&id), "registering={registering}: {left:?}");
            if registering {
                assert_eq!(left, vec![webauthn::b64(&b.id)]);
            }
        }
    }

    #[tokio::test]
    async fn attacks_on_registration_fail() {
        let pk = passkeys();
        let a = Authenticator::new();
        // A challenge issued to another user.
        let bob = Principal {
            subject: "bob".into(),
            ..alice()
        };
        let options = pk.registration_options(&bob).await.unwrap();
        assert!(
            pk.register(&alice(), &registration(&a, &challenge(&options), ORIGIN))
                .await
                .is_err()
        );
        // From another origin.
        let options = pk.registration_options(&alice()).await.unwrap();
        assert!(
            pk.register(
                &alice(),
                &registration(&a, &challenge(&options), "https://evil.test")
            )
            .await
            .is_err()
        );
        // The same credential twice (bob registering alice's credential id).
        let options = pk.registration_options(&alice()).await.unwrap();
        pk.register(&alice(), &registration(&a, &challenge(&options), ORIGIN))
            .await
            .unwrap();
        let options = pk.registration_options(&bob).await.unwrap();
        assert!(
            pk.register(&bob, &registration(&a, &challenge(&options), ORIGIN))
                .await
                .is_err()
        );
        // Bob cannot remove alice's passkey.
        assert!(!pk.remove("bob", &webauthn::b64(&a.id)).await.unwrap());
    }

    #[test]
    fn settings_are_checked() {
        let ok = PasskeyConfig {
            rp_id: Some("example.com".into()),
            origins: vec!["https://app.example.com".into()],
            ..Default::default()
        };
        assert!(ok.validate(false).is_ok());
        for origins in [
            vec!["http://app.example.com"],
            vec!["https://evil.test"],
            vec!["https://app.example.com/login"],
            vec!["http://localhost:8080"],
        ] {
            let c = PasskeyConfig {
                origins: origins.iter().map(|s| s.to_string()).collect(),
                ..ok.clone()
            };
            assert!(c.validate(false).is_err(), "{origins:?}");
        }
        let local = PasskeyConfig {
            rp_id: Some("localhost".into()),
            origins: vec!["http://localhost:8080".into()],
            ..ok.clone()
        };
        assert!(local.validate(true).is_ok());
        assert!(
            PasskeyConfig {
                rp_id: None,
                ..ok.clone()
            }
            .validate(false)
            .is_err()
        );
        for age in [0, 59, KEEP.as_secs() + 1] {
            let c = PasskeyConfig {
                snapshot_max_age_secs: age,
                ..ok.clone()
            };
            assert!(c.validate(false).is_err(), "{age}");
        }
    }
}
