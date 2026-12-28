//! The crypto inventory: every cryptographic algorithm and protocol the
//! framework uses in this application, what for, and whether it withstands a
//! quantum computer. `cargo-phurax cbom` writes it as a CycloneDX 1.6
//! cryptography bill of materials (CBOM), the list regulators ask for before a
//! migration to post-quantum cryptography.
//!
//! The inventory comes from the application itself: the Cargo features it was
//! built with and its configuration (`[network] post_quantum`, sessions, API
//! keys). Cryptography in your own code or in drivers that bring their own
//! (Kafka, SQL Server, Oracle, MongoDB) is not part of it.

use phurax_core::{Config, NetworkConfig, PostQuantum};
use serde_json::{Value, json};

/// The NIST security category of an algorithm against a quantum computer:
/// 0 means a quantum computer breaks it (Shor's algorithm); 1 to 5 are
/// NIST's post-quantum categories (1 ≈ AES-128, 3 ≈ AES-192, 5 ≈ AES-256).
pub type QuantumLevel = u8;

/// What it takes to replace an algorithm a quantum computer breaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Migration {
    /// Withstands a quantum computer.
    None,
    /// This application can change it now: how.
    Fix(String),
    /// No post-quantum replacement is standardised or available yet: which.
    Waiting(String),
    /// Others decide (servers, senders, certificate authorities): who.
    External(String),
}

impl Migration {
    /// `none`, `fix`, `waiting` or `external`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Fix(_) => "fix",
            Self::Waiting(_) => "waiting",
            Self::External(_) => "external",
        }
    }

    /// The how, which or who.
    pub fn note(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Fix(n) | Self::Waiting(n) | Self::External(n) => Some(n),
        }
    }
}

/// One algorithm or protocol in use.
#[derive(Clone, Debug, PartialEq)]
pub struct CryptoAsset {
    /// `X25519MLKEM768`, `AES-256-GCM`, `TLS`.
    pub name: String,
    /// CycloneDX primitive: `kem`, `key-agree`, `ae`, `signature`, `hash`,
    /// `drbg`, or `protocol` for TLS.
    pub primitive: &'static str,
    /// What Phurax uses it for.
    pub purpose: String,
    /// The Cargo feature or configuration that brings it in.
    pub source: &'static str,
    /// See [`QuantumLevel`].
    pub quantum_level: QuantumLevel,
    /// Parameters worth knowing (key size, groups, suites).
    pub detail: Option<String>,
    /// What replacing it takes, when a quantum computer breaks it.
    pub migration: Migration,
    /// Why the application keeps it for now (`[crypto.accept]`, by source).
    pub accepted: Option<String>,
}

impl CryptoAsset {
    fn new(
        name: impl Into<String>,
        primitive: &'static str,
        purpose: impl Into<String>,
        source: &'static str,
        quantum_level: QuantumLevel,
    ) -> Self {
        Self {
            name: name.into(),
            primitive,
            purpose: purpose.into(),
            source,
            quantum_level,
            detail: None,
            migration: Migration::None,
            accepted: None,
        }
    }

    fn fix(mut self, how: impl Into<String>) -> Self {
        self.migration = Migration::Fix(how.into());
        self
    }

    fn waiting(mut self, which: impl Into<String>) -> Self {
        self.migration = Migration::Waiting(which.into());
        self
    }

    fn external(mut self, who: impl Into<String>) -> Self {
        self.migration = Migration::External(who.into());
        self
    }

    /// Whether `cargo-phurax verify --quantum` fails on it: this application
    /// could replace it now and has not accepted keeping it.
    pub fn blocks_migration(&self) -> bool {
        matches!(self.migration, Migration::Fix(_)) && self.accepted.is_none()
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Whether it withstands a quantum computer.
    pub fn quantum_safe(&self) -> bool {
        self.quantum_level > 0
    }

    /// The asset as a CycloneDX 1.6 `cryptographic-asset` component.
    pub fn to_cyclonedx(&self) -> Value {
        let reference = format!(
            "crypto:{}:{}",
            self.source,
            self.name.to_ascii_lowercase().replace(' ', "-")
        );
        let mut properties = vec![
            json!({ "name": "phurax:purpose", "value": self.purpose }),
            json!({ "name": "phurax:source", "value": self.source }),
            json!({ "name": "phurax:quantum-safe", "value": self.quantum_safe().to_string() }),
        ];
        if let Some(d) = &self.detail {
            properties.push(json!({ "name": "phurax:detail", "value": d }));
        }
        if !self.quantum_safe() {
            properties.push(json!({ "name": "phurax:migration", "value": self.migration.kind() }));
            if let Some(n) = self.migration.note() {
                properties.push(json!({ "name": "phurax:migration-note", "value": n }));
            }
            if let Some(a) = &self.accepted {
                properties.push(json!({ "name": "phurax:accepted", "value": a }));
            }
        }
        let crypto = if self.primitive == "protocol" {
            // Only hybrid groups mean TLS 1.3; otherwise 1.2 is allowed too.
            let version = if self.quantum_safe() {
                "1.3"
            } else {
                "1.2, 1.3"
            };
            json!({
                "assetType": "protocol",
                "protocolProperties": { "type": "tls", "version": version },
            })
        } else {
            json!({
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": self.primitive,
                    "nistQuantumSecurityLevel": self.quantum_level,
                },
            })
        };
        json!({
            "type": "cryptographic-asset",
            "bom-ref": reference,
            "name": self.name,
            "cryptoProperties": crypto,
            "properties": properties,
        })
    }
}

/// The NIST category of a TLS key exchange group.
fn group_level(name: &str) -> QuantumLevel {
    if name.contains("MLKEM1024") {
        5
    } else if name.contains("MLKEM768") {
        3
    } else {
        0
    }
}

/// What the application uses, as built and configured. Without a
/// configuration the defaults apply.
pub fn inventory(config: Option<&Config>) -> Vec<CryptoAsset> {
    let network = config
        .and_then(|c| NetworkConfig::load(c).ok())
        .unwrap_or_default();
    let configured = |section: &str| config.is_some_and(|c| c.contains(section));
    let mut out = tls(network.post_quantum);
    out.extend(tokens_and_sessions(
        configured("auth.session"),
        only_ml_dsa_tokens(config),
    ));
    out.extend(proofs(
        configured("auth.passkeys"),
        configured("auth.dpop"),
        config.is_some_and(|c| {
            c.get_opt::<String>("auth.dpop.post_quantum")
                .is_ok_and(|v| v.as_deref() == Some("require"))
        }),
    ));
    out.extend(webhook_signatures(config));
    out.extend(hashes(configured("auth.api_keys")));
    #[cfg(feature = "tls")]
    out.extend(server_tls(config, network.post_quantum));
    #[cfg(feature = "encryption")]
    out.extend(field_encryption(config));
    if cfg!(feature = "pagination") {
        out.push(CryptoAsset::new(
            "AES-256-GCM (pagination cursors)",
            "ae",
            "sealing pagination cursors, bound to endpoint, caller and expiry",
            "pagination",
            5,
        ));
        out.push(CryptoAsset::new(
            "HKDF-SHA256 (pagination cursors)",
            "kdf",
            "a key per pagination cursor from the configured key",
            "pagination.keys",
            5,
        ));
    }
    if cfg!(feature = "audit-trail") {
        out.push(
            CryptoAsset::new(
                "ML-DSA-65",
                "signature",
                "signing the checkpoints of the audit trail",
                "audit_trail",
                3,
            )
            .detail("FIPS 204, keys from a 32-byte seed (`cargo-phurax audit-trail key`)"),
        );
        out.push(sha256(
            "chaining the audit trail records (each names the hash of the one before)",
            "audit_trail",
        ));
    }
    out.push(CryptoAsset::new(
        "OS random generator",
        "drbg",
        "session ids, API keys, nonces, WebSocket tickets",
        "core",
        5,
    ));
    let accepted: std::collections::BTreeMap<String, String> = config
        .and_then(|c| c.get_section("crypto.accept").ok())
        .unwrap_or_default();
    for asset in &mut out {
        if !asset.quantum_safe() {
            asset.accepted = accepted
                .get(asset.source)
                .filter(|reason| !reason.trim().is_empty())
                .cloned();
        }
    }
    out
}

/// Passkeys and DPoP: signatures made by the users' devices and clients.
fn proofs(passkeys: bool, dpop: bool, only_ml_dsa: bool) -> Vec<CryptoAsset> {
    let mut out = Vec::new();
    if cfg!(feature = "oidc") && passkeys {
        out.push(
            CryptoAsset::new(
                "ES256, EdDSA, RS256 (passkeys)",
                "signature",
                "verifying passkey (WebAuthn) logins",
                "auth.passkeys",
                0,
            )
            .waiting("authenticators and browsers offer no post-quantum passkeys yet"),
        );
    }
    if cfg!(feature = "oidc") && dpop {
        out.push(
            CryptoAsset::new(
                "ML-DSA-44, ML-DSA-65, ML-DSA-87 (DPoP proofs)",
                "signature",
                "verifying DPoP proofs with post-quantum signatures",
                "auth.dpop",
                // Of the weakest one accepted, ML-DSA-44.
                2,
            )
            .detail("RFC 9964; the client chooses the algorithm"),
        );
    }
    if cfg!(feature = "oidc") && dpop && !only_ml_dsa {
        out.push(
            CryptoAsset::new(
                "ES256, EdDSA, RS*, PS* (DPoP proofs)",
                "signature",
                "verifying DPoP proofs that bind access tokens to the client's key",
                "auth.dpop",
                0,
            )
            .external(
                "the clients sign: once all of them use ML-DSA keys (RFC 9964), set \
                 `post_quantum = \"require\"` under [auth.dpop]",
            ),
        );
    }
    out
}

/// Webhook signatures: HMAC withstands a quantum computer, Ed25519 does not.
fn webhook_signatures(config: Option<&Config>) -> Vec<CryptoAsset> {
    if !cfg!(feature = "webhooks") {
        return Vec::new();
    }
    let Some(config) = config else {
        return Vec::new();
    };
    let values = |key: &str| -> Vec<String> {
        let mut found = Vec::new();
        if let Ok(table) = config.get_section::<std::collections::BTreeMap<String, Value>>(key) {
            for entry in table.values() {
                let mut text = Vec::new();
                for field in ["secret", "secrets"] {
                    match &entry[field] {
                        Value::String(s) => text.push(s.clone()),
                        Value::Array(a) => {
                            text.extend(a.iter().filter_map(|v| v.as_str().map(String::from)));
                        }
                        _ => {}
                    }
                }
                found.extend(text);
            }
        }
        found
    };
    let outgoing = values("webhooks.endpoints");
    let incoming = values("webhooks.incoming");
    let all = || outgoing.iter().chain(&incoming);
    let mut out = Vec::new();
    if all().any(|s| s.starts_with("whsec_")) {
        out.push(CryptoAsset::new(
            "HMAC-SHA256",
            "mac",
            "webhook signatures with shared secrets (`whsec_`, v1)",
            "webhooks",
            5,
        ));
    }
    if outgoing.iter().any(|s| s.starts_with("whsk_")) {
        out.push(
            CryptoAsset::new(
                "Ed25519 (webhooks sent)",
                "signature",
                "signing webhooks with `whsk_` keys (v1a)",
                "webhooks.endpoints",
                0,
            )
            .fix(
                "sign with a `whsec_` secret (HMAC-SHA256, v1) where the receiver accepts it; \
                 Standard Webhooks has no post-quantum signature yet",
            ),
        );
    }
    if incoming.iter().any(|s| s.starts_with("whpk_")) {
        out.push(
            CryptoAsset::new(
                "Ed25519 (webhooks received)",
                "signature",
                "verifying webhooks signed with `whpk_` keys (v1a)",
                "webhooks.incoming",
                0,
            )
            .external("the sender signs with Ed25519; ask it for `whsec_` (HMAC) signatures"),
        );
    }
    out
}

const TLS_SOURCE: &str = "network.post_quantum";

/// Every outgoing TLS connection the framework opens: the protocol, its key
/// exchange groups, record encryption and certificate signatures.
fn tls(policy: PostQuantum) -> Vec<CryptoAsset> {
    let groups = policy.group_names();
    let suites: Vec<String> = phurax_core::tls_provider()
        .cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()))
        .collect();
    let fix = "set [network] post_quantum = \"require\" once every server the application \
               calls offers X25519MLKEM768 (or accept it in [crypto.accept] with the reason)";
    let (description, level) = match policy {
        PostQuantum::Prefer => ("post-quantum preferred, classical fallback", 0),
        PostQuantum::Require => ("post-quantum required", 3),
    };
    let mut out = vec![
        CryptoAsset::new(
            "TLS",
            "protocol",
            format!(
                "outgoing connections: identity provider, Vault, REST clients, LLM providers, \
                 OpenTelemetry, Cassandra; {description} (PostgreSQL, MySQL and NATS offer the \
                 same groups first but may fall back)"
            ),
            TLS_SOURCE,
            level,
        )
        .detail(format!(
            "key exchange: {}; cipher suites: {}",
            groups.join(", "),
            suites.join(", ")
        )),
    ];
    out.extend(groups.iter().map(|g| key_exchange(g)));
    for asset in &mut out {
        if !asset.quantum_safe() {
            asset.migration = Migration::Fix(fix.to_string());
        }
    }
    for (name, level) in [
        ("AES-256-GCM", 5),
        ("AES-128-GCM", 1),
        ("ChaCha20-Poly1305", 5),
    ] {
        out.push(CryptoAsset::new(
            name,
            "ae",
            "TLS record encryption",
            TLS_SOURCE,
            level,
        ));
    }
    out.push(
        CryptoAsset::new(
            "RSA, ECDSA, Ed25519 (certificates)",
            "signature",
            "verifying the servers' TLS certificates",
            "network.ca_certs",
            0,
        )
        .detail("depends on the certificates your servers and authorities issue")
        .external(
            "certificate authorities issue no post-quantum (ML-DSA) certificates for public use \
             yet",
        ),
    );
    out
}

/// `[server.tls]`: incoming TLS, the server certificate and, with mTLS,
/// the client certificates. Their algorithms are read from the PEM files when
/// they are present.
#[cfg(feature = "tls")]
fn server_tls(config: Option<&Config>, policy: PostQuantum) -> Vec<CryptoAsset> {
    use phurax_web::tls::{ClientAuth, TlsConfig, ml_dsa_variant};
    let Some(cfg) = config.and_then(|c| TlsConfig::load(c).ok().flatten()) else {
        return Vec::new();
    };
    let level = |variant: &str| match variant {
        "ML-DSA-44" => 2,
        "ML-DSA-65" => 3,
        _ => 5,
    };
    let (description, tls_level) = match policy {
        PostQuantum::Prefer => ("X25519MLKEM768 preferred, classical fallback", 0),
        PostQuantum::Require => ("X25519MLKEM768 required", 3),
    };
    let mut tls = CryptoAsset::new(
        "TLS (server)",
        "protocol",
        format!("incoming HTTP/1.1 and HTTP/2 connections; {description}"),
        "server.tls",
        tls_level,
    );
    if tls_level == 0 {
        tls = tls.fix(
            "set [network] post_quantum = \"require\" once every client offers X25519MLKEM768",
        );
    }
    let mut out = vec![tls];
    let certificate = |path: Option<&str>, purpose: &str, source: &'static str| match path
        .and_then(ml_dsa_variant)
    {
        Some(variant) => CryptoAsset::new(variant, "signature", purpose, source, level(variant))
            .detail("FIPS 204"),
        None => CryptoAsset::new(
            "RSA, ECDSA, Ed25519 (certificates)",
            "signature",
            purpose,
            source,
            0,
        )
        .detail("read from the PEM file; classical, or not readable here")
        .fix(
            "issue ML-DSA-65 certificates from an internal CA (`cargo-phurax pki ca`, \
                 `cargo-phurax pki issue`); for clients that cannot verify them yet (browsers) \
                 accept it in [crypto.accept] with the reason",
        ),
    };
    out.push(certificate(
        cfg.cert_file.as_deref(),
        "the server's TLS certificate",
        "server.tls.cert_file",
    ));
    if cfg.client_auth != ClientAuth::None {
        out.push(certificate(
            cfg.client_ca_file.as_deref(),
            "verifying client certificates (mTLS)",
            "server.tls.client_ca_file",
        ));
    }
    out
}

/// A TLS key exchange group: a hybrid KEM, or classical key agreement.
fn key_exchange(group: &str) -> CryptoAsset {
    let level = group_level(group);
    let (primitive, purpose) = if level > 0 {
        (
            "kem",
            "TLS key exchange, hybrid: protects recorded traffic against later decryption",
        )
    } else {
        (
            "key-agree",
            "TLS key exchange with servers that offer no post-quantum group",
        )
    };
    CryptoAsset::new(group, primitive, purpose, TLS_SOURCE, level)
}

/// Whether every identity provider is set to `post_quantum = "require"`.
fn only_ml_dsa_tokens(config: Option<&Config>) -> bool {
    let Some(oidc) = config.and_then(|c| c.get_section::<Value>("auth.oidc").ok()) else {
        return false;
    };
    let requires = |provider: &Value| provider["post_quantum"] == "require";
    let further = oidc["issuers"].as_object();
    requires(&oidc) && further.is_none_or(|all| all.values().all(requires))
}

/// Access token signatures and, with `[auth.session]`, browser sessions.
fn tokens_and_sessions(sessions: bool, only_ml_dsa: bool) -> Vec<CryptoAsset> {
    if !cfg!(feature = "oidc") {
        return Vec::new();
    }
    let mut out = vec![
        CryptoAsset::new(
            "ML-DSA-44, ML-DSA-65, ML-DSA-87",
            "signature",
            "verifying access tokens (JWT) with post-quantum signatures",
            "oidc",
            // Of the weakest one accepted, ML-DSA-44.
            2,
        )
        .detail("RFC 9964; the identity provider chooses the algorithm"),
    ];
    if !only_ml_dsa {
        out.push(
            CryptoAsset::new(
                "RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA",
                "signature",
                "verifying access tokens (JWT); HS* and none are refused",
                "oidc",
                0,
            )
            .detail("the identity provider chooses the algorithm")
            .external(
                "the identity provider signs: once it uses ML-DSA (RFC 9964), set \
                 `post_quantum = \"require\"` under [auth.oidc] and every \
                 [auth.oidc.issuers.<name>]",
            ),
        );
    }
    if sessions {
        out.push(CryptoAsset::new(
            "AES-256-GCM",
            "ae",
            "encrypting the tokens of browser sessions at rest",
            "auth.session",
            5,
        ));
        out.push(sha256(
            "session store keys, the session encryption key (derived from a 256-bit secret), PKCE S256",
            "auth.session",
        ));
    }
    out
}

/// SHA-256 where secrets or personal keys are stored only as hashes.
fn hashes(api_keys: bool) -> Vec<CryptoAsset> {
    let mut out = Vec::new();
    if cfg!(feature = "security") && api_keys {
        out.push(sha256(
            "storing API keys (244 random bits) only as hashes; compared in constant time",
            "auth.api_keys",
        ));
    }
    if cfg!(feature = "websockets") && cfg!(feature = "redis") {
        out.push(sha256(
            "WebSocket tickets in Redis are stored under their hash",
            "websockets",
        ));
    }
    if cfg!(feature = "redis") {
        out.push(sha256(
            "pseudonymous keys for rate limits, caches and token budgets in Redis",
            "redis",
        ));
    }
    out
}

/// Field encryption (`[encryption]`): the kinds of keys configured.
#[cfg(feature = "encryption")]
fn field_encryption(config: Option<&Config>) -> Vec<CryptoAsset> {
    let (symmetric, hybrid, index) = config
        .map(crate::encryption::Encryption::kinds)
        .unwrap_or((true, false, false));
    let mut out = vec![CryptoAsset::new(
        "AES-256-GCM",
        "ae",
        "field encryption: values sealed before they are stored, one key per value",
        "encryption",
        5,
    )];
    if symmetric {
        out.push(CryptoAsset::new(
            "HKDF-SHA256",
            "kdf",
            "field encryption: a key per value from the AES-256 key",
            "encryption.keys",
            5,
        ));
    }
    if hybrid {
        out.push(
            CryptoAsset::new(
                "ML-KEM-768 + X25519",
                "kem",
                "field encryption: hybrid key pairs; instances with only the public key seal",
                "encryption.keys",
                3,
            )
            .detail("ML-KEM-768 (FIPS 203) and X25519 combined with HKDF-SHA256"),
        );
    }
    if index {
        out.push(CryptoAsset::new(
            "HMAC-SHA256",
            "mac",
            "blind indexes for equality lookups on sealed columns",
            "encryption.index_key",
            5,
        ));
    }
    out
}

/// SHA-256: NIST category 2 against a quantum computer (Grover).
fn sha256(purpose: &str, source: &'static str) -> CryptoAsset {
    CryptoAsset::new("SHA-256", "hash", purpose, source, 2)
}

/// The inventory as a CycloneDX 1.6 BOM.
pub fn cbom(config: Option<&Config>, application: &str, version: &str) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": application,
                "version": version,
            },
            "tools": { "components": [{ "type": "application", "name": "phurax" }] },
        },
        "components": inventory(config)
            .iter()
            .map(CryptoAsset::to_cyclonedx)
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    fn config(toml: &str) -> Config {
        Config::from_toml_str(toml, Profile::Prod).unwrap()
    }

    #[test]
    fn the_tls_policy_decides_what_is_quantum_safe() {
        let prefer = inventory(None);
        let tls = &prefer[0];
        assert_eq!((tls.name.as_str(), tls.quantum_safe()), ("TLS", false));
        assert!(
            tls.detail
                .as_deref()
                .unwrap()
                .starts_with("key exchange: X25519MLKEM768, ")
        );
        let hybrid = prefer.iter().find(|a| a.name == "X25519MLKEM768").unwrap();
        assert_eq!((hybrid.primitive, hybrid.quantum_level), ("kem", 3));
        assert!(
            prefer
                .iter()
                .any(|a| a.name == "X25519" && !a.quantum_safe())
        );

        let require = inventory(Some(&config("[network]\npost_quantum = \"require\"")));
        assert!(require[0].quantum_safe());
        assert!(!require.iter().any(|a| a.name == "X25519"));
        assert!(require.iter().any(|a| a.name == "secp256r1MLKEM768"));
    }

    #[test]
    fn every_weak_asset_says_what_replacing_it_takes() {
        let all = inventory(Some(&config(
            "[auth.passkeys]\nenabled = true\n[auth.dpop]\nmode = \"require\"\n",
        )));
        for asset in &all {
            assert_eq!(
                asset.quantum_safe(),
                asset.migration == Migration::None,
                "{asset:?}"
            );
        }
        // Prefer: the TLS policy is the one thing this application can fix.
        let blocking: Vec<_> = all.iter().filter(|a| a.blocks_migration()).collect();
        assert!(!blocking.is_empty());
        assert!(blocking.iter().all(|a| a.source == "network.post_quantum"));
        let require = inventory(Some(&config("[network]\npost_quantum = \"require\"")));
        assert!(require.iter().all(|a| !a.blocks_migration()));
    }

    #[cfg(feature = "oidc")]
    #[test]
    fn classical_token_signatures_count_until_every_provider_requires_ml_dsa() {
        let provider = |name: &str, extra: &str| {
            format!("[auth.oidc{name}]\nissuer = \"https://idp{name}.example\"\n{extra}\n")
        };
        let require = "post_quantum = \"require\"";
        let weak = |toml: &str| {
            let all = inventory(Some(&config(toml)));
            assert!(all.iter().any(|a| a.source == "oidc" && a.quantum_safe()));
            all.into_iter()
                .find(|a| a.source == "oidc" && !a.quantum_safe())
        };
        let default = weak(&provider("", "")).unwrap();
        assert_eq!(default.migration.kind(), "external");
        assert_eq!(weak(&provider("", require)), None);
        let partner = |extra| provider("", require) + &provider(".issuers.partner", extra);
        assert!(weak(&partner("")).is_some());
        assert_eq!(weak(&partner(require)), None);
    }

    #[cfg(feature = "oidc")]
    #[test]
    fn classical_dpop_proofs_count_until_ml_dsa_is_required() {
        let dpop = |toml: &str| -> Vec<CryptoAsset> {
            let all = inventory(Some(&config(toml)));
            all.into_iter()
                .filter(|a| a.source == "auth.dpop")
                .collect()
        };
        let default = dpop("[auth.dpop]\nmode = \"require\"\n");
        assert_eq!(default.len(), 2);
        assert!(default[0].quantum_safe());
        assert_eq!(default[1].migration.kind(), "external");
        let require = dpop("[auth.dpop]\npost_quantum = \"require\"\n");
        assert_eq!(require.len(), 1);
        assert!(require[0].quantum_safe());
    }

    #[cfg(feature = "webhooks")]
    #[test]
    fn webhook_signatures() {
        let all = inventory(Some(&config(
            "[webhooks.endpoints.billing]\nurl = \"https://b.example/hook\"\nsecret = \"whsk_x\"\n\
             [webhooks.endpoints.shop]\nurl = \"https://s.example/hook\"\nsecret = \"whsec_x\"\n\
             [webhooks.incoming.psp]\nsecrets = [\"whpk_y\"]\n",
        )));
        let find = |name: &str| all.iter().find(|a| a.name == name).unwrap();
        assert!(find("HMAC-SHA256").quantum_safe());
        assert!(find("Ed25519 (webhooks sent)").blocks_migration());
        let received = find("Ed25519 (webhooks received)");
        assert_eq!(received.migration.kind(), "external");
        assert!(!received.blocks_migration());
    }

    #[test]
    fn accepted_with_a_reason() {
        let accepted = inventory(Some(&config(
            "[crypto.accept]\n\"network.post_quantum\" = \"the payment provider has no ML-KEM before Q3\"\n",
        )));
        assert!(accepted.iter().all(|a| !a.blocks_migration()));
        let tls = &accepted[0];
        assert!(tls.accepted.as_deref().unwrap().contains("Q3"));
        let bom = tls.to_cyclonedx();
        let props = bom["properties"].to_string();
        assert!(
            props.contains("phurax:accepted") && props.contains("\"fix\""),
            "{props}"
        );
        // An empty reason accepts nothing.
        let empty = inventory(Some(&config(
            "[crypto.accept]\n\"network.post_quantum\" = \" \"\n",
        )));
        assert!(empty.iter().any(CryptoAsset::blocks_migration));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn server_certificates_count_by_their_algorithm() {
        let dir = std::env::temp_dir().join(format!("phurax-cbom-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |file: &str, alg: &'static rcgen::SignatureAlgorithm| {
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let path = dir.join(file);
            std::fs::write(&path, cert.pem()).unwrap();
            path.to_str().unwrap().replace('\\', "/")
        };
        let pq = write("pq.crt", &rcgen::PKCS_ML_DSA_65);
        let classic = write("classic.crt", &rcgen::PKCS_ECDSA_P256_SHA256);
        let assets = inventory(Some(&config(&format!(
            "[server.tls]\ncert_file = \"{pq}\"\nkey_file = \"k\"\nclient_ca_file = \"{classic}\"\n\
             client_auth = \"require\"\n"
        ))));
        let find = |source: &str| assets.iter().find(|a| a.source == source).unwrap();
        let server = find("server.tls.cert_file");
        assert_eq!(
            (server.name.as_str(), server.quantum_level),
            ("ML-DSA-65", 3)
        );
        let clients = find("server.tls.client_ca_file");
        assert_eq!(clients.quantum_level, 0);
        assert!(clients.blocks_migration(), "{clients:?}");
        assert!(find("server.tls").blocks_migration(), "classical fallback");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_bom_is_cyclonedx() {
        let bom = cbom(None, "shop", "1.2.0");
        assert_eq!(bom["specVersion"], "1.6");
        let components = bom["components"].as_array().unwrap();
        assert!(
            components
                .iter()
                .all(|c| c["type"] == "cryptographic-asset")
        );
        let kem = components
            .iter()
            .find(|c| c["name"] == "X25519MLKEM768")
            .unwrap();
        assert_eq!(
            kem["cryptoProperties"]["algorithmProperties"]["primitive"],
            "kem"
        );
        assert_eq!(
            kem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            3
        );
        let refs: std::collections::BTreeSet<_> = components
            .iter()
            .map(|c| c["bom-ref"].to_string())
            .collect();
        assert_eq!(refs.len(), components.len(), "bom-refs are unique");
    }
}
