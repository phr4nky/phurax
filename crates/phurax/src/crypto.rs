//! The crypto inventory: every cryptographic algorithm and protocol the
//! framework uses in this application, what for, and whether it withstands a
//! quantum computer. `cargo phurax cbom` writes it as a CycloneDX 1.6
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
        }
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
    let has = |section: &str| config.is_some_and(|c| c.contains(section));
    let mut out = Vec::new();

    // TLS: every outgoing connection the framework opens.
    let policy = match network.post_quantum {
        PostQuantum::Prefer => "post-quantum preferred, classical fallback",
        PostQuantum::Require => "post-quantum required",
    };
    let groups = network.post_quantum.group_names();
    let provider = phurax_core::tls_provider();
    let suites: Vec<String> = provider
        .cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()))
        .collect();
    let tls_level = if network.post_quantum == PostQuantum::Require {
        3
    } else {
        0
    };
    out.push(
        CryptoAsset::new(
            "TLS",
            "protocol",
            format!(
                "outgoing connections: identity provider, Vault, REST clients, LLM providers, \
                 OpenTelemetry, Cassandra; {policy} (PostgreSQL, MySQL and NATS offer the same \
                 groups first but may fall back)"
            ),
            "network.post_quantum",
            tls_level,
        )
        .detail(format!(
            "key exchange: {}; cipher suites: {}",
            groups.join(", "),
            suites.join(", ")
        )),
    );
    for g in &groups {
        let purpose = if group_level(g) > 0 {
            "TLS key exchange, hybrid: protects recorded traffic against later decryption"
        } else {
            "TLS key exchange with servers that offer no post-quantum group"
        };
        let primitive = if group_level(g) > 0 {
            "kem"
        } else {
            "key-agree"
        };
        out.push(CryptoAsset::new(
            g.clone(),
            primitive,
            purpose,
            "network.post_quantum",
            group_level(g),
        ));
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
            "network.post_quantum",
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
        .detail("depends on the certificates your servers and authorities issue"),
    );

    if cfg!(feature = "oidc") {
        out.push(
            CryptoAsset::new(
                "RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA",
                "signature",
                "verifying access tokens (JWT); HS* and none are refused",
                "oidc",
                0,
            )
            .detail(
                "the identity provider chooses the algorithm; post-quantum JWT signatures \
                 (ML-DSA) are not standardised yet",
            ),
        );
        if has("auth.session") {
            out.push(CryptoAsset::new(
                "AES-256-GCM",
                "ae",
                "encrypting the tokens of browser sessions at rest",
                "auth.session",
                5,
            ));
            out.push(CryptoAsset::new(
                "SHA-256",
                "hash",
                "session store keys, the session encryption key (derived from a 256-bit secret), PKCE S256",
                "auth.session",
                2,
            ));
        }
    }
    if cfg!(feature = "security") && has("auth.api_keys") {
        out.push(CryptoAsset::new(
            "SHA-256",
            "hash",
            "storing API keys (244 random bits) only as hashes; compared in constant time",
            "auth.api_keys",
            2,
        ));
    }
    if cfg!(feature = "websockets") && cfg!(feature = "redis") {
        out.push(CryptoAsset::new(
            "SHA-256",
            "hash",
            "WebSocket tickets in Redis are stored under their hash",
            "websockets",
            2,
        ));
    }
    if cfg!(feature = "redis") {
        out.push(CryptoAsset::new(
            "SHA-256",
            "hash",
            "pseudonymous keys for rate limits, caches and token budgets in Redis",
            "redis",
            2,
        ));
    }
    out.push(CryptoAsset::new(
        "OS random generator",
        "drbg",
        "session ids, API keys, nonces, WebSocket tickets",
        "core",
        5,
    ));
    out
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
