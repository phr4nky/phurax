//! The register of third-party providers: every service outside the
//! application it connects to (APIs, LLM providers, databases, caches,
//! brokers, identity providers, secret stores, mail and telemetry servers,
//! webhook targets), read from the configuration of a profile, for
//! outsourcing, supply-chain and vendor reviews (`cargo-phurax third-parties`).
//!
//! Endpoints are reduced to scheme, host and port: never credentials, paths
//! or query strings. What the configuration cannot know is described per host
//! under `[third_parties."host"]`:
//!
//! ```toml
//! [third_parties."api.anthropic.com"]
//! provider = "Anthropic PBC"
//! critical = true                    # the application cannot work without it
//! contract = "MSA-2026-17"
//! exit_plan = "fallback to the local model, see runbook 12"
//! data = ["prompts", "personal data (redacted)"]
//! ```

use std::collections::{BTreeMap, BTreeSet};

use phurax_core::Config;
use serde::Deserialize;
use serde_json::{Value, json};

/// A service outside the application that it connects to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThirdParty {
    /// Unique within the register: `<kind>:<config name>`.
    pub id: String,
    /// `api`, `llm`, `database`, `cache`, `broker`, `identity`, `secrets`,
    /// `mail`, `telemetry` or `webhook`.
    pub kind: &'static str,
    /// The host (without port): the key of `[third_parties."host"]`.
    pub host: String,
    /// `scheme://host:port`, without credentials, path or query.
    pub endpoint: String,
    /// The configuration key it comes from.
    pub source: String,
    /// What uses it besides its own key (`mcp_clients.tickets`, …).
    pub used_by: Vec<String>,
}

impl ThirdParty {
    /// Whether the connection is not encrypted: its scheme is a plaintext
    /// one and the host is another machine.
    pub fn plaintext(&self) -> bool {
        self.tls() == Some(false) && !self.local()
    }

    /// Whether the scheme encrypts: `Some(true)` for TLS schemes (`https`,
    /// `rediss`, `tls`, …), `Some(false)` for plaintext ones (`http`,
    /// `redis`, `amqp`, …) and `None` where only driver options decide
    /// (databases, Kafka): those are not reported as encrypted.
    pub fn tls(&self) -> Option<bool> {
        transport(&self.endpoint)
    }

    fn local(&self) -> bool {
        matches!(
            self.host.as_str(),
            "localhost" | "127.0.0.1" | "::1" | "[::1]"
        )
    }
}

/// See [`ThirdParty::tls`].
fn transport(endpoint: &str) -> Option<bool> {
    match endpoint.split("://").next().unwrap_or("") {
        "https" | "rediss" | "tls" | "smtps" | "wss" | "amqps" | "mqtts" | "ldaps" => Some(true),
        "http" | "redis" | "nats" | "smtp" | "ws" | "mongodb" | "amqp" | "mqtt" | "ldap"
        | "ftp" => Some(false),
        _ => None,
    }
}

/// `[third_parties."host"]`: what the configuration cannot know.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Provider {
    /// Who provides it (the legal entity).
    pub provider: Option<String>,
    /// The application cannot work without it.
    pub critical: bool,
    /// The contract or agreement reference.
    pub contract: Option<String>,
    /// How the application goes on without it.
    pub exit_plan: Option<String>,
    /// Where it runs (country or region).
    pub location: Option<String>,
    /// What data it receives.
    pub data: Vec<String>,
}

/// A finding of [`findings`]: `error` fails `cargo-phurax third-parties
/// --check`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    /// `error` or `note`.
    pub level: &'static str,
    /// The host or key it is about.
    pub subject: String,
    /// What to do.
    pub message: String,
}

/// `scheme://host:port` and the host, from a URL or `host[:port]`.
fn endpoint(raw: &str, default_scheme: &str) -> Option<(String, String)> {
    let raw = raw.trim();
    // Only a valid scheme (RFC 3986: a letter, then letters, digits, `+`,
    // `-`, `.`) counts: in `app:1234,nats://u@host` the `://` is part of a
    // password, and the text before it must not become the scheme.
    let valid = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    };
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) if valid(s) => (s.to_ascii_lowercase(), r),
        _ => (default_scheme.to_string(), raw),
    };
    // Credentials go first, up to the last `@`: a password may contain `/`,
    // `?` or `#`, so cutting at those first would leak its beginning. An `@`
    // in a path only costs a wrong host, never a leaked secret.
    let rest = rest.rsplit('@').next().unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next().map(|h| format!("{h}]"))?
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return None;
    }
    Some((format!("{scheme}://{authority}"), host.to_ascii_lowercase()))
}

/// The servers of a comma-separated list (`messaging.url`). A password may
/// contain `,` and after it anything, even `<scheme>://…@`, so a list such
/// as `nats://app:1234,nats://x@host:4222` may be one URL whose password is
/// `1234,nats://x`: no piece before the last `@` of the list can be told
/// apart from a part of a password. Fail closed:
/// - every piece up to the last piece that holds an `@` (after its scheme)
///   is one entry, which [`endpoint`] cuts at its last `@`;
/// - every piece after it is a server of its own (it cannot belong to a
///   password, as no `@` follows it).
///
/// A list in which several servers carry credentials
/// (`nats://u:p@a:4222,nats://u:p@b:4222`) therefore lists only the last
/// of them; put the credentials into `[messaging.nats]` (`token`, `user`
/// and `password`) or `[messaging.kafka]` (`sasl.*`) to have every server
/// listed.
fn servers(list: &str) -> Vec<String> {
    let pieces: Vec<&str> = list.split(',').collect();
    let has_credentials = |p: &str| p.split_once("://").map_or(p, |(_, r)| r).contains('@');
    let Some(last) = pieces.iter().rposition(|p| has_credentials(p)) else {
        return pieces.into_iter().map(str::to_string).collect();
    };
    let mut out = vec![pieces[..=last].join(",")];
    out.extend(pieces[last + 1..].iter().map(|p| p.to_string()));
    out
}

fn table(config: &Config, key: &str) -> BTreeMap<String, Value> {
    config
        .get_opt::<BTreeMap<String, Value>>(key)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn text(config: &Config, key: &str) -> Option<String> {
    config.get_opt::<String>(key).ok().flatten()
}

/// The third parties the configuration of a profile connects to, in a stable
/// order.
pub fn inventory(config: &Config) -> Vec<ThirdParty> {
    let mut out = Vec::new();
    let mut add = |kind: &'static str, name: &str, raw: &str, scheme: &str, source: String| {
        if let Some((endpoint, host)) = endpoint(raw, scheme) {
            out.push(ThirdParty {
                id: format!("{kind}:{name}"),
                kind,
                host,
                endpoint,
                source,
                used_by: Vec::new(),
            });
        }
    };

    // Databases: a local SQLite file is no third party.
    if let Some(url) = text(config, "db.url")
        && !url.starts_with("sqlite:")
    {
        add("database", "db", &url, "tcp", "db.url".into());
    }
    if let Some(url) = text(config, "redis.url") {
        add("cache", "redis", &url, "redis", "redis.url".into());
    }
    if let Some(url) = text(config, "messaging.url") {
        let broker = text(config, "messaging.broker").unwrap_or_else(|| "broker".into());
        for (i, one) in servers(&url).iter().enumerate() {
            let name = if i == 0 {
                broker.clone()
            } else {
                format!("{broker}-{i}")
            };
            add("broker", &name, one, &broker, "messaging.url".into());
        }
    }
    if let Some(issuer) = text(config, "auth.oidc.issuer") {
        add(
            "identity",
            "oidc",
            &issuer,
            "https",
            "auth.oidc.issuer".into(),
        );
    }
    if let Some(address) = text(config, "secrets.vault.address") {
        add(
            "secrets",
            "vault",
            &address,
            "https",
            "secrets.vault.address".into(),
        );
    }
    if let Some(host) = text(config, "mailer.host") {
        let port = config.get_opt::<u16>("mailer.port").ok().flatten();
        let raw = port.map_or(host.clone(), |p| format!("{host}:{p}"));
        add("mail", "smtp", &raw, "smtp", "mailer.host".into());
    }
    if let Some(url) = text(config, "otel.endpoint") {
        add("telemetry", "otlp", &url, "http", "otel.endpoint".into());
    }
    if let Some(url) = text(config, "security_events.url") {
        add(
            "siem",
            "security-events",
            &url,
            "https",
            "security_events.url".into(),
        );
    }
    for (name, v) in table(config, "rest_clients") {
        if let Some(url) = v["base_url"].as_str() {
            add(
                "api",
                &name,
                url,
                "https",
                format!("rest_clients.{name}.base_url"),
            );
        }
        if let Some(url) = v["auth"]["token_url"].as_str() {
            add(
                "identity",
                &format!("{name}-token"),
                url,
                "https",
                format!("rest_clients.{name}.auth.token_url"),
            );
        }
    }
    for (name, v) in table(config, "llm.models") {
        let provider = v["provider"].as_str().unwrap_or("");
        let default = match provider {
            "anthropic" => "https://api.anthropic.com",
            "openai" => "https://api.openai.com",
            "voyage" => "https://api.voyageai.com",
            _ => "",
        };
        let url = v["base_url"].as_str().unwrap_or(default);
        if provider != "mock" && !url.is_empty() {
            add("llm", &name, url, "https", format!("llm.models.{name}"));
        }
    }
    for (name, v) in table(config, "webhooks.endpoints") {
        if let Some(url) = v["url"].as_str() {
            add(
                "webhook",
                &name,
                url,
                "https",
                format!("webhooks.endpoints.{name}.url"),
            );
        }
    }

    // What reaches a REST client through MCP or A2A.
    for section in ["mcp_clients", "a2a_clients"] {
        for (name, v) in table(config, section) {
            if let Some(client) = v["client"].as_str()
                && let Some(p) = out.iter_mut().find(|p| p.id == format!("api:{client}"))
            {
                p.used_by.push(format!("{section}.{name}"));
            }
        }
    }
    out
}

/// `[third_parties."host"]`, by host.
pub fn providers(config: &Config) -> Result<BTreeMap<String, Provider>, phurax_core::Error> {
    Ok(config
        .get_opt::<BTreeMap<String, Provider>>("third_parties")?
        .unwrap_or_default())
}

/// What a vendor review asks about first. Errors: a host nobody described
/// (who provides it?), a critical one without contract or exit plan, an
/// unencrypted connection to another machine. Notes: descriptions of hosts
/// the application does not use.
pub fn findings(parties: &[ThirdParty], described: &BTreeMap<String, Provider>) -> Vec<Finding> {
    let mut out = Vec::new();
    let hosts: BTreeSet<&str> = parties.iter().map(|p| p.host.as_str()).collect();
    for host in &hosts {
        let subject = host.to_string();
        match described.get(*host) {
            None => out.push(Finding {
                level: "error",
                subject,
                message: format!(
                    "who provides it? add [third_parties.\"{host}\"] provider = \"…\" (and \
                     critical = true if the application cannot work without it)"
                ),
            }),
            Some(p) => {
                if p.provider.as_deref().unwrap_or("").trim().is_empty() {
                    out.push(Finding {
                        level: "error",
                        subject: subject.clone(),
                        message: format!("set [third_parties.\"{host}\"] provider = \"…\""),
                    });
                }
                if p.critical && (p.contract.is_none() || p.exit_plan.is_none()) {
                    out.push(Finding {
                        level: "error",
                        subject,
                        message: format!(
                            "a critical provider needs contract and exit_plan in \
                             [third_parties.\"{host}\"]: the agreement, and how the application \
                             goes on without it"
                        ),
                    });
                }
            }
        }
    }
    for p in parties.iter().filter(|p| p.plaintext()) {
        out.push(Finding {
            level: "error",
            subject: p.host.clone(),
            message: format!(
                "{} connects without encryption ({}): use the TLS scheme (https, rediss, tls, \
                 smtps)",
                p.source, p.endpoint
            ),
        });
    }
    for host in described.keys() {
        if !hosts.contains(host.as_str()) {
            out.push(Finding {
                level: "note",
                subject: host.clone(),
                message: "described in [third_parties], but this profile does not connect to it"
                    .into(),
            });
        }
    }
    out
}

/// The register as CycloneDX 1.6 services (one per connection).
pub fn to_cyclonedx(parties: &[ThirdParty], described: &BTreeMap<String, Provider>) -> Vec<Value> {
    parties
        .iter()
        .map(|p| {
            let d = described.get(&p.host).cloned().unwrap_or_default();
            let mut properties = vec![
                json!({"name": "phurax:kind", "value": p.kind}),
                json!({"name": "phurax:source", "value": p.source}),
                json!({"name": "phurax:critical", "value": d.critical.to_string()}),
            ];
            for (name, value) in [
                ("phurax:contract", &d.contract),
                ("phurax:exit-plan", &d.exit_plan),
                ("phurax:location", &d.location),
            ] {
                if let Some(v) = value {
                    properties.push(json!({"name": name, "value": v}));
                }
            }
            if !p.used_by.is_empty() {
                properties.push(json!({"name": "phurax:used-by", "value": p.used_by.join(",")}));
            }
            let mut service = json!({
                "bom-ref": p.id,
                "name": p.host,
                "group": p.kind,
                "endpoints": [p.endpoint],
                "x-trust-boundary": true,
                "data": d.data.iter().map(|c| json!({"flow": "bi-directional", "classification": c})).collect::<Vec<_>>(),
                "properties": properties,
            });
            if let Some(provider) = d.provider {
                service["provider"] = json!({"name": provider});
            }
            service
        })
        .collect()
}

/// The register of the configuration in `PHURAX_PROFILE`, for
/// `cargo-phurax third-parties`.
pub(crate) fn report(config: Option<&Config>) -> Value {
    let Some(config) = config else {
        return json!({"error": "the configuration does not load"});
    };
    let described = match providers(config) {
        Ok(d) => d,
        Err(e) => return json!({"error": e.to_string()}),
    };
    let parties = inventory(config);
    json!({
        "services": to_cyclonedx(&parties, &described),
        "findings": findings(&parties, &described),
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
    fn endpoints_never_carry_credentials_or_paths() {
        let (e, h) = endpoint(
            "postgres://app:s3cret@db.example.com:5432/orders?sslmode=require",
            "tcp",
        )
        .unwrap();
        assert_eq!(
            (e.as_str(), h.as_str()),
            ("postgres://db.example.com:5432", "db.example.com")
        );
        let (e, h) = endpoint("kafka-1.internal:9092", "kafka").unwrap();
        assert_eq!(
            (e.as_str(), h.as_str()),
            ("kafka://kafka-1.internal:9092", "kafka-1.internal")
        );
        let (e, _) = endpoint("https://user@[::1]:8443/x", "https").unwrap();
        assert_eq!(e, "https://[::1]:8443");
        assert!(endpoint("", "https").is_none());
        assert!(endpoint("https://", "https").is_none());
        assert!(endpoint("https://user:pw@", "https").is_none());
        // `://` inside a password is no scheme.
        let (e, _) = endpoint("app:12,34://x@db.example.com:5432", "tcp").unwrap();
        assert_eq!(e, "tcp://db.example.com:5432");
    }

    #[test]
    fn messaging_passwords_with_commas_never_leak() {
        let hosts = |url: &str| -> Vec<(String, String)> {
            let c = config(&format!(
                "[messaging]\nbroker = \"nats\"\nurl = \"{url}\"\n"
            ));
            inventory(&c)
                .into_iter()
                .filter(|p| p.kind == "broker")
                .map(|p| (p.endpoint, p.host))
                .collect()
        };
        for url in [
            "nats://app:MARK,ER@nats.internal:4222",
            "nats://app:MA,RK,ER@nats.internal:4222",
            "nats://app:MARK,ER@nats.internal:4222,nats://other.internal:4222",
            "nats://other.internal:4222,nats://app:MARK,ER@nats.internal:4222",
            // A delimiter after the comma (K54 bypass).
            "nats://app:MARK,ER/XX@nats.internal:4222",
            "nats://app:MARK,ER?XX@nats.internal:4222",
            "nats://app:MARK,ER#XX@nats.internal:4222",
            "nats://app:MA,RK/E,R@nats.internal:4222",
            "nats://app:MARK,ER://XX@nats.internal:4222",
            "nats://app:MARK,ER/XX@nats.internal:4222,nats://other.internal:4222",
            // A password that starts like `host:port` and continues with a
            // URL holding credentials.
            "nats://app:1234MA,nats://ER@nats.internal:4222",
            "nats://app:1234,nats://MAER@nats.internal:4222",
            "app:1234,nats://MA:ER@nats.internal:4222",
            "nats://app:1234,MA:ER@nats.internal:4222",
            "nats://app:1234,nats://MA,ER@x:1,nats://y@nats.internal:4222",
            "nats://other.internal:4222,nats://app:1234,nats://MAER@nats.internal:4222",
        ] {
            let found = hosts(url);
            let text = format!("{found:?}");
            assert!(
                !text.contains("MA")
                    && !text.contains("ER")
                    && !text.contains("app")
                    && !text.contains("1234"),
                "{url}: {text}"
            );
            assert!(
                found.iter().any(|(_, h)| h == "nats.internal"),
                "{url}: {text}"
            );
        }
        // Plain lists keep every server.
        assert_eq!(
            servers("kafka-1:9092,kafka-2:9092,kafka-3:9092"),
            vec!["kafka-1:9092", "kafka-2:9092", "kafka-3:9092"]
        );
        assert_eq!(
            servers("nats://u:p@a:4222,b:4222"),
            vec!["nats://u:p@a:4222", "b:4222"]
        );
        assert_eq!(
            servers("nats://a:4222,nats://u:p@b:4222,nats://c:4222"),
            vec!["nats://a:4222,nats://u:p@b:4222", "nats://c:4222"]
        );
    }

    #[test]
    fn passwords_with_delimiters_never_leak() {
        for raw in [
            "postgres://app:abc/def@db.example.com:5432/orders",
            "postgres://app:abc?def@db.example.com:5432/orders",
            "postgres://app:abc#def@db.example.com:5432/orders",
            "postgres://app:a@b/c?d#e@db.example.com:5432/orders?x=y",
            "app:abc/def@db.example.com:5432",
        ] {
            let (e, h) = endpoint(raw, "postgres").unwrap();
            assert_eq!(
                (e.as_str(), h.as_str()),
                ("postgres://db.example.com:5432", "db.example.com"),
                "{raw}"
            );
            assert!(!e.contains("abc") && !e.contains("app"), "{raw}: {e}");
        }
    }

    #[test]
    fn unknown_schemes_are_not_reported_as_encrypted() {
        let party = |endpoint: &str| ThirdParty {
            id: "x:y".into(),
            kind: "database",
            host: "db.example.com".into(),
            endpoint: endpoint.into(),
            source: "db.url".into(),
            used_by: Vec::new(),
        };
        assert_eq!(party("https://db.example.com").tls(), Some(true));
        assert_eq!(party("amqp://db.example.com").tls(), Some(false));
        assert!(party("amqp://db.example.com").plaintext());
        assert_eq!(party("oracle://db.example.com").tls(), None);
        assert_eq!(party("kafka://db.example.com:9092").tls(), None);
        assert!(!party("oracle://db.example.com").plaintext());
        let mut local = party("http://localhost:8080");
        local.host = "localhost".into();
        assert!(!local.plaintext());
    }

    #[test]
    fn the_register_lists_every_connection() {
        let c = config(
            r#"
[db]
url = "postgres://app:pw@db.example.com/orders"
[redis]
url = "rediss://cache.example.com:6380"
[messaging]
broker = "kafka"
url = "k1.example.com:9093,k2.example.com:9093"
[auth.oidc]
issuer = "https://idp.example.com/realms/main"
audience = "orders"
[rest_clients.tickets]
base_url = "https://tickets.example.com/api"
[mcp_clients.tickets]
client = "tickets"
tools = ["search"]
[llm.models.claude]
provider = "anthropic"
model = "claude-opus-5-5"
[llm.models.test]
provider = "mock"
model = "m"
[webhooks.endpoints.billing]
url = "https://billing.example.com/hooks"
[otel]
endpoint = "http://otel-collector.example.com:4318"
[security_events]
sink = "http"
url = "https://siem.example.com:8088/ocsf"
"#,
        );
        let parties = inventory(&c);
        let ids: Vec<&str> = parties.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "database:db",
                "cache:redis",
                "broker:kafka",
                "broker:kafka-1",
                "identity:oidc",
                "telemetry:otlp",
                "siem:security-events",
                "api:tickets",
                "llm:claude",
                "webhook:billing"
            ]
        );
        let tickets = parties.iter().find(|p| p.id == "api:tickets").unwrap();
        assert_eq!(tickets.used_by, ["mcp_clients.tickets"]);
        assert_eq!(tickets.endpoint, "https://tickets.example.com");
        let all = format!("{parties:?}");
        assert!(
            !all.contains(":pw@") && !all.contains("/orders") && !all.contains(".com/api"),
            "{all}"
        );
        // The collector is reached in plain HTTP on another machine.
        assert!(
            parties
                .iter()
                .find(|p| p.kind == "telemetry")
                .unwrap()
                .plaintext()
        );
        assert!(
            !parties
                .iter()
                .find(|p| p.kind == "cache")
                .unwrap()
                .plaintext()
        );
    }

    #[test]
    fn findings_ask_who_provides_it() {
        let c = config(
            r#"
[rest_clients.pay]
base_url = "https://api.pay.example"
[rest_clients.maps]
base_url = "http://maps.example"
[third_parties."api.pay.example"]
provider = "Pay Ltd"
critical = true
contract = "C-1"
[third_parties."old.example"]
provider = "Gone Inc"
"#,
        );
        let parties = inventory(&c);
        let described = providers(&c).unwrap();
        let f = findings(&parties, &described);
        let has = |subject: &str, text: &str| {
            f.iter()
                .any(|f| f.subject == subject && f.message.contains(text))
        };
        assert!(has("api.pay.example", "exit_plan"));
        assert!(has("maps.example", "who provides it"));
        assert!(has("maps.example", "without encryption"));
        assert!(has("old.example", "does not connect"));
        assert_eq!(f.iter().filter(|f| f.level == "error").count(), 3, "{f:?}");

        let services = to_cyclonedx(&parties, &described);
        let pay = services.iter().find(|s| s["bom-ref"] == "api:pay").unwrap();
        assert_eq!(pay["provider"]["name"], "Pay Ltd");
        assert_eq!(pay["endpoints"][0], "https://api.pay.example");
        assert!(pay["properties"].to_string().contains("C-1"));
    }

    #[test]
    fn local_files_are_no_third_party() {
        let c = config("[db]\nurl = \"sqlite://orders.db\"\n");
        assert!(inventory(&c).is_empty());
        assert!(findings(&[], &BTreeMap::new()).is_empty());
    }
}
