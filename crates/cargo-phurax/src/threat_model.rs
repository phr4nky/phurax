//! `cargo-phurax threat-model`: a STRIDE threat model derived from what the
//! built application reports about itself (`PHURAX_PRINT_ROUTES=1`): its
//! entry points with their access rules, the effective hardening of a
//! profile, third parties, LLM use and agents. Regenerated on every run, so
//! it cannot drift from the code the way a wiki page does.
//!
//! The model is a table of [`RULES`]. Each rule looks at the [`Facts`] and
//! returns findings: `MITIGATED` names the control Phurax enforces and where
//! it comes from, `PARTIAL` and `OPEN` name the fix (the attribute or
//! configuration key to add). `--check` fails on `OPEN` threats rated high.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use serde_json::{Value, json};

/// STRIDE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stride {
    Spoofing,
    Tampering,
    Repudiation,
    InformationDisclosure,
    DenialOfService,
    ElevationOfPrivilege,
}

impl Stride {
    fn name(self) -> &'static str {
        match self {
            Stride::Spoofing => "Spoofing",
            Stride::Tampering => "Tampering",
            Stride::Repudiation => "Repudiation",
            Stride::InformationDisclosure => "Information disclosure",
            Stride::DenialOfService => "Denial of service",
            Stride::ElevationOfPrivilege => "Elevation of privilege",
        }
    }
}

/// How a threat stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// Nothing stops it yet.
    Open,
    /// A control helps, but not completely or not everywhere.
    Partial,
    /// A Phurax control stops it.
    Mitigated,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Status::Open => "OPEN",
            Status::Partial => "PARTIAL",
            Status::Mitigated => "MITIGATED",
        }
    }
}

/// How bad it is if the threat comes true.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    fn name(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

/// What a rule found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// What it applies to: `POST /api/users`, `agent:triage`, a host, …
    pub subject: String,
    pub status: Status,
    pub severity: Severity,
    /// The threat in one sentence.
    pub threat: String,
    /// The control in place (empty when there is none).
    pub control: String,
    /// What to add (empty when mitigated).
    pub fix: String,
}

/// A rule of the threat model: one STRIDE category for one kind of element.
pub struct Rule {
    /// Stable identifier, e.g. `D-PUBLIC`.
    pub id: &'static str,
    pub stride: Stride,
    /// The element or entry point category it is about.
    pub element: &'static str,
    pub eval: fn(&Facts) -> Vec<Finding>,
}

/// A threat in the model: a rule's findings with the same outcome, merged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Threat {
    /// `T01`, `T02`, … in the order of the model.
    pub id: String,
    pub rule: &'static str,
    pub stride: Stride,
    pub element: &'static str,
    pub subjects: Vec<String>,
    pub status: Status,
    pub severity: Severity,
    pub threat: String,
    pub control: String,
    pub fix: String,
}

/// An endpoint (HTTP or gRPC) as the application reports it.
#[derive(Clone, Debug, Default)]
pub struct Route {
    pub method: String,
    pub path: String,
    /// `public`, `signed_url`, `authenticated`, `roles` or `permissions`.
    pub access: String,
    pub access_values: Vec<String>,
    pub audited: bool,
    pub rate_limit: Option<String>,
    /// Type names of the handler's parameters; `None` from an older phurax.
    pub inputs: Option<Vec<String>>,
    pub validated: bool,
}

impl Route {
    /// Reachable without logging in: `#[permit_all]`, and `#[signed_url]`,
    /// whose link works for whoever holds it.
    fn public(&self) -> bool {
        matches!(self.access.as_str(), "public" | "signed_url")
    }
    fn changes_state(&self) -> bool {
        matches!(self.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
    }
    fn takes(&self, input: &str) -> bool {
        self.inputs.iter().flatten().any(|i| i == input)
    }
    fn label(&self) -> String {
        format!("{} {}", self.method, self.path)
    }
}

/// A named thing with an access rule: MCP tool, resource, prompt or GraphQL
/// field.
#[derive(Clone, Debug, Default)]
pub struct Guarded {
    pub name: String,
    pub access: String,
    pub access_text: String,
    pub destructive: bool,
    /// MCP tools: declared read-only (`false` when the report has no flag).
    pub read_only: bool,
    /// `query` or `mutation` for GraphQL fields.
    pub operation: String,
}

/// An agent of the AI register.
#[derive(Clone, Debug, Default)]
pub struct Agent {
    pub name: String,
    pub tools: Vec<String>,
    pub approval: bool,
    pub purpose: Option<String>,
}

/// A declared use of language models.
#[derive(Clone, Debug, Default)]
pub struct Purpose {
    pub name: String,
    pub risk: String,
    pub personal_data: String,
    pub restricted: bool,
    pub tokens_per_day: bool,
}

/// A connection to a third party.
#[derive(Clone, Debug, Default)]
pub struct Party {
    pub kind: String,
    pub host: String,
    pub endpoint: String,
    pub source: String,
}

impl Party {
    /// `Some(true)` for TLS schemes, `Some(false)` for plaintext ones on
    /// another machine, `None` where only driver options decide (databases,
    /// Kafka): the endpoint does not show them, so TLS is not assumed.
    /// Same schemes as `phurax::third_parties::ThirdParty::tls`.
    fn tls(&self) -> Option<bool> {
        let local = matches!(
            self.host.as_str(),
            "localhost" | "127.0.0.1" | "::1" | "[::1]"
        );
        match self.endpoint.split("://").next().unwrap_or("") {
            "https" | "rediss" | "tls" | "smtps" | "wss" | "amqps" | "mqtts" | "ldaps" => {
                Some(true)
            }
            "http" | "redis" | "nats" | "smtp" | "ws" | "mongodb" | "amqp" | "mqtt" | "ldap"
            | "ftp" => Some(local),
            _ => None,
        }
    }
}

/// Everything the rules look at, read from the application's report.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub profile: String,
    pub routes: Vec<Route>,
    pub tools: Vec<Guarded>,
    pub resources: Vec<Guarded>,
    pub prompts: Vec<Guarded>,
    pub graphql: Vec<Guarded>,
    pub consumers: Vec<String>,
    pub features: BTreeSet<String>,
    /// The `hardening` section of the report.
    pub hardening: Value,
    pub parties: Vec<Party>,
    pub agents: Vec<Agent>,
    pub purposes: Vec<Purpose>,
    pub models: Vec<String>,
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_string))
        .collect()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

fn property(c: &Value, key: &str) -> Option<String> {
    c["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["name"] == key)
        .and_then(|p| p["value"].as_str().map(str::to_string))
}

fn guarded(list: &Value, name_key: &str) -> Vec<Guarded> {
    list.as_array()
        .into_iter()
        .flatten()
        .map(|t| Guarded {
            name: text(&t[name_key]),
            access: text(&t["access"]["kind"]),
            access_text: text(&t["access_text"]),
            destructive: t["destructive"].as_bool().unwrap_or(false),
            read_only: t["read_only"].as_bool().unwrap_or(false),
            operation: text(&t["operation"]),
        })
        .collect()
}

impl Facts {
    /// Reads the report of `PHURAX_PRINT_ROUTES=1`. Fails on a report
    /// without `hardening` (an older phurax) or a configuration that does
    /// not load.
    pub fn from_report(report: &Value) -> Result<Self> {
        let hardening = report["hardening"].clone();
        if hardening.is_null() {
            bail!(
                "this version of phurax reports no hardening settings: update the phurax dependency"
            );
        }
        if let Some(e) = hardening["error"].as_str() {
            bail!("the configuration does not load: {e}");
        }
        let routes = report["routes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| Route {
                method: text(&r["method"]),
                path: text(&r["path"]),
                access: text(&r["access"]["kind"]),
                access_values: strings(&r["access"]["values"]),
                audited: r["audited"].as_bool().unwrap_or(false),
                rate_limit: r["rate_limit"].as_str().map(str::to_string),
                inputs: r["inputs"].as_array().map(|_| strings(&r["inputs"])),
                validated: r["validated"].as_bool().unwrap_or(false),
            })
            .collect();
        let parties = report["third_parties"]["services"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| Party {
                kind: text(&s["group"]),
                host: text(&s["name"]),
                endpoint: s["endpoints"][0].as_str().unwrap_or_default().to_string(),
                source: property(s, "phurax:source").unwrap_or_default(),
            })
            .collect();
        let ai = &report["ai"];
        let components: Vec<Value> = ai["components"].as_array().cloned().unwrap_or_default();
        let kind = |c: &Value| {
            c["bom-ref"]
                .as_str()
                .and_then(|r| r.split(':').next())
                .unwrap_or_default()
                .to_string()
        };
        let purpose_of = |agent: &str| {
            ai["dependencies"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|d| d["ref"] == format!("agent:{agent}"))
                .and_then(|d| {
                    strings(&d["dependsOn"])
                        .into_iter()
                        .find_map(|r| r.strip_prefix("purpose:").map(str::to_string))
                })
        };
        let list = |c: &Value, key: &str| -> Vec<String> {
            property(c, key)
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let agents = components
            .iter()
            .filter(|c| kind(c) == "agent")
            .map(|c| {
                let name = text(&c["name"]);
                let mut tools = list(c, "phurax:tools");
                tools.extend(list(c, "phurax:mcp-servers"));
                tools.extend(list(c, "phurax:a2a-agents"));
                Agent {
                    purpose: purpose_of(&name),
                    approval: property(c, "phurax:approval-required").is_some(),
                    tools,
                    name,
                }
            })
            .collect();
        let purposes = components
            .iter()
            .filter(|c| kind(c) == "purpose")
            .map(|c| Purpose {
                name: text(&c["name"]),
                risk: property(c, "phurax:risk").unwrap_or_default(),
                personal_data: property(c, "phurax:personal-data").unwrap_or_default(),
                restricted: property(c, "phurax:roles").is_some()
                    || property(c, "phurax:permissions").is_some(),
                tokens_per_day: property(c, "phurax:tokens-per-day").is_some(),
            })
            .collect();
        let models = components
            .iter()
            .filter(|c| kind(c) == "model")
            .map(|c| format!("{} ({})", text(&c["name"]), text(&c["group"])))
            .collect();
        Ok(Facts {
            profile: text(&hardening["profile"]),
            routes,
            tools: guarded(&report["tools"], "name"),
            resources: guarded(&report["resources"], "uri"),
            prompts: guarded(&report["prompts"], "name"),
            graphql: guarded(&report["graphql"], "name"),
            consumers: report["consumers"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|c| text(&c["topic"]))
                .collect(),
            features: strings(&report["features"]).into_iter().collect(),
            hardening,
            parties,
            agents,
            purposes,
            models,
        })
    }

    fn feature(&self, name: &str) -> bool {
        self.features.contains(name)
    }
    fn http_routes(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().filter(|r| r.method != "GRPC")
    }
    fn grpc_routes(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().filter(|r| r.method == "GRPC")
    }
    fn h(&self, path: &str) -> &Value {
        path.split('.').fold(&self.hardening, |v, k| &v[k])
    }
    fn num(&self, path: &str) -> u64 {
        self.h(path).as_u64().unwrap_or(0)
    }
    fn on(&self, path: &str) -> bool {
        self.h(path).as_bool().unwrap_or(false)
    }
    fn mcp_active(&self) -> bool {
        let any = !self.tools.is_empty() || !self.resources.is_empty() || !self.prompts.is_empty();
        self.h("mcp.enabled").as_bool().unwrap_or(any)
    }
    fn protected_entries(&self) -> bool {
        self.routes.iter().any(|r| !r.public())
            || self
                .tools
                .iter()
                .chain(&self.resources)
                .chain(&self.prompts)
                .chain(&self.graphql)
                .any(|g| g.access != "public")
    }
    fn public_entries(&self) -> bool {
        self.routes.iter().any(Route::public)
            || self
                .tools
                .iter()
                .chain(&self.resources)
                .chain(&self.prompts)
                .chain(&self.graphql)
                .any(|g| g.access == "public")
    }
    fn authentication(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.on("auth.oidc") {
            out.push(
                "OIDC bearer tokens verified with the issuer's public keys (asymmetric \
                 algorithms only; `iss`, `aud`, `exp` checked) ([auth.oidc])"
                    .to_string(),
            );
        }
        if self.on("auth.sessions") {
            out.push(
                "cookie sessions: `__Host-` cookie, `Secure`, `HttpOnly`, `SameSite=Lax`, new id \
                 at login, PKCE ([auth.session])"
                    .to_string(),
            );
        }
        if self.on("auth.api_keys") {
            out.push("API keys checked against stored hashes ([auth.api_keys])".to_string());
        }
        if self.num("auth.mtls_clients") > 0 {
            out.push(format!(
                "client certificates mapped to {} principal(s) ([auth.mtls])",
                self.num("auth.mtls_clients")
            ));
        }
        out
    }
    fn global_rate(&self) -> u64 {
        self.num("http.rate_limit.requests_per_minute")
    }
}

fn found(
    subject: impl Into<String>,
    status: Status,
    severity: Severity,
    threat: &str,
    control: impl Into<String>,
    fix: impl Into<String>,
) -> Finding {
    Finding {
        subject: subject.into(),
        status,
        severity,
        threat: threat.to_string(),
        control: control.into(),
        fix: fix.into(),
    }
}

/// One finding per subject (merged again into one threat by [`threats`]).
fn per(subjects: &[String], f: Finding) -> Vec<Finding> {
    subjects
        .iter()
        .map(|s| Finding {
            subject: s.clone(),
            ..f.clone()
        })
        .collect()
}

/// The rules, in the order of the model.
pub const RULES: &[Rule] = &[
    Rule {
        id: "S-AUTH",
        stride: Stride::Spoofing,
        element: "Protected entry points",
        eval: spoofing_auth,
    },
    Rule {
        id: "S-TOKEN-REPLAY",
        stride: Stride::Spoofing,
        element: "Protected entry points",
        eval: token_replay,
    },
    Rule {
        id: "S-CSRF",
        stride: Stride::Spoofing,
        element: "Browser clients",
        eval: csrf,
    },
    Rule {
        id: "S-WEBSOCKET",
        stride: Stride::Spoofing,
        element: "WebSockets",
        eval: websocket_origin,
    },
    Rule {
        id: "T-INPUT",
        stride: Stride::Tampering,
        element: "HTTP endpoints",
        eval: input_validation,
    },
    Rule {
        id: "T-UPLOAD",
        stride: Stride::Tampering,
        element: "File uploads",
        eval: uploads,
    },
    Rule {
        id: "T-TRANSIT",
        stride: Stride::Tampering,
        element: "Trust boundary app → third parties",
        eval: third_party_transport,
    },
    Rule {
        id: "T-PROMPT-INJECTION",
        stride: Stride::Tampering,
        element: "MCP server",
        eval: mcp_output,
    },
    Rule {
        id: "R-AUDIT",
        stride: Stride::Repudiation,
        element: "State-changing endpoints",
        eval: audit,
    },
    Rule {
        id: "I-TRANSPORT",
        stride: Stride::InformationDisclosure,
        element: "Trust boundary internet → app",
        eval: inbound_transport,
    },
    Rule {
        id: "I-ERRORS",
        stride: Stride::InformationDisclosure,
        element: "Application",
        eval: errors,
    },
    Rule {
        id: "I-BROWSER",
        stride: Stride::InformationDisclosure,
        element: "Browser clients",
        eval: browser,
    },
    Rule {
        id: "I-LLM",
        stride: Stride::InformationDisclosure,
        element: "Trust boundary app → LLM providers",
        eval: llm_personal_data,
    },
    Rule {
        id: "I-TENANT",
        stride: Stride::InformationDisclosure,
        element: "Tenant boundary",
        eval: tenants,
    },
    Rule {
        id: "D-PUBLIC",
        stride: Stride::DenialOfService,
        element: "Public entry points",
        eval: public_rate_limits,
    },
    Rule {
        id: "D-AUTHENTICATED",
        stride: Stride::DenialOfService,
        element: "Protected entry points",
        eval: principal_rate_limits,
    },
    Rule {
        id: "D-RESOURCES",
        stride: Stride::DenialOfService,
        element: "Application",
        eval: resource_limits,
    },
    Rule {
        id: "D-MCP",
        stride: Stride::DenialOfService,
        element: "MCP server",
        eval: mcp_rate,
    },
    Rule {
        id: "D-GRAPHQL",
        stride: Stride::DenialOfService,
        element: "GraphQL",
        eval: graphql_limits,
    },
    Rule {
        id: "D-LLM-COST",
        stride: Stride::DenialOfService,
        element: "Trust boundary app → LLM providers",
        eval: llm_budget,
    },
    Rule {
        id: "E-ACCESS",
        stride: Stride::ElevationOfPrivilege,
        element: "Entry points",
        eval: access_rules,
    },
    Rule {
        id: "E-MCP-TOOLS",
        stride: Stride::ElevationOfPrivilege,
        element: "MCP server",
        eval: mcp_tools,
    },
    Rule {
        id: "E-AGENT",
        stride: Stride::ElevationOfPrivilege,
        element: "AI agents",
        eval: agents,
    },
    Rule {
        id: "E-AI-USE",
        stride: Stride::ElevationOfPrivilege,
        element: "AI agents",
        eval: high_risk_uses,
    },
];

fn spoofing_auth(f: &Facts) -> Vec<Finding> {
    if !f.protected_entries() {
        return Vec::new();
    }
    let auth = f.authentication();
    if auth.is_empty() {
        return vec![found(
            "protected entry points",
            Status::Partial,
            Severity::Low,
            "callers must prove who they are, but this profile configures no authentication: \
             every protected request is refused (fail closed)",
            "deny by default: no principal, `401`",
            "set [auth.oidc] issuer and audience, [auth.api_keys] enabled = true or \
             [auth.mtls.clients]",
        )];
    }
    vec![found(
        "protected entry points",
        Status::Mitigated,
        Severity::High,
        "a caller pretends to be another user or service",
        auth.join("; "),
        "",
    )]
}

fn token_replay(f: &Facts) -> Vec<Finding> {
    if !f.protected_entries() || !f.on("auth.oidc") {
        return Vec::new();
    }
    if f.h("auth.dpop").as_str() == Some("require") {
        return vec![found(
            "bearer tokens",
            Status::Mitigated,
            Severity::Medium,
            "a stolen bearer token is replayed by someone else",
            "DPoP: tokens are bound to the client's key ([auth.dpop] mode = \"require\")",
            "",
        )];
    }
    vec![found(
        "bearer tokens",
        Status::Partial,
        Severity::Low,
        "a stolen bearer token is replayed by someone else until it expires",
        "short-lived tokens checked for `exp`; DPoP-bound tokens accepted",
        "[auth.dpop] mode = \"require\" binds every token to the client's key",
    )]
}

fn csrf(f: &Facts) -> Vec<Finding> {
    let changing = f.http_routes().any(|r| !r.public() && r.changes_state());
    if !changing {
        return Vec::new();
    }
    if f.on("auth.sessions") {
        return vec![found(
            "cookie sessions",
            Status::Mitigated,
            Severity::High,
            "another website makes the user's browser send a changing request (CSRF)",
            "`X-CSRF-Token` required on POST, PUT, PATCH and DELETE with a session; \
             `Sec-Fetch-Site: cross-site` refused; `SameSite=Lax` cookie",
            "",
        )];
    }
    vec![found(
        "bearer tokens",
        Status::Mitigated,
        Severity::High,
        "another website makes the user's browser send a changing request (CSRF)",
        "no cookie authenticates a request: browsers never attach bearer tokens on their own",
        "",
    )]
}

fn websocket_origin(f: &Facts) -> Vec<Finding> {
    let ws: Vec<String> = f
        .http_routes()
        .filter(|r| r.takes("WsUpgrade"))
        .map(Route::label)
        .collect();
    if ws.is_empty() {
        return Vec::new();
    }
    let origins = strings(f.h("http.websockets.allowed_origins"));
    let control = format!(
        "cross-site WebSocket hijacking refused: a browser's `Origin` must match the host{}; \
         access rule checked on the handshake; tickets instead of tokens in URLs",
        if origins.is_empty() {
            String::new()
        } else {
            format!(
                " or [http.websockets] allowed_origins ({})",
                origins.join(", ")
            )
        }
    );
    per(
        &ws,
        found(
            "",
            Status::Mitigated,
            Severity::High,
            "a page on another site opens a WebSocket with the user's credentials",
            control,
            "",
        ),
    )
}

fn input_validation(f: &Facts) -> Vec<Finding> {
    let limit = f.num("http.max_body_bytes");
    let base = format!(
        "typed extraction refuses malformed input (`400`), errors never echo the body, body limit \
         {limit} bytes"
    );
    let mut out = Vec::new();
    for r in f.http_routes() {
        let Some(_) = &r.inputs else { continue };
        if !(r.takes("Json") || r.takes("Query")) {
            continue;
        }
        if r.validated {
            out.push(found(
                r.label(),
                Status::Mitigated,
                Severity::Medium,
                "crafted input reaches the handler",
                format!("{base}; `#[derive(Validate)]` rules checked before the handler (`422`)"),
                "",
            ));
        } else if r.public() && r.changes_state() {
            out.push(found(
                r.label(),
                Status::Open,
                Severity::Medium,
                "anyone sends crafted input to a changing endpoint",
                base.clone(),
                "add `#[derive(Validate)]` with `#[validate(...)]` rules (length, range, email, \
                 …) to the body type",
            ));
        } else {
            out.push(found(
                r.label(),
                Status::Partial,
                Severity::Low,
                "crafted input reaches the handler",
                base.clone(),
                "add `#[derive(Validate)]` with `#[validate(...)]` rules to the body or query type",
            ));
        }
    }
    out
}

const ACTIVE_CONTENT: &[&str] = &[
    "text/html",
    "image/svg+xml",
    "application/xml",
    "text/xml",
    "application/xhtml+xml",
    "application/javascript",
    "text/javascript",
];

fn uploads(f: &Facts) -> Vec<Finding> {
    let routes: Vec<String> = f
        .http_routes()
        .filter(|r| r.takes("Uploads"))
        .map(Route::label)
        .collect();
    if routes.is_empty() {
        return Vec::new();
    }
    let types = strings(f.h("http.uploads.allowed_types"));
    let active: Vec<&String> = types
        .iter()
        .filter(|t| ACTIVE_CONTENT.contains(&t.to_ascii_lowercase().as_str()))
        .collect();
    let control = "file types checked by their bytes, not the client's claim (`415`); file, request \
                   and count limits while reading (`413`); stored under random names";
    if !active.is_empty() {
        return per(
            &routes,
            found(
                "",
                Status::Open,
                Severity::High,
                "an uploaded file with active content runs in the browser of whoever opens it (stored \
             XSS)",
                control,
                format!(
                    "remove {} from [http.uploads] allowed_types, or serve the files from another \
                 origin with `Content-Disposition: attachment`",
                    active
                        .iter()
                        .map(|t| format!("`{t}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
        );
    }
    per(
        &routes,
        found(
            "",
            Status::Mitigated,
            Severity::High,
            "an uploaded file is not what it claims to be, or fills memory or disk",
            control,
            "",
        ),
    )
}

fn third_party_transport(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in &f.parties {
        let subject = format!("{} ({})", p.host, p.source);
        let threat = "data to or from a third party is read or changed on the way";
        out.push(match p.tls() {
            Some(false) => found(
                subject,
                Status::Open,
                Severity::High,
                threat,
                "",
                "use the TLS scheme (https, rediss, tls, smtps) in the URL",
            ),
            Some(true) => found(
                subject,
                Status::Mitigated,
                Severity::High,
                threat,
                "TLS with certificate verification; internal CAs and egress proxy from [network]",
                "",
            ),
            None => found(
                subject,
                Status::Partial,
                Severity::High,
                threat,
                "the driver's options decide whether TLS is used; the endpoint does not show them",
                format!(
                    "make {} require TLS with certificate verification (sslmode=verify-full, \
                     encrypt=true, the TLS scheme or the driver's TLS settings)",
                    p.source
                ),
            ),
        });
    }
    out
}

fn mcp_output(f: &Facts) -> Vec<Finding> {
    if !f.mcp_active() {
        return Vec::new();
    }
    let path = f.h("mcp.path").as_str().unwrap_or("/mcp").to_string();
    match f.h("mcp.output_guard").as_str() {
        Some("off") => vec![found(
            path,
            Status::Open,
            Severity::Medium,
            "tool results carry instructions that hijack the calling agent (prompt injection)",
            "",
            "[mcp] output_guard = \"block\" (default in prod) or \"sanitize\"",
        )],
        mode => vec![found(
            path,
            Status::Mitigated,
            Severity::Medium,
            "tool results carry instructions that hijack the calling agent (prompt injection)",
            format!(
                "output guard `{}`: invisible characters removed, injection patterns {}",
                mode.unwrap_or("sanitize"),
                if mode == Some("block") {
                    "withheld"
                } else {
                    "logged"
                }
            ),
            "",
        )],
    }
}

fn audit(f: &Facts) -> Vec<Finding> {
    let changing: Vec<&Route> = f.routes.iter().filter(|r| r.changes_state()).collect();
    if changing.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let unaudited: Vec<String> = changing
        .iter()
        .filter(|r| !r.audited)
        .map(|r| r.label())
        .collect();
    if !unaudited.is_empty() {
        out.extend(per(
            &unaudited,
            found(
                "",
                Status::Partial,
                Severity::Medium,
                "a caller denies having changed data, and no record shows otherwise",
                "access log with the principal",
                "add `#[audited]` to the endpoint",
            ),
        ));
    }
    let audited: Vec<String> = changing
        .iter()
        .filter(|r| r.audited)
        .map(|r| r.label())
        .collect();
    if !audited.is_empty() {
        let mut control =
            "`#[audited]`: one event per request with principal, action and outcome".to_string();
        if f.feature("security-events") {
            control.push_str("; streamed to the SIEM as OCSF (security-events)");
        }
        if f.feature("audit-trail") {
            control.push_str("; chained and signed with ML-DSA-65 (audit-trail)");
            out.extend(per(
                &audited,
                found(
                    "",
                    Status::Mitigated,
                    Severity::Medium,
                    "a caller denies having changed data",
                    control,
                    "",
                ),
            ));
        } else {
            out.extend(per(
                &audited,
                found(
                    "",
                    Status::Partial,
                    Severity::Low,
                    "a caller denies having changed data, or someone edits the log",
                    control,
                    "`cargo-phurax add audit-trail` makes the records tamper-evident",
                ),
            ));
        }
    }
    out
}

fn inbound_transport(f: &Facts) -> Vec<Finding> {
    if f.on("tls.enabled") {
        let mtls = f.h("tls.client_auth").as_str().unwrap_or("none");
        return vec![found(
            "server",
            Status::Mitigated,
            Severity::High,
            "requests and answers are read or changed between client and application",
            format!(
                "TLS by the application ([server.tls]){}",
                if mtls == "none" {
                    String::new()
                } else {
                    format!(", client certificates `{mtls}`")
                }
            ),
            "",
        )];
    }
    let hsts = if f.on("http.hsts") {
        "; HSTS tells browsers to use HTTPS only"
    } else {
        ""
    };
    vec![found(
        "server",
        Status::Partial,
        Severity::Medium,
        "requests and answers are read or changed between client and application",
        format!("the application speaks plain HTTP behind a TLS-terminating proxy{hsts}"),
        "terminate TLS at the ingress and keep the hop to the pod private (NetworkPolicy from \
         `cargo-phurax kube`), or set [server.tls] cert_file and key_file",
    )]
}

fn errors(_: &Facts) -> Vec<Finding> {
    vec![found(
        "error responses",
        Status::Mitigated,
        Severity::Medium,
        "error responses reveal internals (stack traces, SQL, paths)",
        "RFC 9457 problem responses without internal messages; JSON errors never echo the body",
        "",
    )]
}

fn browser(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    if !f.on("http.security_headers") {
        out.push(found(
            "security headers",
            Status::Open,
            Severity::Medium,
            "pages are framed, sniffed or leak the referrer",
            "",
            "[http.headers] enabled = true (the default)",
        ));
    } else {
        out.push(found(
            "security headers",
            Status::Mitigated,
            Severity::Medium,
            "pages are framed, sniffed or leak the referrer",
            format!(
                "`X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`{}{}",
                if f.on("http.content_security_policy") {
                    ", Content-Security-Policy"
                } else {
                    ""
                },
                if f.on("http.hsts") { ", HSTS" } else { "" }
            ),
            "",
        ));
    }
    let origins = strings(f.h("http.cors.allowed_origins"));
    if origins.iter().any(|o| o == "*") {
        out.push(found(
            "CORS",
            Status::Partial,
            Severity::Medium,
            "any website reads the answers of the API from a user's browser",
            "credentials never allowed with `*`",
            "list the frontends' origins in [http.cors] allowed_origins instead of `*`",
        ));
    } else {
        out.push(found(
            "CORS",
            Status::Mitigated,
            Severity::Medium,
            "another website reads the answers of the API from a user's browser",
            if origins.is_empty() {
                "CORS off: browsers block cross-origin reads".to_string()
            } else {
                format!("only [http.cors] allowed_origins: {}", origins.join(", "))
            },
            "",
        ));
    }
    out
}

fn llm_personal_data(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in &f.purposes {
        let subject = format!("purpose:{}", p.name);
        match p.personal_data.as_str() {
            "allow" => out.push(found(
                subject,
                if p.risk == "high" {
                    Status::Open
                } else {
                    Status::Partial
                },
                if p.risk == "high" {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "personal data in prompts leaves for the model provider unchanged",
                "the use is declared and every call is an audit event",
                format!(
                    "[llm.purposes.{}] personal_data = \"redact\" (placeholders, restored in the \
                     answer) or \"block\"",
                    p.name
                ),
            )),
            mode => out.push(found(
                subject,
                Status::Mitigated,
                Severity::Medium,
                "personal data in prompts leaves for the model provider",
                format!(
                    "personal_data = \"{}\": {}",
                    if mode.is_empty() { "redact" } else { mode },
                    if mode == "block" {
                        "requests with personal data refused"
                    } else {
                        "replaced by placeholders before the call, restored in the answer"
                    }
                ),
                "",
            )),
        }
    }
    out
}

fn tenants(f: &Facts) -> Vec<Finding> {
    if !f.on("auth.tenant_claim") {
        return Vec::new();
    }
    let per_tenant = f.num("http.rate_limit.per_tenant");
    vec![found(
        "tenant data",
        Status::Partial,
        Severity::High,
        "a caller of one tenant reads or changes another tenant's data",
        format!(
            "the tenant comes from the verified token (`tenant_claim`); `Tenant` refuses callers \
             without one (`403`); `repo.tenant(&tenant)` scopes every query{}",
            if per_tenant > 0 {
                format!("; {per_tenant} requests a minute per tenant")
            } else {
                String::new()
            }
        ),
        "take `tenant: Tenant` in every handler that touches tenant data and query through \
         `repo.tenant(&tenant)`; review the handlers that do not",
    )]
}

fn rate_text(f: &Facts) -> String {
    format!(
        "rate limit {}/min per client address ([http.rate_limit])",
        f.global_rate()
    )
}

fn public_rate_limits(f: &Facts) -> Vec<Finding> {
    let global = f.global_rate() > 0;
    let mut out = Vec::new();
    for r in f.routes.iter().filter(|r| r.public()) {
        if let Some(limit) = &r.rate_limit {
            out.push(found(
                r.label(),
                Status::Mitigated,
                Severity::Medium,
                "anonymous clients flood the endpoint",
                format!("`#[rate_limit]` {limit}"),
                "",
            ));
        } else if global {
            out.push(found(
                r.label(),
                Status::Mitigated,
                Severity::Medium,
                "anonymous clients flood the endpoint",
                rate_text(f),
                "",
            ));
        } else {
            let costly = r.changes_state() || r.takes("Uploads") || r.takes("WsUpgrade");
            out.push(found(
                r.label(),
                Status::Open,
                if costly {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "anonymous clients flood the endpoint",
                "body limit and request timeout",
                "add `#[rate_limit(per_minute = …)]` to the endpoint or set [http.rate_limit] \
                 requests_per_minute",
            ));
        }
    }
    let public_graphql = f.graphql.iter().any(|g| g.access == "public");
    if public_graphql {
        out.push(if global {
            found(
                "GraphQL",
                Status::Mitigated,
                Severity::Medium,
                "anonymous clients flood the endpoint",
                rate_text(f),
                "",
            )
        } else {
            found(
                "GraphQL",
                Status::Open,
                Severity::Medium,
                "anonymous clients flood the endpoint",
                "depth and complexity limits",
                "set [http.rate_limit] requests_per_minute",
            )
        });
    }
    out
}

fn principal_rate_limits(f: &Facts) -> Vec<Finding> {
    if !f.protected_entries() {
        return Vec::new();
    }
    let per_principal = f.num("http.rate_limit.per_principal");
    if per_principal > 0 {
        return vec![found(
            "authenticated callers",
            Status::Mitigated,
            Severity::Low,
            "one account (or a stolen one) exhausts the service",
            format!("{per_principal} requests a minute per principal ([http.rate_limit])"),
            "",
        )];
    }
    vec![found(
        "authenticated callers",
        if f.global_rate() > 0 {
            Status::Partial
        } else {
            Status::Open
        },
        Severity::Low,
        "one account (or a stolen one) exhausts the service",
        if f.global_rate() > 0 {
            rate_text(f)
        } else {
            "`#[rate_limit]` where declared".to_string()
        },
        "[http.rate_limit] per_principal = …",
    )]
}

fn resource_limits(f: &Facts) -> Vec<Finding> {
    let body = f.num("http.max_body_bytes");
    let timeout = f.num("http.request_timeout_secs");
    let control = format!(
        "body limit {body} bytes (`413`){}",
        if timeout > 0 {
            format!(", request timeout {timeout}s (`503`)")
        } else {
            String::new()
        }
    );
    if timeout == 0 {
        return vec![found(
            "requests",
            Status::Partial,
            Severity::Medium,
            "slow or large requests tie up the server",
            control,
            "[http] request_timeout_secs = 30 (0 turns the timeout off)",
        )];
    }
    if body > 10 * 1024 * 1024 {
        return vec![found(
            "requests",
            Status::Partial,
            Severity::Low,
            "slow or large requests tie up the server",
            control,
            "lower [http] max_body_bytes (default 1 MiB); uploads have their own limits",
        )];
    }
    vec![found(
        "requests",
        Status::Mitigated,
        Severity::Medium,
        "slow or large requests tie up the server",
        control,
        "",
    )]
}

fn mcp_rate(f: &Facts) -> Vec<Finding> {
    if !f.mcp_active() || f.tools.is_empty() {
        return Vec::new();
    }
    let path = f.h("mcp.path").as_str().unwrap_or("/mcp").to_string();
    let n = f.num("mcp.max_calls_per_minute");
    if n == 0 {
        return vec![found(
            path,
            Status::Open,
            Severity::Medium,
            "an agent calls tools in a loop",
            "",
            "[mcp] max_calls_per_minute = 60",
        )];
    }
    vec![found(
        path,
        Status::Mitigated,
        Severity::Medium,
        "an agent calls tools in a loop",
        format!("{n} tool calls a minute per caller ([mcp] max_calls_per_minute)"),
        "",
    )]
}

fn graphql_limits(f: &Facts) -> Vec<Finding> {
    if f.graphql.is_empty() {
        return Vec::new();
    }
    let mut out = vec![found(
        "GraphQL",
        Status::Mitigated,
        Severity::Medium,
        "deeply nested or expensive queries exhaust the server",
        format!(
            "max depth {}, max complexity {} ([graphql])",
            f.num("graphql.max_depth"),
            f.num("graphql.max_complexity")
        ),
        "",
    )];
    if f.on("graphql.introspection") && f.profile == "prod" {
        out.push(found(
            "GraphQL",
            Status::Partial,
            Severity::Low,
            "the whole schema is readable by anyone who asks",
            "field access rules still apply",
            "[graphql] introspection = false in prod (the default)",
        ));
    }
    out
}

fn llm_budget(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in &f.purposes {
        out.push(if p.tokens_per_day {
            found(
                format!("purpose:{}", p.name),
                Status::Mitigated,
                Severity::Medium,
                "callers run up the model bill (denial of wallet)",
                "tokens per tenant and day ([llm.purposes] tokens_per_day)",
                "",
            )
        } else {
            found(
                format!("purpose:{}", p.name),
                Status::Partial,
                Severity::Medium,
                "callers run up the model bill (denial of wallet)",
                "rate limits of the endpoints that call the model",
                format!("[llm.purposes.{}] tokens_per_day = …", p.name),
            )
        });
    }
    out
}

fn access_rules(f: &Facts) -> Vec<Finding> {
    let total =
        f.routes.len() + f.tools.len() + f.resources.len() + f.prompts.len() + f.graphql.len();
    if total == 0 {
        return Vec::new();
    }
    let mut out = vec![found(
        format!("{total} entry point(s)"),
        Status::Mitigated,
        Severity::High,
        "a caller reaches an operation without the right role or permission",
        "deny by default: every endpoint, gRPC method, GraphQL field and MCP tool declares an \
         access rule, checked at compile time; roles and permissions checked before the handler",
        "",
    )];
    let public_changes: Vec<String> = f
        .http_routes()
        .filter(|r| r.public() && r.changes_state())
        .map(Route::label)
        .chain(
            f.graphql
                .iter()
                .filter(|g| g.access == "public" && g.operation == "mutation")
                .map(|g| format!("mutation {}", g.name)),
        )
        // A gRPC method does not say whether it changes state: every public
        // one counts.
        .chain(f.grpc_routes().filter(|r| r.public()).map(Route::label))
        // A tool that is not read-only may change state, destructive or not.
        .chain(
            f.tools
                .iter()
                .filter(|t| t.access == "public" && !t.read_only)
                .map(|t| format!("tool:{}", t.name)),
        )
        .collect();
    if !public_changes.is_empty() {
        out.push(found(
            public_changes.join(", "),
            Status::Partial,
            Severity::Medium,
            "anyone changes state without logging in",
            "`#[permit_all]` (or `#[signed_url]`) declared on purpose",
            "keep `#[permit_all]` only where it is meant (sign-up, signed webhooks), otherwise \
             `#[authenticated]` or `#[roles_allowed(\"…\")]`",
        ));
    }
    out
}

fn mcp_tools(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    for t in f.tools.iter().filter(|t| t.destructive) {
        if t.access == "public" {
            out.push(found(
                format!("tool:{}", t.name),
                Status::Open,
                Severity::High,
                "any agent runs a destructive tool",
                "",
                "give the tool an access rule: `#[roles_allowed(\"…\")]` or \
                 `#[permissions_allowed(\"…\")]`",
            ));
        } else {
            out.push(found(
                format!("tool:{}", t.name),
                Status::Mitigated,
                Severity::High,
                "an agent runs a destructive tool for a caller who may not",
                format!("access rule {}", t.access_text),
                "",
            ));
        }
    }
    out
}

fn agents(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    for a in f.agents.iter().filter(|a| !a.tools.is_empty()) {
        let subject = format!("agent:{}", a.name);
        let high = a
            .purpose
            .as_deref()
            .is_some_and(|p| f.purposes.iter().any(|d| d.name == p && d.risk == "high"));
        let threat = "a prompt injection makes the agent call its tools against the user";
        if a.approval {
            out.push(found(
                subject,
                Status::Mitigated,
                Severity::High,
                threat,
                "consequential tool calls are approved first (`#[agent(approve = …)]`): with \
                 `[llm.approvals] mode = \"auto\"` (the default) a reviewer model decides each one \
                 and a person only when it is unsure and the agent names approvers; with \
                 `mode = \"human\"` every such call waits for a person. Tools run with the \
                 caller's access rules",
                "",
            ));
        } else if a.purpose.is_none() {
            out.push(found(
                subject,
                Status::Open,
                Severity::Medium,
                threat,
                "tools run with the caller's access rules",
                "add purpose = \"…\" to #[agent] and declare it in [llm.purposes] with a risk \
                 class",
            ));
        } else if high {
            out.push(found(
                subject,
                Status::Open,
                Severity::High,
                threat,
                "tools run with the caller's access rules",
                "#[agent(approve = [\"…\"])] for consequential tools, and approvers for the \
                 calls a person decides",
            ));
        } else {
            out.push(found(
                subject,
                Status::Partial,
                Severity::Low,
                threat,
                "tools run with the caller's access rules",
                "#[agent(approve = [\"…\"])] for tools whose effects cannot be undone",
            ));
        }
    }
    out
}

fn high_risk_uses(f: &Facts) -> Vec<Finding> {
    f.purposes
        .iter()
        .filter(|p| p.risk == "high")
        .map(|p| {
            if p.restricted {
                found(
                    format!("purpose:{}", p.name),
                    Status::Mitigated,
                    Severity::High,
                    "anyone triggers a high-risk use of a model",
                    "roles or permissions of the purpose checked on every call",
                    "",
                )
            } else {
                found(
                    format!("purpose:{}", p.name),
                    Status::Open,
                    Severity::High,
                    "anyone triggers a high-risk use of a model",
                    "",
                    format!("set roles or permissions in [llm.purposes.{}]", p.name),
                )
            }
        })
        .collect()
}

/// Runs the rules and merges findings with the same outcome.
pub fn threats(facts: &Facts) -> Vec<Threat> {
    let mut out: Vec<Threat> = Vec::new();
    for rule in RULES {
        for f in (rule.eval)(facts) {
            match out.iter_mut().find(|t| {
                t.rule == rule.id
                    && t.status == f.status
                    && t.severity == f.severity
                    && t.threat == f.threat
                    && t.control == f.control
                    && t.fix == f.fix
            }) {
                Some(t) => t.subjects.push(f.subject),
                None => out.push(Threat {
                    id: String::new(),
                    rule: rule.id,
                    stride: rule.stride,
                    element: rule.element,
                    subjects: vec![f.subject],
                    status: f.status,
                    severity: f.severity,
                    threat: f.threat,
                    control: f.control,
                    fix: f.fix,
                }),
            }
        }
    }
    for (i, t) in out.iter_mut().enumerate() {
        t.id = format!("T{:02}", i + 1);
    }
    out
}

/// A DFD element: `external`, `process` or `store`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element {
    pub kind: &'static str,
    pub name: String,
    pub detail: String,
}

/// The elements of the data flow diagram.
pub fn elements(app: &str, f: &Facts) -> Vec<Element> {
    let mut out = Vec::new();
    let mut add = |kind: &'static str, name: &str, detail: String| {
        out.push(Element {
            kind,
            name: name.to_string(),
            detail,
        })
    };
    if f.public_entries() {
        add(
            "external",
            "Anonymous internet clients",
            "reach every `#[permit_all]` entry point (and `#[signed_url]` ones with a link)".into(),
        );
    }
    if f.protected_entries() {
        add(
            "external",
            "Authenticated users",
            if f.on("auth.sessions") {
                "browsers with a session cookie, or clients with a bearer token".into()
            } else {
                "clients with a bearer token".into()
            },
        );
    }
    if f.on("auth.api_keys") || f.num("auth.mtls_clients") > 0 || f.grpc_routes().next().is_some() {
        add(
            "external",
            "Service clients",
            "machines with API keys, client certificates or gRPC".into(),
        );
    }
    if f.mcp_active() {
        add(
            "external",
            "AI agents (MCP clients)",
            format!(
                "call {} tool(s), {} resource(s), {} prompt(s)",
                f.tools.len(),
                f.resources.len(),
                f.prompts.len()
            ),
        );
    }
    if !f.consumers.is_empty() {
        add(
            "external",
            "Message producers",
            format!("publish to {}", f.consumers.join(", ")),
        );
    }
    for p in f.parties.iter().filter(|p| p.kind == "llm") {
        add("external", &p.host, format!("LLM provider ({})", p.source));
    }
    for p in f
        .parties
        .iter()
        .filter(|p| !matches!(p.kind.as_str(), "llm" | "database" | "cache" | "broker"))
    {
        add(
            "external",
            &p.host,
            format!("third party: {} ({})", p.kind, p.source),
        );
    }
    add(
        "process",
        app,
        format!("Phurax application, profile {}", f.profile),
    );
    let mut stores: Vec<(&str, String)> = Vec::new();
    for p in f
        .parties
        .iter()
        .filter(|p| matches!(p.kind.as_str(), "database" | "cache" | "broker"))
    {
        stores.push((p.kind.as_str(), format!("{} ({})", p.host, p.source)));
    }
    let databases = [
        "postgres",
        "mysql",
        "sqlite",
        "mssql",
        "oracle",
        "mongodb",
        "cassandra",
    ];
    if !stores.iter().any(|(k, _)| *k == "database")
        && let Some(db) = databases.iter().find(|d| f.feature(d))
    {
        stores.push(("database", format!("{db} (URL from the environment)")));
    }
    if !stores.iter().any(|(k, _)| *k == "cache") && f.feature("redis") {
        stores.push(("cache", "redis (URL from the environment)".into()));
    }
    if !stores.iter().any(|(k, _)| *k == "broker") && f.feature("messaging") {
        stores.push(("broker", "broker (URL from the environment)".into()));
    }
    for (kind, detail) in stores {
        add("store", kind, detail);
    }
    out
}

/// A trust boundary and what crosses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Boundary {
    pub name: &'static str,
    pub crossings: Vec<String>,
}

/// The trust boundaries of the model.
pub fn boundaries(f: &Facts) -> Vec<Boundary> {
    let mut out = Vec::new();
    let mut inbound = Vec::new();
    let http = f.http_routes().count();
    if http > 0 {
        inbound.push(format!("{http} HTTP endpoint(s)"));
    }
    let grpc = f.grpc_routes().count();
    if grpc > 0 {
        inbound.push(format!("{grpc} gRPC method(s)"));
    }
    if !f.graphql.is_empty() {
        inbound.push(format!("{} GraphQL field(s)", f.graphql.len()));
    }
    if f.mcp_active() {
        inbound.push(format!(
            "MCP at {}",
            f.h("mcp.path").as_str().unwrap_or("/mcp")
        ));
    }
    if !inbound.is_empty() {
        out.push(Boundary {
            name: "internet → application",
            crossings: inbound,
        });
    }
    if !f.consumers.is_empty() {
        out.push(Boundary {
            name: "broker → application",
            crossings: f.consumers.clone(),
        });
    }
    let hosts = |pred: fn(&str) -> bool| -> Vec<String> {
        f.parties
            .iter()
            .filter(|p| pred(&p.kind))
            .map(|p| p.endpoint.clone())
            .collect()
    };
    let stores = hosts(|k| matches!(k, "database" | "cache" | "broker"));
    if !stores.is_empty() {
        out.push(Boundary {
            name: "application → data stores",
            crossings: stores,
        });
    }
    let third = hosts(|k| !matches!(k, "llm" | "database" | "cache" | "broker"));
    if !third.is_empty() {
        out.push(Boundary {
            name: "application → third parties",
            crossings: third,
        });
    }
    let mut llm = hosts(|k| k == "llm");
    if llm.is_empty() && !f.models.is_empty() {
        llm = f.models.clone();
    }
    if !llm.is_empty() {
        out.push(Boundary {
            name: "application → LLM providers",
            crossings: llm,
        });
    }
    if f.on("auth.tenant_claim") {
        out.push(Boundary {
            name: "tenant ↔ tenant",
            crossings: vec!["data of one tenant, requests of another".into()],
        });
    }
    out
}

/// An entry point: kind, name, access rule, rate limit, audited.
fn entry_points(f: &Facts) -> Vec<[String; 5]> {
    let mut out = Vec::new();
    for r in &f.routes {
        let kind = if r.method == "GRPC" {
            "gRPC"
        } else if r.takes("WsUpgrade") {
            "WebSocket"
        } else if r.takes("Uploads") {
            "upload"
        } else {
            "HTTP"
        };
        let access = match r.access.as_str() {
            "public" => "`#[permit_all]`".to_string(),
            "signed_url" => "`#[signed_url]`".to_string(),
            "authenticated" => "`#[authenticated]`".to_string(),
            "roles" => format!("`#[roles_allowed({})]`", quoted(&r.access_values)),
            "permissions" => format!("`#[permissions_allowed({})]`", quoted(&r.access_values)),
            other => other.to_string(),
        };
        let rate = match (&r.rate_limit, f.global_rate()) {
            (Some(l), _) => l.clone(),
            (None, 0) => "—".into(),
            (None, n) => format!("{n}/min per IP"),
        };
        out.push([
            kind.into(),
            r.label(),
            access,
            rate,
            if r.audited { "yes" } else { "" }.into(),
        ]);
    }
    for g in &f.graphql {
        out.push([
            "GraphQL".into(),
            format!("{} {}", g.operation, g.name),
            g.access_text.clone(),
            String::new(),
            String::new(),
        ]);
    }
    if f.mcp_active() {
        for (kind, list) in [
            ("MCP tool", &f.tools),
            ("MCP resource", &f.resources),
            ("MCP prompt", &f.prompts),
        ] {
            for g in list {
                out.push([
                    kind.into(),
                    g.name.clone(),
                    g.access_text.clone(),
                    format!("{}/min", f.num("mcp.max_calls_per_minute")),
                    String::new(),
                ]);
            }
        }
    }
    for c in &f.consumers {
        out.push([
            "consumer".into(),
            c.clone(),
            "broker credentials".into(),
            String::new(),
            String::new(),
        ]);
    }
    out
}

fn quoted(values: &[String]) -> String {
    values
        .iter()
        .map(|v| format!("\"{v}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `--check` fails: an `OPEN` threat rated high.
pub fn blocking(threats: &[Threat]) -> usize {
    threats
        .iter()
        .filter(|t| t.status == Status::Open && t.severity == Severity::High)
        .count()
}

/// The model as JSON, for tools.
pub fn to_json(app: &str, version: &str, f: &Facts, threats: &[Threat]) -> Value {
    json!({
        "application": { "name": app, "version": version, "profile": f.profile },
        "generator": { "name": "cargo-phurax", "version": env!("CARGO_PKG_VERSION") },
        "elements": elements(app, f).iter().map(|e| json!({
            "kind": e.kind, "name": e.name, "detail": e.detail,
        })).collect::<Vec<_>>(),
        "trust_boundaries": boundaries(f).iter().map(|b| json!({
            "name": b.name, "crossings": b.crossings,
        })).collect::<Vec<_>>(),
        "entry_points": entry_points(f).iter().map(|[kind, name, access, rate, audited]| json!({
            "kind": kind, "name": name, "access": access.trim_matches('`'),
            "rate_limit": rate, "audited": audited == "yes",
        })).collect::<Vec<_>>(),
        "threats": threats.iter().map(|t| json!({
            "id": t.id,
            "rule": t.rule,
            "stride": t.stride.name(),
            "element": t.element,
            "subjects": t.subjects,
            "status": t.status.name(),
            "severity": t.severity.name(),
            "threat": t.threat,
            "control": t.control,
            "fix": t.fix,
        })).collect::<Vec<_>>(),
    })
}

/// A Markdown table cell: no line breaks, no column separators.
fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// The model as Markdown, for people.
pub fn to_markdown(app: &str, version: &str, f: &Facts, threats: &[Threat]) -> String {
    let mut md = format!(
        "# Threat model: {app} {version}\n\nProfile `{}`. Generated by `cargo-phurax \
         threat-model` from what the built application reports about itself: its entry points \
         and access rules, the effective configuration, third parties and AI use. Regenerate it \
         after changes instead of editing it.\n\n",
        f.profile
    );
    md.push_str("## Summary\n\n| Status | High | Medium | Low |\n|---|---|---|---|\n");
    for status in [Status::Open, Status::Partial, Status::Mitigated] {
        let n = |s: Severity| {
            threats
                .iter()
                .filter(|t| t.status == status && t.severity == s)
                .count()
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            status.name(),
            n(Severity::High),
            n(Severity::Medium),
            n(Severity::Low)
        ));
    }
    md.push_str(
        "\n`cargo-phurax threat-model --check` fails on OPEN threats rated high.\n\n## Elements\n\n\
         | Kind | Element | Detail |\n|---|---|---|\n",
    );
    for e in elements(app, f) {
        md.push_str(&format!(
            "| {} | {} | {} |\n",
            e.kind,
            cell(&e.name),
            cell(&e.detail)
        ));
    }
    md.push_str("\n## Trust boundaries\n\n| Boundary | Crossed by |\n|---|---|\n");
    for b in boundaries(f) {
        md.push_str(&format!(
            "| {} | {} |\n",
            b.name,
            cell(&b.crossings.join(", "))
        ));
    }
    let entries = entry_points(f);
    md.push_str("\n## Entry points\n\n");
    if entries.is_empty() {
        md.push_str("None.\n");
    } else {
        md.push_str(
            "| Kind | Entry point | Access | Rate limit | Audited |\n|---|---|---|---|---|\n",
        );
        for [kind, name, access, rate, audited] in &entries {
            md.push_str(&format!(
                "| {kind} | `{}` | {} | {} | {audited} |\n",
                cell(name),
                cell(access),
                cell(rate)
            ));
        }
    }
    md.push_str(
        "\n## Threats (STRIDE)\n\n| ID | STRIDE | Element | Applies to | Threat | Status | \
         Severity | Control | Fix |\n|---|---|---|---|---|---|---|---|---|\n",
    );
    for t in threats {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            t.id,
            t.stride.name(),
            cell(t.element),
            cell(&t.subjects.join(", ")),
            cell(&t.threat),
            t.status.name(),
            t.severity.name(),
            cell(&t.control),
            cell(&t.fix)
        ));
    }
    let mut todo: Vec<&Threat> = threats
        .iter()
        .filter(|t| t.status != Status::Mitigated)
        .collect();
    todo.sort_by_key(|t| (t.status, t.severity));
    md.push_str("\n## Open items\n\n");
    if todo.is_empty() {
        md.push_str("None: every threat the model knows is mitigated.\n");
    }
    for t in todo {
        md.push_str(&format!(
            "- **{} {} ({})** {}: {}. Fix: {}\n",
            t.id,
            t.status.name(),
            t.severity.name(),
            t.subjects.join(", "),
            t.threat,
            t.fix
        ));
    }
    md.push_str(
        "\nThe model covers what Phurax can see. Business logic (who may see whose order, what a \
         price may be) and the infrastructure around the application need their own review.\n",
    );
    md
}

/// A short summary for the terminal: counts and the open items. Subjects,
/// threats and fixes quote what the application reports (paths, names):
/// each item is one line with control and bidi characters as visible
/// escapes (`term::safe`).
pub fn summary(threats: &[Threat]) -> String {
    use crate::term::safe;
    let mut out = String::new();
    for t in threats.iter().filter(|t| t.status != Status::Mitigated) {
        out.push_str(&format!(
            "  {:<8} {:<6} {} {}: {} — {}\n",
            t.status.name(),
            t.severity.name(),
            safe(&t.id),
            safe(&t.subjects.join(", ")),
            safe(&t.threat),
            safe(&t.fix)
        ));
    }
    let count = |s: Status| threats.iter().filter(|t| t.status == s).count();
    out.push_str(&format!(
        "{} threat(s): {} mitigated, {} partial, {} open ({} open and high).\n",
        threats.len(),
        count(Status::Mitigated),
        count(Status::Partial),
        count(Status::Open),
        blocking(threats)
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hardening() -> Value {
        json!({
            "profile": "prod",
            "http": {
                "max_body_bytes": 1048576, "request_timeout_secs": 30,
                "security_headers": true, "hsts": true, "content_security_policy": true,
                "cors": { "allowed_origins": [], "allow_credentials": false },
                "rate_limit": { "requests_per_minute": 0, "per_principal": 0, "per_tenant": 0,
                                "store": "memory", "trusted_proxies": 0 },
                "websockets": { "allowed_origins": [], "max_message_bytes": 65536, "max_connections": 10000 },
                "uploads": { "allowed_types": null },
            },
            "auth": { "oidc": true, "oidc_audience": true, "oidc_issuers": 1, "tenant_claim": false,
                      "dpop": "allow", "api_keys": false, "sessions": false, "session_store": "memory",
                      "passkeys": false, "mtls_clients": 0 },
            "tls": { "enabled": false, "client_auth": "none" },
            "mcp": { "path": "/mcp", "enabled": null, "allowed_origins": [], "max_calls_per_minute": 60,
                     "output_guard": "sanitize" },
            "graphql": { "max_depth": 12, "max_complexity": 1000, "introspection": false },
            "network": { "post_quantum": null, "egress_proxy": false },
        })
    }

    fn route(method: &str, path: &str, access: Value, inputs: &[&str]) -> Value {
        json!({
            "method": method, "path": path, "handler": "X::y", "access": access,
            "audited": false, "rate_limit": null, "inputs": inputs, "validated": false,
        })
    }

    fn report() -> Value {
        json!({
            "routes": [
                route("GET", "/api/hello", json!({"kind": "public"}), &[]),
                route("POST", "/api/users", json!({"kind": "roles", "values": ["admin"]}), &["Json"]),
            ],
            "tools": [], "resources": [], "prompts": [], "graphql": [], "consumers": [],
            "features": ["oidc", "postgres"],
            "hardening": hardening(),
            "third_parties": { "services": [], "findings": [] },
        })
    }

    fn model(report: &Value) -> Vec<Threat> {
        threats(&Facts::from_report(report).unwrap())
    }

    fn find<'a>(threats: &'a [Threat], rule: &str) -> Vec<&'a Threat> {
        threats.iter().filter(|t| t.rule == rule).collect()
    }

    #[test]
    fn every_rule_has_a_unique_id() {
        let ids: BTreeSet<&str> = RULES.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), RULES.len());
    }

    /// Whoever holds a `#[signed_url]` link calls the endpoint without
    /// logging in: it is a public entry point, not a protected one.
    #[test]
    fn signed_url_endpoints_are_public_entry_points() {
        let mut r = report();
        r["routes"] = json!([route(
            "POST",
            "/files/{id}",
            json!({"kind": "signed_url"}),
            &["Uploads"]
        )]);
        let t = model(&r);
        let dos = find(&t, "D-PUBLIC");
        assert_eq!(dos.len(), 1, "{t:?}");
        assert_eq!(dos[0].subjects, ["POST /files/{id}"]);
        assert_eq!(
            (dos[0].status, dos[0].severity),
            (Status::Open, Severity::High)
        );
        assert!(find(&t, "D-AUTHENTICATED").is_empty(), "{t:?}");
    }

    #[test]
    fn a_public_endpoint_without_rate_limit_is_an_open_dos() {
        let t = model(&report());
        let dos = find(&t, "D-PUBLIC");
        assert_eq!(dos.len(), 1);
        assert_eq!(dos[0].status, Status::Open);
        assert_eq!(dos[0].severity, Severity::Medium, "a GET is not high");
        assert_eq!(dos[0].subjects, ["GET /api/hello"]);
        assert!(dos[0].fix.contains("#[rate_limit("));
        assert_eq!(blocking(&t), 0);

        // A public POST without a limit is high and fails --check.
        let mut r = report();
        r["routes"][0] = route("POST", "/api/signup", json!({"kind": "public"}), &["Json"]);
        let t = model(&r);
        assert!(
            find(&t, "D-PUBLIC")
                .iter()
                .any(|d| d.status == Status::Open && d.severity == Severity::High)
        );
        assert!(blocking(&t) > 0);
        // Unvalidated public input is open, and the public change is named.
        let input = find(&t, "T-INPUT");
        assert!(input.iter().any(|i| i.status == Status::Open
            && i.subjects == ["POST /api/signup"]
            && i.fix.contains("#[derive(Validate)]")));
        assert!(
            find(&t, "E-ACCESS")
                .iter()
                .any(|e| e.status == Status::Partial && e.fix.contains("#[permit_all]"))
        );

        // The global limit, or one on the endpoint, mitigates it.
        let mut r = report();
        r["hardening"]["http"]["rate_limit"]["requests_per_minute"] = json!(600);
        let t = model(&r);
        let dos = find(&t, "D-PUBLIC");
        assert_eq!(dos[0].status, Status::Mitigated);
        assert!(dos[0].control.contains("600/min"));
        let mut r = report();
        r["routes"][0]["rate_limit"] = json!("10/60s");
        assert_eq!(find(&model(&r), "D-PUBLIC")[0].status, Status::Mitigated);
    }

    /// Public gRPC methods and public tools that are not read-only change
    /// state without a login, as a public POST does.
    #[test]
    fn public_grpc_methods_and_writing_tools_are_state_changes() {
        let mut r = report();
        r["routes"] = json!([
            route(
                "GRPC",
                "/shop.Orders/Cancel",
                json!({"kind": "public"}),
                &[]
            ),
            route(
                "GRPC",
                "/shop.Orders/Get",
                json!({"kind": "roles", "values": ["a"]}),
                &[]
            ),
        ]);
        r["tools"] = json!([
            {"name": "add_note", "access": {"kind": "public"}, "access_text": "public",
             "destructive": false, "read_only": false},
            {"name": "search", "access": {"kind": "public"}, "access_text": "public",
             "destructive": false, "read_only": true},
        ]);
        let t = model(&r);
        let access = find(&t, "E-ACCESS");
        let changes = access
            .iter()
            .find(|e| e.threat.contains("changes state"))
            .expect("public state changes listed");
        assert_eq!(
            changes.subjects,
            ["GRPC /shop.Orders/Cancel, tool:add_note"],
            "{changes:?}"
        );
    }

    #[test]
    fn findings_with_the_same_outcome_are_merged() {
        let mut r = report();
        r["routes"] = json!([
            route("GET", "/a", json!({"kind": "public"}), &[]),
            route("GET", "/b", json!({"kind": "public"}), &[]),
        ]);
        let t = model(&r);
        let dos = find(&t, "D-PUBLIC");
        assert_eq!(dos.len(), 1);
        assert_eq!(dos[0].subjects, ["GET /a", "GET /b"]);
        let ids: Vec<&str> = t.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids[0], "T01");
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
    }

    #[test]
    fn validation_and_audit_are_read_from_the_routes() {
        let mut r = report();
        r["routes"][1]["validated"] = json!(true);
        let t = model(&r);
        let input = find(&t, "T-INPUT");
        assert_eq!(input[0].status, Status::Mitigated);
        assert!(input[0].control.contains("#[derive(Validate)]"));
        let audit = find(&t, "R-AUDIT");
        assert_eq!(audit[0].status, Status::Partial);
        assert_eq!(audit[0].subjects, ["POST /api/users"]);
        assert!(audit[0].fix.contains("#[audited]"));

        r["routes"][1]["audited"] = json!(true);
        let t = model(&r);
        assert!(find(&t, "R-AUDIT")[0].fix.contains("audit-trail"));
        r["features"] = json!(["oidc", "audit-trail"]);
        let t = model(&r);
        assert_eq!(find(&t, "R-AUDIT")[0].status, Status::Mitigated);
        assert!(find(&t, "R-AUDIT")[0].control.contains("ML-DSA-65"));
    }

    #[test]
    fn uploads_with_active_content_are_open() {
        let mut r = report();
        r["routes"][1] = route(
            "POST",
            "/docs",
            json!({"kind": "authenticated"}),
            &["Uploads"],
        );
        let t = model(&r);
        assert_eq!(find(&t, "T-UPLOAD")[0].status, Status::Mitigated);
        r["hardening"]["http"]["uploads"]["allowed_types"] = json!(["image/png", "image/svg+xml"]);
        let t = model(&r);
        let up = find(&t, "T-UPLOAD")[0];
        assert_eq!((up.status, up.severity), (Status::Open, Severity::High));
        assert!(up.fix.contains("image/svg+xml"));
    }

    #[test]
    fn websockets_name_the_origin_check() {
        let mut r = report();
        r["routes"][0] = route(
            "GET",
            "/live",
            json!({"kind": "authenticated"}),
            &["WsUpgrade"],
        );
        r["hardening"]["http"]["websockets"]["allowed_origins"] = json!(["https://app.example"]);
        let t = model(&r);
        let ws = find(&t, "S-WEBSOCKET")[0];
        assert_eq!(ws.status, Status::Mitigated);
        assert!(ws.control.contains("https://app.example"));
        let entries = entry_points(&Facts::from_report(&r).unwrap());
        assert_eq!(entries[0][0], "WebSocket");
    }

    fn ai(personal_data: &str, approve: bool, roles: bool) -> Value {
        let mut agent_props = vec![json!({"name": "phurax:tools", "value": "refund,lookup"})];
        if approve {
            agent_props.push(json!({"name": "phurax:approval-required", "value": "refund"}));
        }
        let mut purpose_props = vec![
            json!({"name": "phurax:risk", "value": "high"}),
            json!({"name": "phurax:personal-data", "value": personal_data}),
        ];
        if roles {
            purpose_props.push(json!({"name": "phurax:roles", "value": "agent"}));
        }
        json!({
            "components": [
                {"type": "machine-learning-model", "bom-ref": "model:claude", "name": "claude-x", "group": "anthropic"},
                {"type": "application", "bom-ref": "purpose:refunds", "name": "refunds", "properties": purpose_props},
                {"type": "application", "bom-ref": "agent:support", "name": "support", "properties": agent_props},
            ],
            "dependencies": [
                {"ref": "agent:support", "dependsOn": ["purpose:refunds", "model:claude"]},
            ],
            "findings": [],
        })
    }

    #[test]
    fn agents_with_tools_in_high_risk_uses_need_approval() {
        let mut r = report();
        r["ai"] = ai("allow", false, false);
        let t = model(&r);
        let agent = find(&t, "E-AGENT")[0];
        assert_eq!(
            (agent.status, agent.severity),
            (Status::Open, Severity::High)
        );
        assert!(agent.fix.contains("approve"));
        let pii = find(&t, "I-LLM")[0];
        assert_eq!((pii.status, pii.severity), (Status::Open, Severity::High));
        assert!(pii.fix.contains("personal_data = \"redact\""));
        assert_eq!(find(&t, "E-AI-USE")[0].status, Status::Open);
        assert_eq!(find(&t, "D-LLM-COST")[0].status, Status::Partial);

        r["ai"] = ai("redact", true, true);
        let t = model(&r);
        let agent = find(&t, "E-AGENT")[0];
        assert_eq!(agent.status, Status::Mitigated);
        // auto mode (the default) is a reviewer model, not a person: the
        // control must not claim every call waits.
        assert!(
            !agent.control.contains("wait for approval"),
            "{}",
            agent.control
        );
        assert!(
            agent.control.contains("mode = \"auto\"") && agent.control.contains("reviewer model"),
            "{}",
            agent.control
        );
        assert_eq!(find(&t, "I-LLM")[0].status, Status::Mitigated);
        assert_eq!(find(&t, "E-AI-USE")[0].status, Status::Mitigated);
        let b = boundaries(&Facts::from_report(&r).unwrap());
        assert!(b.iter().any(|b| b.name == "application → LLM providers"));
    }

    #[test]
    fn plaintext_third_parties_are_open() {
        let mut r = report();
        r["third_parties"]["services"] = json!([
            {"bom-ref": "cache:redis", "name": "cache.example.com", "group": "cache",
             "endpoints": ["redis://cache.example.com:6379"],
             "properties": [{"name": "phurax:source", "value": "redis.url"}]},
            {"bom-ref": "api:pay", "name": "pay.example.com", "group": "api",
             "endpoints": ["https://pay.example.com"],
             "properties": [{"name": "phurax:source", "value": "rest_clients.pay.base_url"}]},
            {"bom-ref": "database:db", "name": "db.example.com", "group": "database",
             "endpoints": ["oracle://db.example.com:1521"],
             "properties": [{"name": "phurax:source", "value": "db.url"}]},
            {"bom-ref": "broker:rabbitmq", "name": "mq.example.com", "group": "broker",
             "endpoints": ["amqp://mq.example.com:5672"],
             "properties": [{"name": "phurax:source", "value": "messaging.url"}]},
        ]);
        let t = model(&r);
        let transit = find(&t, "T-TRANSIT");
        assert!(transit.iter().any(|x| x.status == Status::Open
            && x.severity == Severity::High
            && x.subjects
                == [
                    "cache.example.com (redis.url)",
                    "mq.example.com (messaging.url)"
                ]));
        assert!(
            transit
                .iter()
                .any(|x| x.status == Status::Mitigated && x.subjects[0].starts_with("pay."))
        );
        // A scheme that does not tell is no proof of TLS.
        assert!(
            transit
                .iter()
                .any(|x| x.status == Status::Partial && x.subjects == ["db.example.com (db.url)"])
        );
        assert!(
            !transit.iter().any(|x| x.status == Status::Mitigated
                && x.subjects.iter().any(|s| s.starts_with("db.")))
        );
        let f = Facts::from_report(&r).unwrap();
        let e = elements("shop", &f);
        assert!(
            e.iter()
                .any(|e| e.kind == "store" && e.detail.contains("cache.example.com"))
        );
        assert!(
            e.iter()
                .any(|e| e.kind == "external" && e.name == "pay.example.com")
        );
    }

    #[test]
    fn mcp_tools_and_tenants() {
        let mut r = report();
        r["tools"] = json!([
            {"name": "delete_order", "access": {"kind": "public"}, "access_text": "public",
             "destructive": true, "read_only": false},
        ]);
        r["hardening"]["mcp"]["output_guard"] = json!("off");
        r["hardening"]["auth"]["tenant_claim"] = json!(true);
        let t = model(&r);
        let tool = find(&t, "E-MCP-TOOLS")[0];
        assert_eq!((tool.status, tool.severity), (Status::Open, Severity::High));
        assert_eq!(find(&t, "T-PROMPT-INJECTION")[0].status, Status::Open);
        assert_eq!(find(&t, "I-TENANT")[0].status, Status::Partial);
        assert!(
            boundaries(&Facts::from_report(&r).unwrap())
                .iter()
                .any(|b| b.name == "tenant ↔ tenant")
        );
    }

    #[test]
    fn authentication_controls_are_named() {
        let t = model(&report());
        let s = find(&t, "S-AUTH")[0];
        assert_eq!(s.status, Status::Mitigated);
        assert!(s.control.contains("asymmetric"));
        assert_eq!(find(&t, "S-TOKEN-REPLAY")[0].status, Status::Partial);

        let mut r = report();
        r["hardening"]["auth"]["oidc"] = json!(false);
        let s = find(&model(&r), "S-AUTH")[0].clone();
        assert_eq!(s.status, Status::Partial);
        assert!(s.fix.contains("[auth.oidc] issuer"));
    }

    #[test]
    fn old_reports_and_broken_configurations_are_refused() {
        let mut r = report();
        r.as_object_mut().unwrap().remove("hardening");
        assert!(
            Facts::from_report(&r)
                .unwrap_err()
                .to_string()
                .contains("update the phurax dependency")
        );
        let mut r = report();
        r["hardening"] = json!({"error": "unknown key `x`"});
        assert!(Facts::from_report(&r).is_err());
    }

    #[test]
    fn markdown_and_json_carry_the_model() {
        let r = report();
        let f = Facts::from_report(&r).unwrap();
        let t = threats(&f);
        let md = to_markdown("shop", "1.0.0", &f, &t);
        for part in [
            "# Threat model: shop 1.0.0",
            "## Elements",
            "## Trust boundaries",
            "| internet → application | 2 HTTP endpoint(s) |",
            "## Entry points",
            "`#[roles_allowed(\"admin\")]`",
            "## Threats (STRIDE)",
            "## Open items",
            "| Anonymous internet clients |",
        ] {
            assert!(md.contains(part), "missing {part}:\n{md}");
        }
        let json = to_json("shop", "1.0.0", &f, &t);
        assert_eq!(json["threats"].as_array().unwrap().len(), t.len());
        assert_eq!(
            json["entry_points"][1]["access"],
            "#[roles_allowed(\"admin\")]"
        );
        assert!(summary(&t).contains("open and high"));
        assert_eq!(cell("a|b\nc"), "a\\|b c");
    }

    /// Subjects, threats and fixes name what the application reports
    /// (paths, tool names): the terminal summary writes control and bidi
    /// characters in them as visible escapes.
    #[test]
    fn the_summary_escapes_what_the_application_reports() {
        let t = Threat {
            id: "T01".into(),
            rule: "r",
            stride: Stride::Spoofing,
            element: "e",
            subjects: vec!["GET /x\u{1b}]0;T\u{7}".into()],
            status: Status::Open,
            severity: Severity::High,
            threat: "a\u{9b}31m".into(),
            control: String::new(),
            fix: "b\u{202e}c\nforged".into(),
        };
        let s = summary(&[t]);
        for c in ['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}'] {
            assert!(!s.contains(c), "{s:?}");
        }
        assert!(s.contains("GET /x\\u{1b}]0;T\\u{7}"), "{s}");
        assert_eq!(s.lines().count(), 2, "{s}");
    }
}
