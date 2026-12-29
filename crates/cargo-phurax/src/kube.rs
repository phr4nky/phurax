//! `cargo-phurax kube`: Kubernetes manifests with secure defaults.
//!
//! Deployment, Service, ServiceAccount (no API token), NetworkPolicy (only
//! the HTTP port is reachable; no egress to the cloud metadata service)
//! and, with more than one replica, a
//! PodDisruptionBudget. The pod runs as the distroless `nonroot` user with a
//! read-only root filesystem, no privilege escalation, all capabilities
//! dropped and the runtime's seccomp profile; probes use `/q/health/*`.
//!
//! Optional: an Ingress with TLS only (`--host`) that does not publish the
//! management routes under `/q/` (they go to a Service without endpoints),
//! a HorizontalPodAutoscaler
//! (`--max-replicas`) and single environment variables from Secrets
//! (`--secret-env NAME=secret/key`) or a Secret mounted as files that the
//! application reloads (`--secret-files`). Secret values never appear in
//! the manifests, only references.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use toml_edit::DocumentMut;

/// Options of `cargo-phurax kube`.
#[derive(Debug, Clone)]
pub struct KubeOptions {
    /// Container image; default `<name>:<version>`.
    pub image: Option<String>,
    /// Kubernetes namespace (omitted when `None`).
    pub namespace: Option<String>,
    /// Number of pods.
    pub replicas: u32,
    /// A Secret whose keys become environment variables (`PHURAX_*`).
    pub env_from_secret: Option<String>,
    /// CPU request / limit, memory request / limit.
    pub cpu: (String, String),
    /// Memory request / limit.
    pub memory: (String, String),
    /// Ingress host: an Ingress with TLS is generated.
    pub host: Option<String>,
    /// TLS Secret of the Ingress (default `<name>-tls`).
    pub tls_secret: Option<String>,
    /// `ingressClassName`.
    pub ingress_class: Option<String>,
    /// cert-manager ClusterIssuer that issues the TLS certificate.
    pub cert_manager_issuer: Option<String>,
    /// Namespace of the ingress controller: its pods may reach the pods.
    pub ingress_namespace: Option<String>,
    /// More namespaces whose pods may reach the pods (a Prometheus, other
    /// services calling this one). Pods of the own namespace always may.
    pub allow_namespaces: Vec<String>,
    /// Every pod in the cluster may reach the pods (no `from` in the
    /// NetworkPolicy), as before the default was the own namespace.
    pub allow_all_namespaces: bool,
    /// Upper bound of a HorizontalPodAutoscaler (`replicas` is the lower).
    pub max_replicas: Option<u32>,
    /// Average CPU utilisation the autoscaler aims at, in percent.
    pub cpu_target: u32,
    /// `NAME=secret/key`: environment variable from one key of a Secret.
    pub secret_env: Vec<String>,
    /// A Secret mounted as files and read as `[secrets] dir`: its values are
    /// reloaded when Kubernetes updates them.
    pub secret_files: Option<String>,
}

impl Default for KubeOptions {
    fn default() -> Self {
        Self {
            image: None,
            namespace: None,
            replicas: 2,
            env_from_secret: None,
            cpu: ("100m".into(), "1".into()),
            memory: ("128Mi".into(), "512Mi".into()),
            host: None,
            tls_secret: None,
            ingress_class: None,
            cert_manager_issuer: None,
            ingress_namespace: None,
            allow_namespaces: Vec::new(),
            allow_all_namespaces: false,
            max_replicas: None,
            cpu_target: 70,
            secret_env: Vec::new(),
            secret_files: None,
        }
    }
}

/// A DNS-1123 label: what Kubernetes accepts as a name.
fn k8s_name(name: &str) -> Result<String> {
    let n: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == '_' { '-' } else { c })
        .collect();
    let ok = !n.is_empty()
        && n.len() <= 63
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && !n.ends_with('-');
    if !ok {
        bail!(
            "`{}` cannot be a Kubernetes name (lowercase letters, digits, `-`, at most 63)",
            crate::term::safe(name)
        );
    }
    Ok(n)
}

/// Name of the endpoint-less Service the Ingress sends `/q/*` to: `<app>-closed`,
/// shortened to stay a valid Service name (63 characters).
fn closed_service(app: &str) -> String {
    const SUFFIX: &str = "-closed";
    let mut base = &app[..app.len().min(63 - SUFFIX.len())];
    base = base.trim_end_matches('-');
    format!("{base}{SUFFIX}")
}

/// A DNS name for an Ingress host (no wildcard, no port, no scheme).
fn host_name(host: &str) -> Result<String> {
    let h = host.to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && h.contains('.');
    if !ok {
        bail!(
            "`{host}` is not a host name for an Ingress (e.g. shop.example.com, no scheme, port or wildcard)"
        );
    }
    Ok(h)
}

/// An environment variable name for `--secret-env`.
fn env_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if !ok {
        bail!("`{name}` is not an environment variable name (A-Z, 0-9, _)");
    }
    if matches!(name, "PHURAX_PROFILE" | "PHURAX_SERVER__PORT") {
        bail!("`{name}` is set by the manifest itself");
    }
    Ok(())
}

/// Where `--secret-files` mounts the Secret.
const SECRET_FILES_DIR: &str = "/run/secrets/phurax";

/// IPv4 credential endpoints the NetworkPolicy keeps the pods away from,
/// as the framework's SSRF guard does: all of link-local 169.254.0.0/16
/// (instance metadata of AWS, GCP, Azure, OCI, Tencent Cloud at
/// 169.254.0.23 …, the GKE metadata server, ECS task credentials, the EKS
/// Pod Identity Agent), the Azure WireServer 168.63.129.16 and Alibaba
/// Cloud metadata 100.100.100.200.
const METADATA_V4: &str = r#"["169.254.0.0/16", "168.63.129.16/32", "100.100.100.200/32"]"#;

/// DNS servers on blocked addresses that pods may still query (port 53
/// only): NodeLocal DNSCache's default 169.254.20.10 and Azure DNS on the
/// WireServer address.
const DNS_V4: [&str; 2] = ["169.254.20.10/32", "168.63.129.16/32"];

/// IPv6 credential endpoints: AWS instance metadata, the EKS Pod Identity
/// Agent, GCP instance metadata (IPv6-only instances) and OCI instance
/// metadata (IPv6-only VNICs).
const METADATA_V6: &str =
    r#"["fd00:ec2::254/128", "fd00:ec2::23/128", "fd20:ce::254/128", "fd00:c1::a9fe:a9fe/128"]"#;

/// `NAME=secret/key` → (name, secret, key).
fn secret_env(spec: &str) -> Result<(String, String, String)> {
    let parsed = spec.split_once('=').and_then(|(name, r)| {
        let (secret, key) = r.split_once('/')?;
        Some((name, secret, key))
    });
    // The right-hand side is never echoed: it may be a secret value given by
    // mistake.
    let Some((name, secret, key)) = parsed else {
        let name = spec.split_once('=').map_or("", |(n, _)| n);
        bail!(
            "--secret-env {name}=…: expected NAME=secret/key (a reference such as \
             PHURAX_DB__URL=db-credentials/url, never the value itself)"
        );
    };
    env_name(name)?;
    let key_ok = !key.is_empty()
        && key.len() <= 253
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    if !key_ok {
        bail!(
            "--secret-env {name}=…: the key is not a Secret key (letters, digits, -, _, .); \
             give a reference such as PHURAX_DB__URL=db-credentials/url, never the value itself"
        );
    }
    Ok((name.to_string(), k8s_name(secret)?, key.to_string()))
}

/// YAML scalar: quoted unless it is plainly safe.
fn q(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@".contains(c))
        && !s.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == ':' || c == '@')
        && !matches!(s, "true" | "false" | "null" | "yes" | "no" | "on" | "off");
    if plain {
        s.to_string()
    } else {
        // Double-quoted YAML: every line break and control character
        // escaped, so a value (a version from Cargo.toml) stays one scalar
        // and cannot start a line of its own (`---`, a new key).
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}') => {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
}

/// Reads the package name and version from `Cargo.toml` and the port from
/// `phurax.toml` (`[prod]` overrides the top level).
pub fn project(dir: &Path) -> Result<(String, String, u16)> {
    let manifest = crate::fsx::checkout_file(dir, "Cargo.toml")?
        .with_context(|| format!("no Cargo.toml in {}", dir.display()))?;
    let text = crate::fsx::read_checkout(&manifest)?;
    let doc: DocumentMut = text.parse()?;
    let pkg = doc
        .get("package")
        .context("Cargo.toml has no [package] (run this in the application's directory)")?;
    let name = pkg
        .get("name")
        .and_then(|v| v.as_str())
        .context("package.name missing")?
        .to_string();
    let version = pkg
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();
    let mut port = 8080u16;
    if let Some(cfg) = crate::fsx::checkout_file(dir, "phurax.toml")? {
        let cfg = crate::fsx::read_checkout(&cfg)?;
        let cfg: DocumentMut = cfg.parse().context("phurax.toml is not valid TOML")?;
        let read = |t: Option<&toml_edit::Item>| {
            t.and_then(|s| s.get("server"))
                .and_then(|s| s.get("port"))
                .and_then(|p| p.as_integer())
        };
        if let Some(p) = read(Some(cfg.as_item())) {
            port = u16::try_from(p).context("server.port out of range")?;
        }
        if let Some(p) = read(cfg.get("prod")) {
            port = u16::try_from(p).context("[prod] server.port out of range")?;
        }
    }
    if port == 0 {
        bail!("server.port is 0 (random); set a fixed port for Kubernetes");
    }
    Ok((name, version, port))
}

/// Renders all manifests as one multi-document YAML.
pub fn render(name: &str, version: &str, port: u16, o: &KubeOptions) -> Result<String> {
    let app = k8s_name(name)?;
    if let Some(max) = o.max_replicas
        && max < o.replicas
    {
        bail!(
            "--max-replicas ({max}) is below --replicas ({})",
            o.replicas
        );
    }
    if !(1..=100).contains(&o.cpu_target) {
        bail!("--cpu-target must be a percentage between 1 and 100");
    }
    let host = o.host.as_deref().map(host_name).transpose()?;
    if host.is_none()
        && (o.tls_secret.is_some()
            || o.ingress_class.is_some()
            || o.cert_manager_issuer.is_some()
            || o.ingress_namespace.is_some())
    {
        bail!(
            "--tls-secret, --ingress-class, --cert-manager-issuer and --ingress-namespace need --host"
        );
    }
    if o.allow_all_namespaces && (o.ingress_namespace.is_some() || !o.allow_namespaces.is_empty()) {
        bail!(
            "--allow-all-namespaces admits every pod already: drop --ingress-namespace and \
             --allow-namespace, or drop --allow-all-namespaces to admit only those"
        );
    }
    // The NetworkPolicy admits the own namespace and the namespaces named;
    // with an Ingress the controller's namespace must be among them.
    if host.is_some() && o.ingress_namespace.is_none() && !o.allow_all_namespaces {
        bail!(
            "--host needs --ingress-namespace <namespace of the ingress controller> (e.g. \
             ingress-nginx): the NetworkPolicy admits only pods of the own namespace and the \
             ones named, so the controller could not reach the pods. --allow-all-namespaces \
             admits every pod in the cluster instead"
        );
    }
    let mut from_namespaces = Vec::new();
    for ns in o.ingress_namespace.iter().chain(&o.allow_namespaces) {
        let ns = k8s_name(ns)?;
        if !from_namespaces.contains(&ns) {
            from_namespaces.push(ns);
        }
    }
    let secret_envs = o
        .secret_env
        .iter()
        .map(|s| secret_env(s))
        .collect::<Result<Vec<_>>>()?;
    let secret_files = o.secret_files.as_deref().map(k8s_name).transpose()?;
    let image = o
        .image
        .clone()
        .unwrap_or_else(|| format!("{app}:{version}"));
    if image.contains(char::is_whitespace) {
        bail!("invalid image `{}`", crate::term::safe(&image));
    }
    let ns = match &o.namespace {
        Some(n) => format!("\n  namespace: {}", k8s_name(n)?),
        None => String::new(),
    };
    let labels = format!(
        "app.kubernetes.io/name: {app}\n    app.kubernetes.io/version: {}\n    app.kubernetes.io/managed-by: cargo-phurax",
        q(version)
    );
    let mut y = String::new();
    let _ = write!(
        y,
        r#"# Generated by `cargo-phurax kube` – review before applying.
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {app}{ns}
  labels:
    {labels}
automountServiceAccountToken: false
---
apiVersion: v1
kind: Service
metadata:
  name: {app}{ns}
  labels:
    {labels}
spec:
  selector:
    app.kubernetes.io/name: {app}
  ports:
    - name: http
      port: 80
      targetPort: http
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {app}{ns}
  labels:
    {labels}
spec:{replicas}
  revisionHistoryLimit: 3
  selector:
    matchLabels:
      app.kubernetes.io/name: {app}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: {app}
        app.kubernetes.io/version: {version}
    spec:
      serviceAccountName: {app}
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      terminationGracePeriodSeconds: 30
      containers:
        - name: app
          image: {image}
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: {port}
          env:
            - name: PHURAX_PROFILE
              value: prod
            - name: PHURAX_SERVER__PORT
              value: "{port}"
"#,
        // With an autoscaler the replica count is its business: a fixed
        // value would be reset on every `kubectl apply`.
        replicas = if o.max_replicas.is_some() {
            String::new()
        } else {
            format!("\n  replicas: {}", o.replicas)
        },
        version = q(version),
        image = q(&image),
    );
    if secret_files.is_some() {
        // `[secrets] dir`: every key of the Secret is one file, read again
        // while running, so a rotated value needs no restart.
        let _ = writeln!(
            y,
            "            - name: PHURAX_SECRETS__DIR\n              value: {SECRET_FILES_DIR}"
        );
    }
    for (name, secret, key) in &secret_envs {
        let _ = write!(
            y,
            "            - name: {name}\n              valueFrom:\n                secretKeyRef:\n                  name: {secret}\n                  key: {}\n",
            q(key)
        );
    }
    if let Some(secret) = &o.env_from_secret {
        let _ = write!(
            y,
            "          envFrom:\n            - secretRef:\n                name: {}\n",
            k8s_name(secret)?
        );
    }
    let _ = write!(
        y,
        r#"          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            privileged: false
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: {cpu_req}
              memory: {mem_req}
            limits:
              cpu: {cpu_lim}
              memory: {mem_lim}
          startupProbe:
            httpGet:
              path: /q/health/live
              port: http
            periodSeconds: 2
            failureThreshold: 30
          livenessProbe:
            httpGet:
              path: /q/health/live
              port: http
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /q/health/ready
              port: http
            periodSeconds: 5
          volumeMounts:
            - name: tmp
              mountPath: /tmp
{secret_mount}      volumes:
        - name: tmp
          emptyDir:
            sizeLimit: 64Mi
{secret_volume}---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {app}{ns}
  labels:
    {labels}
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: {app}
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - ports:
        - port: http
{from}  # Everything but the cloud credential endpoints: a request forgery in
  # the application cannot read them. 169.254.0.0/16 (link-local: instance
  # metadata 169.254.169.254, GKE metadata server 169.254.169.252, Tencent
  # Cloud 169.254.0.23, ECS task credentials 169.254.170.2, EKS Pod Identity
  # Agent 169.254.170.23 …), 168.63.129.16 (Azure WireServer),
  # 100.100.100.200 (Alibaba Cloud), fd00:ec2::254 and fd00:ec2::23 (AWS
  # instance metadata, EKS Pod Identity Agent), fd20:ce::254 (GCP) and
  # fd00:c1::a9fe:a9fe (OCI) instance metadata on IPv6-only nodes. DNS (port
  # 53) stays open to NodeLocal DNSCache (169.254.20.10) and Azure DNS
  # (168.63.129.16). If the application needs one of them (e.g. Workload
  # Identity), allow that one only. Narrow this to the services the
  # application calls.
  egress:
    - to:
        - namespaceSelector: {{}}
        - ipBlock:
            cidr: 0.0.0.0/0
            except: {METADATA_V4}
        - ipBlock:
            cidr: ::/0
            except: {METADATA_V6}
    - to:
{dns_to}      ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
"#,
        dns_to = DNS_V4
            .iter()
            .map(|c| format!("        - ipBlock:\n            cidr: {c}\n"))
            .collect::<String>(),
        from = if o.allow_all_namespaces {
            // Asked for: every pod in the cluster.
            String::new()
        } else {
            // Pods of the own namespace, and of the namespaces named (the
            // ingress controller's): not every pod in the cluster.
            let mut f = "      from:\n        - podSelector: {}\n".to_string();
            for ns in &from_namespaces {
                let _ = write!(
                    f,
                    "        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: {ns}\n"
                );
            }
            f
        },
        secret_mount = if secret_files.is_some() {
            format!(
                "            - name: secrets\n              mountPath: {SECRET_FILES_DIR}\n              readOnly: true\n"
            )
        } else {
            String::new()
        },
        secret_volume = match &secret_files {
            // Readable by the pod's user and group only.
            Some(secret) => format!(
                "        - name: secrets\n          secret:\n            secretName: {secret}\n            defaultMode: 0440\n"
            ),
            None => String::new(),
        },
        cpu_req = q(&o.cpu.0),
        cpu_lim = q(&o.cpu.1),
        mem_req = q(&o.memory.0),
        mem_lim = q(&o.memory.1),
    );
    if let Some(host) = &host {
        let tls_secret = match &o.tls_secret {
            Some(s) => k8s_name(s)?,
            None => format!("{app}-tls"),
        };
        let mut annotations = String::new();
        if let Some(issuer) = &o.cert_manager_issuer {
            let _ = write!(
                annotations,
                "\n  annotations:\n    cert-manager.io/cluster-issuer: {}",
                k8s_name(issuer)?
            );
        }
        let class = match &o.ingress_class {
            Some(c) => format!("\n  ingressClassName: {}", k8s_name(c)?),
            None => String::new(),
        };
        let closed = closed_service(&app);
        let _ = write!(
            y,
            r#"---
# A Service without selector and without endpoints: the Ingress sends the
# framework's management routes (/q/health, /q/metrics, /q/openapi, the Dev
# UI) here, so they are not published; the controller answers 503. The
# kubelet probes and in-cluster scrapers reach /q/* on the pod directly (in
# prod /q/metrics needs [metrics] token or allow_private_peers = true).
apiVersion: v1
kind: Service
metadata:
  name: {closed}{ns}
  labels:
    {labels}
spec:
  ports:
    - name: http
      port: 80
---
# The Ingress publishes the application's routes only: the longest matching
# path wins, so /q and everything below it (/q/...) goes to {closed}. If an
# external monitor needs /q/health, add a path for it (Exact
# /q/health/ready) to the {app} Service yourself.
# Behind it every request comes from an ingress controller pod. In
# phurax.toml under [http.rate_limit] list only the controller there:
# trusted_proxies = ["<ingress controller pod IPs or CIDR>"] (its pod IPs,
# a range only its pods get, or the source range of its Service), so the
# client address comes from X-Forwarded-For. Do not list the whole pod
# network: every pod in it could then forge its client address and get a
# fresh rate limit and connection share per forged address. Unlisted, all
# clients share one http.max_connections_per_client share and one rate limit.
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {app}{ns}
  labels:
    {labels}{annotations}
spec:{class}
  tls:
    - hosts:
        - {host}
      secretName: {tls_secret}
  rules:
    - host: {host}
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: {app}
                port:
                  name: http
          - path: /q
            pathType: Prefix
            backend:
              service:
                name: {closed}
                port:
                  name: http
"#
        );
    }
    if let Some(max) = o.max_replicas {
        let _ = write!(
            y,
            r#"---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: {app}{ns}
  labels:
    {labels}
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: {app}
  minReplicas: {min}
  maxReplicas: {max}
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: {target}
  behavior:
    scaleDown:
      stabilizationWindowSeconds: 300
"#,
            min = o.replicas,
            target = o.cpu_target,
        );
    }
    if o.replicas > 1 {
        let _ = write!(
            y,
            r#"---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: {app}{ns}
  labels:
    {labels}
spec:
  maxUnavailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: {app}
"#
        );
    }
    Ok(y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn manifests_are_hardened() {
        let y = render(
            "my_shop",
            "0.3.1",
            9000,
            &KubeOptions {
                env_from_secret: Some("shop-secrets".into()),
                namespace: Some("prod".into()),
                ..Default::default()
            },
        )
        .unwrap();
        for needle in [
            "name: my-shop",
            "namespace: prod",
            "image: my-shop:0.3.1",
            "containerPort: 9000",
            "value: \"9000\"",
            "runAsNonRoot: true",
            "readOnlyRootFilesystem: true",
            "allowPrivilegeEscalation: false",
            "drop: [\"ALL\"]",
            "type: RuntimeDefault",
            "automountServiceAccountToken: false",
            "path: /q/health/ready",
            "name: shop-secrets",
            "kind: NetworkPolicy",
            "kind: PodDisruptionBudget",
            "app.kubernetes.io/version: \"0.3.1\"",
        ] {
            assert!(y.contains(needle), "missing `{needle}`:\n{y}");
        }
        assert_eq!(y.matches("\n---\n").count(), 4);
        assert!(y.contains("  replicas: 2"));
        assert!(!y.contains("kind: Ingress"));
        assert!(!y.contains("HorizontalPodAutoscaler"));
        let single = render(
            "a",
            "1",
            8080,
            &KubeOptions {
                replicas: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!single.contains("PodDisruptionBudget"));
    }

    #[test]
    fn a_version_cannot_add_documents_and_egress_is_restricted() {
        let evil = "1\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: x";
        let y = render(
            "shop",
            evil,
            8080,
            &KubeOptions {
                image: Some("shop:1".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(y.matches("\n---\n").count(), 4, "{y}");
        assert!(!y.contains("\nkind: Pod\n"), "{y}");
        for needle in [
            "policyTypes: [\"Ingress\", \"Egress\"]",
            "  egress:\n    - to:\n        - namespaceSelector: {}\n",
        ] {
            assert!(y.contains(needle), "missing `{needle}`:\n{y}");
        }
        // Every credential endpoint is excluded from the allowed egress.
        for blocked in [
            "169.254.0.0/16",
            "168.63.129.16/32",
            "100.100.100.200/32",
            "fd00:ec2::254/128",
            "fd00:ec2::23/128",
            "fd20:ce::254/128",
            "fd00:c1::a9fe:a9fe/128",
        ] {
            assert!(
                y.contains(&format!("\"{blocked}\"")),
                "`{blocked}` not excluded:\n{y}"
            );
        }
        assert!(
            y.contains(&format!(
                "cidr: 0.0.0.0/0\n            except: {METADATA_V4}\n"
            )),
            "{y}"
        );
        assert!(
            y.contains(&format!("cidr: ::/0\n            except: {METADATA_V6}\n")),
            "{y}"
        );
        // Every metadata address the framework's SSRF guard refuses is
        // excluded (Tencent 169.254.0.23, the EKS agent, Azure WireServer),
        // and the only way back to them is DNS on port 53.
        let except: Vec<&str> = serde_json::from_str(METADATA_V4).unwrap();
        let nets: Vec<(u32, u32)> = except
            .iter()
            .map(|c| {
                let (addr, prefix) = c.split_once('/').unwrap();
                let addr: std::net::Ipv4Addr = addr.parse().unwrap();
                let mask = u32::MAX << (32 - prefix.parse::<u32>().unwrap());
                (u32::from(addr) & mask, mask)
            })
            .collect();
        let blocked =
            |ip: std::net::Ipv4Addr| nets.iter().any(|(net, mask)| u32::from(ip) & mask == *net);
        for ip in [
            "169.254.169.254",
            "169.254.169.252",
            "169.254.170.2",
            "169.254.170.23",
            "169.254.0.23",
            "169.254.42.1",
            "168.63.129.16",
            "100.100.100.200",
        ] {
            let ip: std::net::Ipv4Addr = ip.parse().unwrap();
            assert!(blocked(ip), "{ip} is reachable");
        }
        for public in ["8.8.8.8", "10.0.0.1", "168.63.129.17"] {
            let ip: std::net::Ipv4Addr = public.parse().unwrap();
            assert!(!blocked(ip), "{ip} is blocked");
        }
        assert!(
            y.contains(
                "    - to:\n        - ipBlock:\n            cidr: 169.254.20.10/32\n        \
                 - ipBlock:\n            cidr: 168.63.129.16/32\n      ports:\n        \
                 - port: 53\n          protocol: UDP\n        - port: 53\n          protocol: TCP\n"
            ),
            "{y}"
        );
    }

    #[test]
    fn secret_files_are_mounted_read_only() {
        let y = render(
            "shop",
            "1.0.0",
            8080,
            &KubeOptions {
                secret_files: Some("shop-secrets".into()),
                ..Default::default()
            },
        )
        .unwrap();
        for needle in [
            "- name: PHURAX_SECRETS__DIR\n              value: /run/secrets/phurax\n",
            "            - name: secrets\n              mountPath: /run/secrets/phurax\n              readOnly: true\n      volumes:",
            "        - name: secrets\n          secret:\n            secretName: shop-secrets\n            defaultMode: 0440\n---",
        ] {
            assert!(y.contains(needle), "missing `{needle}`:\n{y}");
        }
        let plain = render("shop", "1.0.0", 8080, &KubeOptions::default()).unwrap();
        assert!(!plain.contains("PHURAX_SECRETS__DIR") && !plain.contains("name: secrets"));
        let bad = render(
            "shop",
            "1.0.0",
            8080,
            &KubeOptions {
                secret_files: Some("not a name".into()),
                ..Default::default()
            },
        );
        assert!(bad.is_err());
    }

    #[test]
    fn ingress_autoscaler_and_secret_env() {
        let y = render(
            "shop",
            "1.0.0",
            8080,
            &KubeOptions {
                host: Some("Shop.Example.com".into()),
                ingress_class: Some("nginx".into()),
                cert_manager_issuer: Some("letsencrypt".into()),
                ingress_namespace: Some("ingress-nginx".into()),
                max_replicas: Some(10),
                secret_env: vec![
                    "PHURAX_DB__URL=db-credentials/url".into(),
                    "PHURAX_AUTH__OIDC__AUDIENCE=oidc/audience".into(),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        for needle in [
            "kind: Ingress",
            "ingressClassName: nginx",
            "cert-manager.io/cluster-issuer: letsencrypt",
            "        - shop.example.com",
            "secretName: shop-tls",
            "    - host: shop.example.com",
            "kubernetes.io/metadata.name: ingress-nginx",
            "kind: HorizontalPodAutoscaler",
            "minReplicas: 2",
            "maxReplicas: 10",
            "averageUtilization: 70",
            "- name: PHURAX_DB__URL\n              valueFrom:\n                secretKeyRef:\n                  name: db-credentials\n                  key: url",
            "name: oidc",
        ] {
            assert!(y.contains(needle), "missing `{needle}`:\n{y}");
        }
        // Only the ingress controller is to be trusted, not the pod network:
        // any pod in it could forge its client address.
        assert!(
            y.contains("<ingress controller pod IPs or CIDR>")
                && y.contains("Do not list the whole pod")
                && !y.contains("pod network (CIDR)"),
            "{y}"
        );
        // The autoscaler owns the replica count.
        assert!(!y.contains("  replicas: 2"), "{y}");
        assert_eq!(y.matches("\n---\n").count(), 7);

        let bad = |o: KubeOptions| render("shop", "1", 8080, &o).unwrap_err().to_string();
        for (o, msg) in [
            (
                KubeOptions {
                    host: Some("https://shop.example.com".into()),
                    ..Default::default()
                },
                "host name",
            ),
            (
                KubeOptions {
                    host: Some("*.example.com".into()),
                    ..Default::default()
                },
                "host name",
            ),
            (
                KubeOptions {
                    tls_secret: Some("x".into()),
                    ..Default::default()
                },
                "need --host",
            ),
            (
                KubeOptions {
                    max_replicas: Some(1),
                    ..Default::default()
                },
                "below --replicas",
            ),
            (
                KubeOptions {
                    cpu_target: 0,
                    ..Default::default()
                },
                "cpu-target",
            ),
            (
                KubeOptions {
                    secret_env: vec!["db-url=x/y".into()],
                    ..Default::default()
                },
                "environment variable",
            ),
            (
                KubeOptions {
                    secret_env: vec!["PHURAX_DB__URL=postgres://u:p@h/db".into()],
                    ..Default::default()
                },
                "",
            ),
            (
                KubeOptions {
                    secret_env: vec!["PHURAX_PROFILE=x/y".into()],
                    ..Default::default()
                },
                "set by the manifest",
            ),
        ] {
            let e = bad(o);
            assert!(e.contains(msg), "{e}");
            assert!(!e.contains("u:p@h"), "secret value echoed: {e}");
        }
    }

    /// The paths of the Ingress document: `(path, pathType, service)`.
    fn ingress_paths(y: &str) -> Vec<(String, String, String)> {
        let doc = y
            .split("\n---\n")
            .find(|d| d.contains("\nkind: Ingress\n"))
            .expect("an Ingress");
        let mut out = Vec::new();
        let mut lines = doc.lines().map(str::trim);
        while let Some(l) = lines.next() {
            if let Some(path) = l.strip_prefix("- path: ") {
                let kind = lines.next().unwrap().strip_prefix("pathType: ").unwrap();
                assert_eq!(lines.next(), Some("backend:"));
                assert_eq!(lines.next(), Some("service:"));
                let svc = lines.next().unwrap().strip_prefix("name: ").unwrap();
                out.push((path.into(), kind.into(), svc.into()));
            }
        }
        out
    }

    /// The NetworkPolicy admits the own namespace and the namespaces named,
    /// not every pod in the cluster (`/q/metrics` and the management routes
    /// are served to in-cluster callers); `--allow-all-namespaces` widens it.
    #[test]
    fn only_named_namespaces_reach_the_pods() {
        let policy = |o: &KubeOptions| -> String {
            let y = render("shop", "1.0.0", 8080, o).unwrap();
            let doc = y
                .split("\n---\n")
                .find(|d| d.contains("\nkind: NetworkPolicy\n"))
                .unwrap()
                .to_string();
            doc.split("  egress:").next().unwrap().to_string()
        };
        let own = policy(&KubeOptions::default());
        assert!(
            own.contains(
                "    - ports:\n        - port: http\n      from:\n        - podSelector: {}\n"
            ),
            "{own}"
        );
        assert!(!own.contains("namespaceSelector"), "{own}");
        let named = policy(&KubeOptions {
            host: Some("shop.example.com".into()),
            ingress_namespace: Some("ingress-nginx".into()),
            allow_namespaces: vec!["monitoring".into(), "ingress-nginx".into()],
            ..Default::default()
        });
        assert!(named.contains("- podSelector: {}"), "{named}");
        assert_eq!(named.matches("namespaceSelector").count(), 2, "{named}");
        assert!(
            named.contains("kubernetes.io/metadata.name: monitoring"),
            "{named}"
        );
        let all = policy(&KubeOptions {
            host: Some("shop.example.com".into()),
            allow_all_namespaces: true,
            ..Default::default()
        });
        assert!(!all.contains("from:"), "{all}");
        // An Ingress without the controller's namespace would not be
        // reachable: refused, naming the flags.
        let e = render(
            "shop",
            "1",
            8080,
            &KubeOptions {
                host: Some("shop.example.com".into()),
                ..Default::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("--ingress-namespace") && e.contains("--allow-all-namespaces"),
            "{e}"
        );
        assert!(
            render(
                "shop",
                "1",
                8080,
                &KubeOptions {
                    allow_all_namespaces: true,
                    allow_namespaces: vec!["x".into()],
                    ..Default::default()
                },
            )
            .is_err()
        );
        let e = render(
            "shop",
            "1",
            8080,
            &KubeOptions {
                allow_namespaces: vec!["Bad Name".into()],
                ..Default::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Kubernetes name"), "{e}");
    }

    #[test]
    fn the_ingress_does_not_publish_management_routes() {
        let y = render(
            "shop",
            "1.0.0",
            8080,
            &KubeOptions {
                host: Some("shop.example.com".into()),
                namespace: Some("prod".into()),
                ingress_namespace: Some("ingress-nginx".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let paths = ingress_paths(&y);
        assert_eq!(
            paths,
            [
                ("/".into(), "Prefix".into(), "shop".into()),
                ("/q".into(), "Prefix".into(), "shop-closed".into()),
            ],
            "{y}"
        );
        // Longest-prefix match (Ingress spec): /q/... goes to the closed
        // Service, application routes (also /qux, /query) to the app.
        let route = |req: &str| {
            paths
                .iter()
                .filter(|(p, _, _)| {
                    let p = p.trim_end_matches('/');
                    p.is_empty() || req == p || req.starts_with(&format!("{p}/"))
                })
                .max_by_key(|(p, _, _)| p.len())
                .map(|(_, _, s)| s.clone())
                .unwrap()
        };
        for closed in [
            "/q",
            "/q/",
            "/q/health/ready",
            "/q/metrics",
            "/q/openapi",
            "/q/dev/config.json",
        ] {
            assert_eq!(route(closed), "shop-closed", "{closed}");
        }
        for open in ["/", "/api/orders", "/qux", "/query/q/metrics"] {
            assert_eq!(route(open), "shop", "{open}");
        }
        // The closed Service exists, selects no pod and so has no endpoints.
        let closed = y
            .split("\n---\n")
            .find(|d| d.contains("kind: Service\nmetadata:\n  name: shop-closed\n"))
            .expect("the closed Service");
        assert!(closed.contains("namespace: prod"), "{closed}");
        assert!(!closed.contains("selector:"), "{closed}");
        // Probes still reach the pod directly.
        assert!(y.contains("path: /q/health/ready\n              port: http"));
        // The name stays a valid Service name for long application names.
        let long = "a".repeat(60);
        assert_eq!(closed_service(&long).len(), 63);
        assert_eq!(closed_service("ab-c-"), "ab-c-closed");
        assert_eq!(
            closed_service(&format!("{}-x", "a".repeat(55))),
            format!("{}-closed", "a".repeat(55))
        );
    }

    #[test]
    fn names_and_scalars() {
        assert!(k8s_name("Bad Name").is_err());
        assert!(k8s_name("-x").is_err());
        assert_eq!(k8s_name("Hello_World").unwrap(), "hello-world");
        assert_eq!(q("true"), "\"true\"");
        assert_eq!(q("1"), "\"1\"");
        assert_eq!(q("ghcr.io/a/b:1.0"), "ghcr.io/a/b:1.0");
        assert_eq!(q("a\"b"), "\"a\\\"b\"");
        assert_eq!(q("1\n---\nkind: Pod"), "\"1\\n---\\nkind: Pod\"");
        assert_eq!(q("a\r\tb\u{2028}\u{7}"), "\"a\\r\\tb\\u2028\\u0007\"");
        assert!(
            render(
                "a",
                "1",
                8080,
                &KubeOptions {
                    image: Some("x y".into()),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }

    /// `package.name` comes from the checkout: an invalid one is named
    /// with visible escapes, not raw control characters.
    #[test]
    fn invalid_names_are_escaped_in_the_error() {
        let e = k8s_name("x\u{1b}]0;T\u{7}").unwrap_err().to_string();
        assert!(!e.contains('\u{1b}') && !e.contains('\u{7}'), "{e}");
        assert!(e.contains("x\\u{1b}]0;T\\u{7}"), "{e}");
    }

    /// `Cargo.toml` and `phurax.toml` are read only as regular files of the
    /// checkout: a link could point at any file, whose lines a parse error
    /// would quote.
    #[cfg(unix)]
    #[test]
    fn linked_project_files_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join("secret");
        fs::write(&secret, "TOKEN=MARKER123\n").unwrap();
        let dir = root.path().join("p");
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&secret, dir.join("Cargo.toml")).unwrap();
        let e = format!("{:#}", project(&dir).unwrap_err());
        assert!(
            e.contains("symbolic link") && !e.contains("MARKER123"),
            "{e}"
        );
        fs::remove_file(dir.join("Cargo.toml")).unwrap();
        fs::write(dir.join("Cargo.toml"), "[package]\nname = \"orders\"\n").unwrap();
        std::os::unix::fs::symlink(&secret, dir.join("phurax.toml")).unwrap();
        let e = format!("{:#}", project(&dir).unwrap_err());
        assert!(
            e.contains("symbolic link") && !e.contains("MARKER123"),
            "{e}"
        );
    }

    #[test]
    fn reads_the_project() {
        let dir = std::env::temp_dir().join(format!("phurax-kube-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"orders\"\nversion = \"1.2.0\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("phurax.toml"),
            "[server]\nport = 8081\n[prod]\nserver.port = 9090\n",
        )
        .unwrap();
        assert_eq!(
            project(&dir).unwrap(),
            ("orders".into(), "1.2.0".into(), 9090)
        );
        fs::write(dir.join("phurax.toml"), "[server]\nport = 0\n").unwrap();
        assert!(project(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
