# Kubernetes

`cargo-phurax kube` writes `kubernetes.yaml` for the application in the current directory:

```sh
cargo-phurax kube --image ghcr.io/acme/orders:1.4.0 --namespace shop --replicas 3 \
  --env-from-secret orders-secrets
kubectl apply -f kubernetes.yaml
```

- Deployment with startup, liveness (`/q/health/live`) and readiness (`/q/health/ready`) probes,
  `PHURAX_PROFILE=prod` and the port from `phurax.toml`; secrets come from a Secret as
  `PHURAX_*` variables (`PHURAX_DB__URL`, …), never from the manifest.
- Pod hardening: non-root (`65532`, the distroless `nonroot` user), read-only root filesystem with
  a small `/tmp`, no privilege escalation, all capabilities dropped, `RuntimeDefault` seccomp,
  no service account token, no service links.
- Service, NetworkPolicy (only the HTTP port is reachable, and only from pods of the own namespace
  and of the namespaces you name with `--allow-namespace` (repeatable, e.g. your Prometheus) or
  `--ingress-namespace`; `--allow-all-namespaces` admits every pod in the cluster) and, with more
  than one replica, a PodDisruptionBudget. Resource requests and limits are set (100m/1 CPU,
  128Mi/512Mi).
- The NetworkPolicy also restricts egress: pods reach other pods and the internet, but not the cloud
  credential endpoints: all of link-local `169.254.0.0/16` (instance metadata `169.254.169.254`, GKE
  metadata server `169.254.169.252`, ECS task credentials `169.254.170.2`, EKS Pod Identity Agent
  `169.254.170.23`, Tencent Cloud `169.254.0.23`), the Azure WireServer `168.63.129.16`, Alibaba
  Cloud `100.100.100.200`, and IPv6 `fd00:ec2::254` (AWS) / `fd00:ec2::23` / `fd20:ce::254` (GCP) /
  `fd00:c1::a9fe:a9fe` (OCI). DNS (port 53) stays open to NodeLocal DNSCache `169.254.20.10` and
  Azure DNS `168.63.129.16`. An application that uses Workload Identity or Pod Identity needs an
  explicit allow rule for its endpoint. Narrow egress to the services your application calls. Values
  are written as escaped YAML scalars, so a version or name with a line break cannot add documents.

For production traffic, add an Ingress and an autoscaler, and map single secrets:

```sh
cargo-phurax kube --image ghcr.io/acme/orders:1.4.0 --namespace shop \
  --host orders.example.com --ingress-class nginx --cert-manager-issuer letsencrypt \
  --ingress-namespace ingress-nginx \
  --replicas 2 --max-replicas 10 --cpu-target 70 \
  --secret-env PHURAX_DB__URL=orders-db/url --secret-files orders-secrets
```

- `--host` adds an Ingress that serves the host over TLS only, using the Secret `--tls-secret`
  (default `<name>-tls`). `--cert-manager-issuer` lets cert-manager issue it. It needs
  `--ingress-namespace`, the ingress controller's namespace, which the NetworkPolicy then admits (or
  `--allow-all-namespaces`). The Ingress does not publish the management routes: `/q` and everything
  below it go to a Service without endpoints (`<name>-closed`), so the controller answers 503.
  Probes and scrapers in an admitted namespace reach `/q/health` and `/q/metrics` on the pod
  directly (in prod `/q/metrics` needs `[metrics] token` or `allow_private_peers = true`). To let an
  external monitor reach `/q/health/ready`, add an Exact path for it to the application's Service.
  The manifest's comment says to list only the ingress controller (its pod IPs, a range only its
  pods get, or its Service's source range) in `[http.rate_limit] trusted_proxies`, never the whole
  pod network.
- `--max-replicas` adds a HorizontalPodAutoscaler between `--replicas` and that bound at
  `--cpu-target` percent CPU, with a five-minute scale-down window. The Deployment then leaves
  the replica count to it, so `kubectl apply` does not reset it.
- `--secret-env NAME=secret/key` (repeatable) maps one key of a Secret to one variable. The
  manifest only holds references, never values; a value passed by mistake is refused without
  being echoed.
- `--secret-files SECRET` mounts a Secret read-only at `/run/secrets/phurax` and sets
  `PHURAX_SECRETS__DIR` to it: every key is one file (`db__password`), and a value changed in
  the Secret reaches the running pods without a rollout (see
  [Secrets from files and Vault](secrets.md)).
