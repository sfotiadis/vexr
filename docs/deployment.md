# Deployment

The image is built from the [Dockerfile](../Dockerfile) (distroless, non-root) and is pushed to
`ghcr.io/sfotiadis/vexr` and signed on every release. The Helm chart lives in
[crulabs/charts](https://github.com/crulabs/charts/tree/main/vexr). This page summarizes what a
deployment of vexr needs.

## Image

```sh
docker buildx build --platform linux/amd64 --build-arg VERSION=dev -t vexr:dev .
```

Releases are signed (cosign keyless) and come with an SBOM and provenance:

```sh
cosign verify ghcr.io/sfotiadis/vexr:<version> \
  --certificate-identity-regexp '^https://github.com/sfotiadis/vexr/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--config` | – | Path to the configuration file (see [config.example.yaml](config.example.yaml)). Defaults apply if empty. |
| `--metrics-bind-address` | `:8080` | Prometheus endpoint `/metrics` |
| `--health-probe-bind-address` | `:8081` | `/healthz` and `/readyz` |
| `--leader-elect` | `false` | Leader election, required with more than one replica |
| `--leader-election-namespace` | pod namespace | Namespace of the lease |
| `--validate-config` | `false` | Validate the configuration and exit (e.g. as a Helm test or in CI) |
| `--version` | | Print the version and exit |
| `--zap-log-level` | `info` | `debug` also logs feed refreshes and evaluation runs |
| `--zap-devel`, `--zap-encoder` … | | further logging flags of controller-runtime |

## Cluster resources

| What | Source | Note |
|---|---|---|
| CRD `VulnerabilityAssessment` | [config/crd/](../config/crd/) | Optional. Without the CRD, vexr does not write assessments and logs this once. |
| ClusterRole | [config/rbac/role.yaml](../config/rbac/role.yaml) | Generated from the `+kubebuilder:rbac` markers (`make manifests`), plus ServiceAccount and ClusterRoleBinding |
| ConfigMap with `config.yaml` | Helm chart | Mounted e.g. at `/etc/vexr/config.yaml`, `--config=/etc/vexr/config.yaml`. Changes are applied without a restart (except `feeds`, `hubble`, `vex.configMapSelector`). |
| ServiceMonitor | Helm chart | port 8080 (`/metrics`, HTTP), with `honorLabels: true` (see [alerting.md](alerting.md#scraping)) |
| PrometheusRule | Helm chart | see [alerting.md](alerting.md) |

The chart contains copies of the CRD and the ClusterRole (`files/crd.yaml`, `files/clusterrole.yaml`).
When they change here, they have to be copied there with a new chart version.

The ClusterRole includes read access to Gateway API and Cilium resources. If these CRDs are not
installed, vexr detects this at startup and skips them. If they are installed later, a restart is
needed.

## Recommendations

- **Replicas:** 1 is enough. For HA use 2 replicas with `--leader-elect`. Only the leader evaluates
  and exports findings, the other replicas only export `vexr_leader 0`.
- **Probes:** liveness `/healthz`, readiness `/readyz` on port 8081.
- **securityContext:** `runAsNonRoot: true`, `readOnlyRootFilesystem: true`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`.
- **CVE cache:** `feeds.cve.cacheFile: /var/cache/vexr/cve.json` on an `emptyDir` (survives container
  restarts) or a PVC (also survives pod restarts). Without a cache, all CVEs are fetched from CVE.org
  again after every start (default 5 requests/s).
- **Resources:** start with `requests: {cpu: 50m, memory: 256Mi}`, `limits: {memory: 1Gi}`. Memory
  mostly depends on the number of pods and reports in the informer cache; EPSS takes about 20 MiB.
- **Egress:** HTTPS to `www.cisa.gov`, `epss.cyentia.com` **and** `epss.empiricalsecurity.com`
  (the former redirects there), `cveawg.mitre.org` and `api.osv.dev`, plus the Kubernetes API and, with Hubble
  enabled, Hubble Relay. With Cilium egress policies these are `toFQDNs` rules. An HTTP proxy is
  supported via `HTTPS_PROXY`/`NO_PROXY`.

## Hubble

```yaml
hubble:
  enabled: true
  address: hubble-relay.kube-system.svc.cluster.local:80
```

If Hubble Relay uses TLS (`hubble.relay.tls.server.enabled`), set `hubble.tls` and mount the client
certificate and CA.

With Cilium as the Gateway API or Ingress implementation, traffic to backends comes from the identity
`reserved:ingress`, which is therefore listed in `hubble.proxyLabels`. A workload that is statically
reachable through a public route **and** receives traffic from the proxy is classified as
`internet-observed`. With a gateway controller running as pods (Traefik, Envoy Gateway, …), use its
pod labels instead, e.g. `k8s:app.kubernetes.io/name=traefik`.

## Gateway API and Ingress

In `auto` mode, vexr decides whether a Gateway, an Ingress or a LoadBalancer Service is public from the
addresses in its status (public IP or hostname: public, only private IPs: internal). This can be set
explicitly:

```yaml
exposure:
  gateways:
    private: [infra/internal]       # namespace/name
    publicClasses: [cilium-public]  # gatewayClassName
  ingresses:
    privateClasses: [nginx-internal]
```

Entry points that are not public are internal (`network`): their backends are reachable from the
LAN, VPN or corporate network. Entry points behind NAT (e.g. a firewall forwarding a public IP to a
private load balancer IP) have a private address in their status and must be listed in `public`.

### Examples

Homelab, nothing reachable from the internet, everything reachable from the LAN:

```yaml
exposure:
  gateways: {mode: private}
  ingresses: {mode: private}
  loadBalancers: {mode: private}
  nodePort: network
  hostNetwork: network
```

Company cluster with public Traefik Ingresses and IngressRoutes, and Gateway API with a public and a
VPN-only Traefik:

```yaml
exposure:
  ingresses:
    mode: public
  ingressRoutes:
    mode: public
    privateEntryPoints: []   # e.g. [internal] for an entry point only reachable via VPN
  gateways:
    publicClasses: [traefik-public]
    privateClasses: [traefik-private]
    mode: public          # unknown classes: conservatively public
  nodePort: network
  hostNetwork: network
hubble:
  enabled: true
  # Only the public Traefik: its traffic to a backend confirms internet exposure.
  proxyLabels:
    - k8s:app.kubernetes.io/instance=traefik-public
```

Public and private gateways must not share the same Traefik entrypoints (ports) and load balancer
IP. Otherwise routes of the private gateway are reachable through the public IP with a matching
`Host` header, and the classification by vexr would be wrong. Use separate Traefik installations
(one GatewayClass each) or at least separate entrypoints and load balancer services.
