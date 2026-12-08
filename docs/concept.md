# vexr – Concept

> Status: implemented. Image: see the [Dockerfile](../Dockerfile), Helm chart in
> [crulabs/charts](https://github.com/crulabs/charts/tree/main/vexr), notes in [deployment.md](deployment.md).

## 1. Goal

`vexr` is a Kubernetes controller that picks up the **VulnerabilityReports of the Trivy Operator**,
enriches them with external data (KEV, EPSS, CVE.org) and cluster context (exposure, workload
properties) and assigns every finding a **priority from P1 to P4**.

The result is exported as **Prometheus metrics**. Alerts are created by a `PrometheusRule` (see
[alerting.md](alerting.md)) and routed by Alertmanager. Details and reasoning are stored in
`VulnerabilityAssessment` resources.

Guiding question: *"Is there anything that needs action right now – yes or no, and where?"*

### Non-goals

- No scanner of its own – Trivy remains the source of vulnerabilities.
- No evaluation of ConfigAuditReports, ClusterComplianceReports, RBAC assessments etc.
- No port-level mapping "CVE X is reachable via port Y" (Trivy does not know which package listens
  on which port). The assessment is done **per workload**.
- No UI of its own.
- The Helm chart (including the PrometheusRule) lives in
  [crulabs/charts](https://github.com/crulabs/charts/tree/main/vexr), not in this repository.

## 2. Priorities

| Priority | Meaning | Expected response |
|---|---|---|
| **P1** | Immediate action required | now / within 24 h |
| **P2** | Urgent, but can be planned | within a few days |
| **P3** | Next regular update cycle | weeks |
| **P4** | Informational / backlog | no active pressure |

## 3. Architecture

```
                    ┌──────────────────────────────── vexr ─────────────────────────────────┐
 VulnerabilityReport│                                                                        │
 Pods, ReplicaSets, │   Informer cache ──event──▶ Engine (debounced, full evaluation)        │
 Services, Ingress, │        │                     │                                         │
 Gateway/Routes,    │        │      ┌──────────────┼──────────────┬───────────────┐          │
 NetworkPolicy, CNP,│        └─────▶│ Workload     │ Exposure     │ Scorer        │          │
 VEX ConfigMaps     │               │ resolver     │ index        │ (rule table)  │          │
                    │               └──────────────┴──────────────┴───────────────┘          │
                    │                                    │                                   │
 Hubble Relay ─────▶│  Observations ─event─▶             ├──▶ Snapshot ──▶ metrics collector─┼──▶ Prometheus
 (gRPC)             │                                    │                                   │      │
 KEV / EPSS ───────▶│  Feed runner ──event─▶             └──▶ VulnerabilityAssessments ──────┼──▶ kube-apiserver
 CVE.org ──────────▶│  CVE client (cache, rate limit) ─event─▶                               │      ▼
 config.yaml ──────▶│  Config holder (hot reload) ─event─▶                                   │  Alertmanager
                    └────────────────────────────────────────────────────────────────────────┘
```

### How it works

Every relevant change triggers a **batched full evaluation** from the informer cache (debounce 2 s,
at least 15 s between runs, resync every 10 min):

1. VulnerabilityReport created, changed or deleted
2. Workload change (ReplicaSet, StatefulSet, DaemonSet, Job, CronJob, pod phase/labels)
3. Service, Ingress, Gateway, route, NetworkPolicy, Cilium policy, namespace
4. VEX ConfigMap
5. KEV/EPSS update, new CVE.org data
6. New or expired Hubble observation
7. Reloaded configuration

A full evaluation instead of incremental updates keeps the state consistent without bookkeeping. The
pure computation takes milliseconds even with tens of thousands of findings (about 30 ms for 200
reports and 2,900 findings in a test cluster).

With several replicas, only the leader evaluates and exports (leader election).

### Components

| Package | Responsibility |
|---|---|
| `internal/engine` | evaluation loop, report tracking including the grace period, deduplication, assessments |
| `internal/workload` | generic owner chain via `ownerReferences` (Pod → ReplicaSet → Deployment, Pod → CNPG `Cluster`, Job → CronJob …), activity, blast radius |
| `internal/exposure` | static exposure: Gateway API, Ingress, LoadBalancer/NodePort/externalIPs, hostNetwork/hostPort, NetworkPolicy, Cilium(Clusterwide)NetworkPolicy |
| `internal/hubble` | observed flows from the internet, from the ingress proxy and to the internet |
| `internal/feeds` | KEV, EPSS (bulk, conditional requests), CVE.org (per CVE, rate limit, cache with optional persistence) |
| `internal/scoring` | rule table → priority + reasoning |
| `internal/vex` | OpenVEX v0.0.1/v0.2.0, matched by image and package PURL |
| `internal/metrics` | custom collector that renders the current snapshot on every scrape (no stale series) |
| `internal/config` | configuration model, defaults, validation, hot reload |

## 4. Data sources

### 4.1 Trivy VulnerabilityReport

Checked against a real report (Trivy 0.76, operator with `report-ttl: 24h`):

- Image: `report.registry.server`, `report.artifact.{repository,tag,digest}`
- Findings: `vulnerabilityID`, `resource`, `installedVersion`, `fixedVersion`, `severity`, `score`,
  `title`, `packagePURL`
- Operating system: `report.os.{family,name,eosl}`
- Mapping: labels `trivy-operator.resource.{kind,name,namespace}`, `trivy-operator.container.name`

Findings that shaped the design:

- **No CVSS vector in the report**, only `score` and `severity`: the attack vector comes from
  CVE.org (4.4).
- **`severity: UNKNOWN` with `score: 7.8`** (not yet triaged by Debian): the severity is derived from
  the score (`scoring.deriveSeverityFromScore`).
- **Reports can belong to pods with foreign owners** (e.g. a CloudNativePG `Cluster`): owner
  resolution is generic. Several pods of one workload are deduplicated into one finding.
- **`os.eosl: true`** for releases past their end of service life (e.g. Debian 11): the CVE list
  alone does not show that the image gets no more fixes, see 6 (end-of-life findings).
- **Report TTL:** deleted reports are still evaluated during `reports.deletionGracePeriod`
  (default 2 h) as long as the workload exists, so alerts do not resolve and fire again.

### 4.2 CISA KEV

- `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, every 6 h
- Used: `cveID`, `dueDate`, `knownRansomwareCampaignUse`

### 4.3 FIRST EPSS

- Bulk CSV `https://epss.cyentia.com/epss_scores-current.csv.gz` (redirects to
  `epss.empiricalsecurity.com`), every 12 h, about 414,000 CVEs, ~20 MiB in memory
- Used: `epss`, `percentile`

### 4.4 CVE.org (CVE JSON 5)

- `https://cveawg.mitre.org/api/cve/<ID>`, lazily per CVE, rate limited (default 5/s), cached for
  7 days (1 day for missing records), optionally persisted to disk
- Used:
  - **attack vector** from the CVSS vectors (v4.0, v3.1, v3.0) of the CNA and ADP containers; with
    several vectors, the most dangerous one wins
  - **CISA SSVC** (ADP container "CISA-ADP", Vulnrichment): `Exploitation` (none/poc/active),
    `Automatable`, `Technical Impact`
  - base severity as a fallback

### 4.5 Non-CVE IDs (OSV)

Findings with other IDs (GHSA, GO, RUSTSEC, …) are resolved to their CVE aliases via
`https://api.osv.dev/v1/vulns/<ID>` (cached like CVE records). KEV, EPSS, the CVE record, VEX
statements and exceptions then also apply via the alias. Without an alias the finding is scored
without exploitation data.

### 4.6 Cluster context

- Workload active (replicas > 0, pod running/pending, job not finished, CronJob not suspended)
- Blast radius: `privileged`, `hostNetwork`, `hostPID`, `hostIPC`, dangerous capabilities, writable
  `hostPath` mounts, optionally root
- Namespace label `vexr.io/criticality` (`high` → one step more urgent, `low` → one step less)

## 5. Exposure

| Level | Meaning | Typical attackers |
|---|---|---|
| `internet-observed` | Hubble observed traffic from public IPs (directly, or from the ingress proxy for a statically public route) | anyone |
| `internet` | statically reachable from the internet (public Gateway/Ingress/LoadBalancer) | anyone |
| `network-observed` | Hubble observed traffic from private IPs outside the cluster (LAN, VPN) | internal network |
| `network` | reachable through an internal entry point (internal Gateway/Ingress/LoadBalancer, NodePort, hostNetwork) | clients in the LAN/VPN/corporate network, compromised laptops |
| `cluster` | no entry point from outside the cluster | compromised workloads only |
| `isolated` | all ingress denied by policy | – |

Every evaluation keeps both the **static exposure** (configuration and cluster objects) and the
**effective exposure** (raised by Hubble observations). A difference such as "static `network`,
effective `internet-observed`" points to a misconfiguration, e.g. a VPN-only gateway that is
reachable from the internet; the `VexrUnexpectedInternetTraffic` alert fires in that case.

**Static:**

- Gateway API: `HTTPRoute`/`GRPCRoute`/`TLSRoute`/`TCPRoute`/`UDPRoute` → `backendRefs` → Service
  → pods. `parentRefs` → Gateway → public?
- Ingress: `rules`/`defaultBackend` → Service → pods. IngressClass (or the default IngressClass if
  none is set) → public?
- Traefik `IngressRoute`, `IngressRouteTCP`, `IngressRouteUDP` (`traefik.io` and
  `traefik.containo.us`): `routes[].services` → Service → pods, `TraefikService` backends
  (weighted, mirroring) are followed. Public unless configured otherwise
  (`exposure.ingressRoutes`, by object, `kubernetes.io/ingress.class` annotation or private entry
  points).
- Service `LoadBalancer` (public → `internet`, otherwise `network`), `NodePort`
  (`exposure.nodePort`: internet, network or cluster), `externalIPs`
- Pods with `hostNetwork`/`hostPort` (`exposure.hostNetwork`: internet, network or cluster)
- Gateways, Ingresses and LoadBalancers that are not public are internal entry points (`network`).
- In `auto` mode, "public" is decided by the status addresses (public IP or hostname) and can be
  overridden per object or class (e.g. `publicClasses: [traefik-public]`,
  `privateClasses: [traefik-private]`).

**Policies (simplified, conservative):**

- Everything denied (default deny without allow rules, Cilium `ingress: [{}]`) → `isolated`
- Direct exposure (LoadBalancer/NodePort/hostNetwork) but only private CIDRs allowed (e.g. the VPN
  range) → `network`; no source outside the cluster allowed or `world` denied via `ingressDeny`
  → `cluster`. Exposure through a gateway is not affected because the traffic comes from the proxy.
- Peer selectors (`fromEndpoints`, `namespaceSelector`) are not resolved; only "is the internet
  allowed?", "is anything outside the cluster allowed?" and "is anything allowed?" matter.

**Dynamic (Hubble):** only forwarded, non-reply flows count, within a 24 h window. Cilium's `world`
identity covers every address outside the cluster, so the source IP decides: public addresses mean
`internet-observed`, private ones (LAN, VPN) `network-observed`. Missing traffic does **not** mean
that nothing is reachable; Hubble can only raise the level. In addition, the `egressInternet` signal
tells whether a pod talks to the internet (public destination addresses only).

## 5a. Coverage and startup

- **Unscanned containers:** running containers without a VulnerabilityReport (after
  `reports.coverage.gracePeriod`) are reported as `vexr_unscanned_containers` and alerted, so that
  "no findings" cannot be mistaken for "not scanned". The expected report follows the Trivy
  Operator: the controller for ReplicaSets, StatefulSets, DaemonSets and ReplicationControllers,
  the CronJob for Jobs created by a CronJob, otherwise the pod itself.
- **Feeds first:** after startup, the first evaluation waits until KEV and EPSS have been loaded
  (at most `engine.feedWaitTimeout`), so actively exploited vulnerabilities are never published
  with too low a priority.

## 6. Scoring

A deterministic rule table (inspired by CISA SSVC): the first matching rule wins, then the namespace
criticality is applied, then VEX and exceptions. Every assessment includes its reasoning.

### Derived values

| Value | Derivation |
|---|---|
| `exploitation` | `active`: KEV or SSVC active · `poc`: SSVC poc · otherwise `none` |
| `attackVector` | from the CVSS vector, unknown → `scoring.unknownAttackVector` (default `network`) |
| `severity` | Trivy severity, derived from the score if UNKNOWN |
| `fixAvailable` | `fixedVersion` is set |
| `exploitationData` | `unavailable` if the ID is not a CVE and has no CVE alias (OSV), otherwise `available` |

### Default rules

| # | Rule | Condition | Priority |
|---|---|---|---|
| 1 | `kev-internet-remote` | active ∧ internet* ∧ AV network | **P1** |
| 2 | `epss-likely-internet-remote` | EPSS ≥ 0.5 ∧ internet* ∧ AV network | **P1** |
| 3 | `kev-internet` | active ∧ internet* (local vector) | **P2** |
| 4 | `kev-high-blast-radius` | active ∧ blast radius high | **P2** |
| 5 | `kev-internal` | active ∧ (network* ∨ cluster) | **P2** |
| 6 | `epss-likely-network-remote` | EPSS ≥ 0.5 ∧ network* ∧ AV network | **P2** |
| 7 | `poc-internet-severe` | poc ∧ internet* ∧ CRITICAL/HIGH ∧ AV network | **P2** |
| 8 | `epss-possible-internet-severe` | EPSS ≥ 0.1 ∧ internet* ∧ CRITICAL/HIGH ∧ AV network | **P2** |
| 9 | `critical-internet-remote` | CRITICAL ∧ internet* ∧ AV network, **without** exploitation data | **P2** |
| 10 | `critical-no-exploitation-data` | CRITICAL ∧ ID cannot be mapped to a CVE ∧ (internet* ∨ network*) | **P2** |
| 11 | `high-internet-remote` | HIGH ∧ internet* ∧ AV network, without exploitation data | **P3** |
| 12 | `severe-fixable` | CRITICAL/HIGH ∧ fix available | **P3** |
| 13 | `kev-isolated` | active (remaining, e.g. isolated) | **P3** |
| 14 | `end-of-life-internet` | kind end-of-life ∧ internet* | **P2** |
| 15 | `end-of-life` | kind end-of-life (remaining) | **P3** |
| – | default | everything else | **P4** |

`internet*` = `internet-observed` or `internet`, `network*` = `network-observed` or `network`.

Missing exploitation data is not treated as "harmless": new vulnerabilities often have no KEV entry
and a low EPSS score for days, so a critical, remotely exploitable vulnerability in an
internet-facing workload is at least P2 (`critical-internet-remote`).

Some IDs cannot be mapped to a CVE at all, e.g. Black Duck advisories (`BDSA-…`, reported for Photon
OS based images) carry no CVE reference and are unknown to OSV. For them, KEV, EPSS and the CVE
record cannot say anything about exploitation (`exploitationData: unavailable`). Critical ones that
are reachable from outside the cluster are therefore P2 (`critical-no-exploitation-data`); the
number of such findings is exported as `vexr_findings_without_exploitation_data`. The
table is fully configurable via `scoring.rules`, see [config.example.yaml](config.example.yaml).
Where the internal network is large (e.g. a corporate network), actively exploited vulnerabilities
in internally reachable services can be raised to P1 with an additional rule before
`kev-internet`:

```yaml
- name: kev-network-remote
  priority: P1
  when: {exploitation: [active], exposure: [network-observed, network], attackVector: [network]}
```

Note that `scoring.rules` replaces the whole default table, so copy the defaults from
[config.example.yaml](config.example.yaml) and insert the rule.

### End-of-life findings

When Trivy marks the operating system of an image as past its end of service life
(`report.os.eosl`), vexr adds a finding of kind `end-of-life` with the ID `EOSL-<os>-<release>`
(e.g. `EOSL-debian-11.7`), package = OS family, installed version = release. Such an image gets no
more security updates, and new vulnerabilities may no longer be tracked for the release, so a short
CVE list is no reassurance.

Rules select findings by `when.kind` (`vulnerability`, `end-of-life`); a rule without `kind` applies
to vulnerabilities only, so existing custom rules keep their meaning. The default is P2 when the
workload is reachable from the internet, otherwise P3; namespace criticality applies as usual.
Raise it, e.g. to P1 for internet-facing workloads:

```yaml
- name: end-of-life-internet
  priority: P1
  when: {kind: [end-of-life], exposure: [internet-observed, internet]}
```

Exceptions work with the ID (`cve: EOSL-debian-11.7`); VEX does not apply, it makes statements
about vulnerabilities. `scoring.endOfLife: false` disables these findings.

## 7. Output

- **Metrics:** individual findings only for P1/P2 (configurable, with a cap), all priorities
  aggregated per workload, plus operational metrics. Frequently changing values (EPSS, rule) are not
  labels. Details and alert suggestions in [alerting.md](alerting.md).
- **`VulnerabilityAssessment`** (`vexr.io/v1alpha1`, short name `vas`): one per report, with context,
  summary and findings including reasoning. Only updated when the content changes (hash annotation).
  Label `vexr.io/highest` for queries like `kubectl get vas -A -l vexr.io/highest=P1`.

## 8. Exceptions

- **OpenVEX** (`not_affected` and `fixed` suppress) from ConfigMaps labeled `vexr.io/vex=true` or
  from files
- **`exceptions`** in the configuration: `suppress` or `setPriority`, optionally time-limited (`until`)
- Short term: Alertmanager silences

## 9. Configuration

One YAML file, all values with defaults: [config.example.yaml](config.example.yaml). It is reloaded
without a restart, except `feeds`, `hubble` and `vex.configMapSelector`. An invalid file is rejected
and the previous configuration stays active. `--validate-config` checks a file upfront.

## 10. Technology

- Go, `controller-runtime` v0.25 (k8s 0.37), controller-gen for DeepCopy, CRD and RBAC
- Trivy types as minimal own structs (no dependency on trivy-operator)
- Gateway API and Cilium as `unstructured`, independent of their CRD versions; missing CRDs are
  detected at startup and skipped
- Hubble: `github.com/cilium/cilium/api/v1/observer` (gRPC)
- Tests: table-driven unit tests, engine integration test with a fake client, live test of the feeds
  (`go test -tags live ./internal/feeds/`)

## 11. Open points / possible extensions

- [ ] Tune the rule table and thresholds with real data
- [ ] Define the public/internal gateways per cluster where `auto` is not enough
- [ ] Possibly evaluate peers in policies more precisely (e.g. "only allowed from the gateway")
- [ ] Possibly enrich GHSA/OSV IDs (non-CVE findings) via OSV.dev
- [ ] Possibly Kubernetes events or workload annotations for P1
