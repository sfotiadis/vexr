# vexr

vexr is a Kubernetes controller that prioritizes the VulnerabilityReports of the
[Trivy Operator](https://github.com/aquasecurity/trivy-operator). It answers one question:
**"Is there anything that needs action right now, and where?"**

Every finding gets a priority:

| Priority | Meaning |
|---|---|
| **P1** | Immediate action required |
| **P2** | Urgent, but can be planned (days) |
| **P3** | Fix in the next regular update cycle |
| **P4** | Informational / backlog |

The assessment is based on:

- **Exploitation:** [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
  [FIRST EPSS](https://www.first.org/epss/) and the CISA SSVC data in the
  [CVE.org](https://www.cve.org) records (actively exploited / proof of concept / automatable)
- **Attack vector:** CVSS vector from the CVE record (network vs. local)
- **Exposure:** Gateway API, Ingress, Traefik IngressRoutes, LoadBalancer, NodePort and hostNetwork, reduced by
  NetworkPolicies and Cilium policies and confirmed by observed Hubble flows
- **Blast radius:** privileged containers, hostNetwork/hostPID, dangerous capabilities, hostPath
- **Context:** fix available, namespace criticality (`vexr.io/criticality`)
- **End of life:** images on an operating system without security updates (e.g. Debian 11) become a
  finding of their own, P2 when reachable from the internet
- **Exceptions:** OpenVEX documents and time-limited exceptions in the configuration
- **Coverage:** running containers without a scan are reported, so "no findings" never hides "not scanned"

The result is exported as **Prometheus metrics** (`vexr_finding{priority="P1",…}`) for alerting and
as **`VulnerabilityAssessment`** resources with the reasoning for every finding:

```console
$ kubectl get vas -n foo
NAME                         KIND         WORKLOAD   CONTAINER   HIGHEST   P1   P2   P3   P4    EXPOSURE   AGE
bar-nginx    Deployment   web        nginx       P1        1    0    4    112   internet   3h
```

## Documentation

- [docs/concept.md](docs/concept.md): concept, architecture, scoring model
- [docs/config.example.yaml](docs/config.example.yaml): all configuration options with defaults
- [docs/alerting.md](docs/alerting.md): metrics, PrometheusRule, Alertmanager routing, VEX
- [docs/deployment.md](docs/deployment.md): image, flags and deployment notes
- [cmd/kubectl-vexr/README.md](cmd/kubectl-vexr/README.md): `kubectl vexr` plugin: installation, usage, VEX files

## Installation

Helm chart: [crulabs/charts/vexr](https://github.com/crulabs/charts/tree/main/vexr)
(`oci://ghcr.io/crulabs/charts/vexr`), image: `ghcr.io/sfotiadis/vexr`.

## kubectl plugin

`kubectl vexr top -A` lists the containers that need action, `kubectl vexr explain <CVE>` shows
why a finding has its priority, and `kubectl vexr suppress <CVE> -f vex/team.json` writes an
OpenVEX statement for the images in the cluster. The plugin is released separately
(tags `kubectl-vexr-v…`); installation and usage: [cmd/kubectl-vexr/README.md](cmd/kubectl-vexr/README.md).

## Development

```sh
make test        # unit and integration tests
make build       # bin/vexr and bin/kubectl-vexr
make generate    # DeepCopy code (after changes to api/ or internal/trivy/)
make manifests   # CRD and ClusterRole into config/
golangci-lint run ./...                # lint (configuration: .golangci.yml)
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go test -tags live ./internal/feeds/   # check the parsers against the real feeds

# run locally against the current kube-context (read-only as long as the CRD is not installed)
go run ./cmd/vexr --config=hack/config.local.yaml --zap-log-level=debug
```

## CI and releases

| Workflow | Runs on | What it does |
|---|---|---|
| [ci](.github/workflows/ci.yaml) | pull requests, `main`, weekly | tests with the race detector, golangci-lint, govulncheck, generated files up to date, Docker build (amd64/arm64) |
| [release](.github/workflows/release.yaml) | push to `main` | [release-please](https://github.com/googleapis/release-please) maintains a release pull request (version + `CHANGELOG.md`) from the Conventional Commits. After merging it: tag, GitHub release, image pushed to GHCR, cosign signature, SBOM and provenance; for a plugin release, signed `kubectl-vexr` binaries |

Commits follow [Conventional Commits](https://www.conventionalcommits.org): `feat:` → minor,
`fix:` → patch, `feat!:`/`BREAKING CHANGE` → major (minor before 1.0). Releases are never created by
hand, only by merging the release pull request.

The repository has two release-please components with their own versions, tags and changelogs:
the controller (`.`, tags `v…`, [CHANGELOG.md](CHANGELOG.md)) and the kubectl plugin
(`cmd/kubectl-vexr`, tags `kubectl-vexr-v…`, [its changelog](cmd/kubectl-vexr/CHANGELOG.md)).
A commit goes to the component whose files it changes; a commit that only touches
`cmd/kubectl-vexr/` does not appear in the controller's changelog.

[Renovate](renovate.json) updates Go modules, base images, actions and tools. Updates that end up in
the image (Go modules, base images) are committed as `fix(deps):` and therefore create a patch release.

## Project layout

```
api/v1alpha1/            VulnerabilityAssessment API
cmd/vexr/                entry point
cmd/kubectl-vexr/        kubectl plugin (own release, see its README)
config/                  generated CRD and ClusterRole
internal/config/         configuration model, defaults, hot reload
internal/engine/         evaluation loop, deduplication, assessments
internal/exposure/       Gateway API, Ingress, Services, NetworkPolicy/Cilium
internal/feeds/          KEV, EPSS, CVE.org
internal/hubble/         Hubble Relay client
internal/metrics/        Prometheus collector
internal/scoring/        rule table
internal/trivy/v1alpha1/ minimal Trivy Operator types
internal/vex/            OpenVEX
internal/workload/       owner resolution, blast radius
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
