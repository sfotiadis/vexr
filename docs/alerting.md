# Alerting

vexr does not send alerts itself; it exports Prometheus metrics. Alerts are created by a
`PrometheusRule` and routed by Alertmanager. The Helm chart
([crulabs/charts/vexr](https://github.com/crulabs/charts/tree/main/vexr)) ships the rules below;
they can also be used on their own.

## Scraping

The finding metrics carry the `namespace` and `container` of the affected workload. Prometheus
attaches the namespace and container of the scrape target (vexr itself) to every series and, on a
conflict, renames the metric's labels to `exported_namespace` and `exported_container`. Scrape vexr
with **`honorLabels: true`** (ServiceMonitor) or `honor_labels: true` (scrape config) so that the
labels of the metrics win. The Helm chart does this by default (`serviceMonitor.honorLabels`).

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `vexr_finding` | `priority`, `namespace`, `workload_kind`, `workload`, `container`, `image`, `image_tag`, `cve`, `package`, `installed_version`, `fixed_version`, `cve_severity`, `kev`, `exploitation`, `attack_vector`, `exposure`, `title`, `kind` | One finding (value always 1). `kind` is `vulnerability` or `end-of-life` (then `cve` is `EOSL-<os>-<release>`, `package` the OS family). Only priorities in `metrics.findingPriorities` (default P1, P2), at most `metrics.maxFindingSeries` series. |
| `vexr_finding_epss` | identity labels as above (without `priority` etc.) | EPSS probability of an exported finding |
| `vexr_findings` | `namespace`, `workload_kind`, `workload`, `priority` | Number of findings per workload and priority (all priorities, including 0) |
| `vexr_findings_suppressed` | `namespace`, `workload_kind`, `workload` | Findings suppressed by VEX or exceptions |
| `vexr_findings_without_exploitation_data` | `namespace`, `workload_kind`, `workload` | Findings whose ID cannot be mapped to a CVE (e.g. BDSA): exploitation cannot be assessed |
| `vexr_workload_info` | `namespace`, `workload_kind`, `workload`, `exposure`, `static_exposure`, `egress_internet`, `blast_radius`, `criticality` | Evaluation context of a workload (value 1). `exposure` is the effective exposure (raised by Hubble), `static_exposure` the one derived from the configuration. |
| `vexr_reports` | `state` (`active`, `stale`, `inactive`, `error`) | Number of reports by state |
| `vexr_unscanned_containers` | `namespace`, `workload_kind`, `workload` | Running containers of a workload without a VulnerabilityReport (older than `reports.coverage.gracePeriod`) |
| `vexr_unscanned_containers_total` | – | Unscanned containers in total |
| `vexr_last_evaluation_timestamp_seconds` | – | Time of the last evaluation |
| `vexr_last_evaluation_duration_seconds` | – | Duration of the last evaluation |
| `vexr_finding_series_dropped` | – | Findings not exported because of `maxFindingSeries` |
| `vexr_feed_up` | `feed` (`kev`, `epss`, `cve`) | 1 if the last refresh succeeded |
| `vexr_feed_last_success_timestamp_seconds` | `feed` | Last successful refresh |
| `vexr_feed_entries` | `feed` | Entries in the feed or CVE cache |
| `vexr_feed_errors_total` | `feed` | Failed refreshes |
| `vexr_cve_lookups_pending` | – | Queued CVE.org lookups (briefly high after startup) |
| `vexr_vex_statements` | – | Loaded OpenVEX statements |
| `vexr_hubble_connected` | – | 1 if the Hubble flow stream is connected (only with Hubble enabled) |
| `vexr_leader` | – | 1 on the leader. Other replicas export **only** this metric. |
| `vexr_build_info` | `version`, `commit` | Build information (value 1) |

> Frequently changing values (EPSS, rule name, reasoning) are deliberately **not** labels of
> `vexr_finding`; otherwise every daily EPSS change would resolve an alert and fire it again.
> Details are in the `VulnerabilityAssessment` (`kubectl get vas -A`).

## PrometheusRule

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: vexr
spec:
  groups:
    - name: vexr.findings
      rules:
        - alert: VexrP1Vulnerability
          expr: vexr_finding{priority="P1", kind="vulnerability"} == 1
          # Bridges short gaps, e.g. while Trivy recreates a report after its TTL.
          keep_firing_for: 30m
          labels:
            severity: critical
          annotations:
            summary: "P1: {{ $labels.cve }} in {{ $labels.namespace }}/{{ $labels.workload }}"
            description: >-
              {{ $labels.package }} {{ $labels.installed_version }} in container {{ $labels.container }}
              ({{ $labels.image }}:{{ $labels.image_tag }}). Exploitation: {{ $labels.exploitation }},
              KEV: {{ $labels.kev }}, exposure: {{ $labels.exposure }}, attack vector: {{ $labels.attack_vector }}.
              Fix: {{ if $labels.fixed_version }}{{ $labels.fixed_version }}{{ else }}none available{{ end }}.
              Details: kubectl get vas -n {{ $labels.namespace }} -o yaml
            title: "{{ $labels.title }}"
            link: "https://nvd.nist.gov/vuln/detail/{{ $labels.cve }}"

        - alert: VexrP2Vulnerability
          expr: vexr_finding{priority="P2", kind="vulnerability"} == 1
          for: 1h
          keep_firing_for: 30m
          labels:
            severity: warning
          annotations:
            summary: "P2: {{ $labels.cve }} in {{ $labels.namespace }}/{{ $labels.workload }}"
            description: >-
              {{ $labels.package }} {{ $labels.installed_version }} ({{ $labels.image }}:{{ $labels.image_tag }}),
              exposure {{ $labels.exposure }}, exploitation {{ $labels.exploitation }}.
              Fix: {{ if $labels.fixed_version }}{{ $labels.fixed_version }}{{ else }}none available{{ end }}.
            link: "https://nvd.nist.gov/vuln/detail/{{ $labels.cve }}"

        # Images on an operating system without security updates (P2 by default when reachable
        # from the internet; P3 ones are counted in vexr_findings only).
        - alert: VexrEndOfLifeImage
          expr: vexr_finding{kind="end-of-life"} == 1
          for: 1h
          keep_firing_for: 30m
          labels:
            severity: warning
          annotations:
            summary: "{{ $labels.package }} {{ $labels.installed_version }} is end of life in {{ $labels.namespace }}/{{ $labels.workload }}"
            description: >-
              Container {{ $labels.container }} ({{ $labels.image }}:{{ $labels.image_tag }}) runs on an operating
              system without security updates, exposure {{ $labels.exposure }}. Rebuild on a supported base image.

        # Optional: one alert per workload for the next update cycle.
        - alert: VexrP3Backlog
          expr: sum by (namespace, workload_kind, workload) (vexr_findings{priority="P3"}) > 0
          for: 24h
          labels:
            severity: info
          annotations:
            summary: "{{ $value }} P3 findings in {{ $labels.namespace }}/{{ $labels.workload }}"
            description: "Fix in the next regular update cycle. Details: kubectl get vas -n {{ $labels.namespace }}"

    - name: vexr.operations
      rules:
        - alert: VexrDown
          expr: absent(max(vexr_leader) == 1)
          for: 15m
          labels:
            severity: warning
          annotations:
            summary: "vexr is not running or has no leader, vulnerabilities are not being prioritized"

        - alert: VexrEvaluationStale
          expr: time() - vexr_last_evaluation_timestamp_seconds > 3600
          for: 15m
          labels:
            severity: warning
          annotations:
            summary: "vexr has not evaluated for more than an hour"

        - alert: VexrFeedStale
          expr: time() - vexr_feed_last_success_timestamp_seconds{feed=~"kev|epss"} > 2 * 86400
          labels:
            severity: warning
          annotations:
            summary: "Feed {{ $labels.feed }} has not been updated for more than 2 days"

        - alert: VexrFeedDown
          expr: vexr_feed_up{feed=~"kev|epss"} == 0
          for: 6h
          labels:
            severity: warning
          annotations:
            summary: "Feed {{ $labels.feed }} cannot be fetched"

        # No findings must not be mistaken for "not scanned".
        - alert: VexrUnscannedWorkload
          expr: vexr_unscanned_containers > 0
          for: 1h
          labels:
            severity: warning
          annotations:
            summary: "{{ $value }} containers of {{ $labels.namespace }}/{{ $labels.workload }} have no vulnerability report"
            description: >-
              Trivy has not scanned these containers, so their vulnerabilities are unknown. Check the
              trivy-operator scan jobs (image pull secrets, registry access, scan job limits).

        - alert: VexrFindingSeriesCapped
          expr: vexr_finding_series_dropped > 0
          for: 1h
          labels:
            severity: warning
          annotations:
            summary: "{{ $value }} findings are not exported because metrics.maxFindingSeries was reached"

        # A workload that should not be reachable from the internet receives traffic from public IPs,
        # e.g. a VPN-only gateway that is exposed by mistake.
        - alert: VexrUnexpectedInternetTraffic
          expr: vexr_workload_info{exposure="internet-observed", static_exposure!="internet"} == 1
          for: 15m
          labels:
            severity: warning
          annotations:
            summary: "{{ $labels.namespace }}/{{ $labels.workload }} receives internet traffic"
            description: >-
              Hubble observed traffic from public IPs although the configured exposure is
              {{ $labels.static_exposure }}. Check the gateway/load balancer and the vexr exposure configuration.

        - alert: VexrHubbleDisconnected
          expr: vexr_hubble_connected == 0
          for: 30m
          labels:
            severity: warning
          annotations:
            summary: "vexr is not connected to Hubble Relay, observed exposure is missing"
```

`keep_firing_for` requires Prometheus ≥ 2.42.

## Alertmanager routing

An image update can affect many CVEs at once. To get one notification per workload instead of one
per CVE:

```yaml
route:
  routes:
    - matchers: [alertname=~"VexrP[123].*"]
      group_by: [namespace, workload, priority]
      group_wait: 1m
      group_interval: 15m
      repeat_interval: 24h
      receiver: security
      routes:
        - matchers: [priority="P1"]
          repeat_interval: 4h
          receiver: security-urgent
```

## Silencing and exceptions

Three options, depending on the intent:

| Intent | Means |
|---|---|
| Quiet for a while (e.g. a maintenance window) | Alertmanager silence |
| "Does not affect us" (code not reachable, component not present, …) | OpenVEX document in a ConfigMap labeled `vexr.io/vex=true`, written with [`kubectl vexr suppress`](../cmd/kubectl-vexr/README.md#suppress-id-record-that-a-finding-does-not-apply) |
| Risk deliberately accepted or priority assessed differently, optionally time-limited | `exceptions` in the vexr configuration (`suppress` or `setPriority`, with `until`) |

Example VEX ConfigMap:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: vex-postgres
  namespace: vexr
  labels:
    vexr.io/vex: "true"
data:
  postgres.json: |
    {
      "@context": "https://openvex.dev/ns/v0.2.0",
      "@id": "https://example.com/vex/postgres-2026-11",
      "author": "Platform Team",
      "timestamp": "2026-11-28T10:00:00Z",
      "version": 1,
      "statements": [{
        "vulnerability": {"name": "CVE-2026-76642"},
        "products": [{
          "@id": "pkg:oci/postgresql?repository_url=ghcr.io/cloudnative-pg/postgresql",
          "subcomponents": [{"@id": "pkg:deb/debian/bsdutils"}]
        }],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "mount helpers are never executed in the container"
      }]
    }
```

Supported product identifiers: `pkg:oci/…` (with `repository_url`, optionally the digest as version
and `tag`), image references (`ghcr.io/org/app`, `…:tag`, `…@sha256:…`), prefixes with `*`
(`ghcr.io/org/*`) and `*` for all images. Subcomponents are matched against the package PURL from the
Trivy report, or, if they are not a PURL, against the package name (`openssl`). The statuses `not_affected` and `fixed` suppress the finding.
