# kubectl-vexr

`kubectl vexr` shows what needs action and why, straight from the `VulnerabilityAssessment`
resources that [vexr](../../README.md) writes, and writes OpenVEX statements for findings
that do not apply. It only reads from the cluster and does no scoring of its own, so it
always shows the same priorities as the metrics and alerts.

```console
$ kubectl vexr top -A
NAMESPACE  WORKLOAD             CONTAINER  HIGHEST  P1  P2  P3  EXPOSURE           BLAST   TOP FINDINGS
shop       Deployment/web       nginx      P1       1   0   4   internet-observed  high    CVE-2026-1111
shop       Deployment/api       app        P2       0   2   9   cluster            normal  CVE-2026-1111, GHSA-aaaa-bbbb-cccc
monitoring StatefulSet/grafana  grafana    P2       0   1   3   network            normal  CVE-2026-5555

3 containers, 1 P1 and 3 P2 findings. Details: kubectl vexr explain <CVE> or <kind>/<name>
```

## Installation

kubectl runs any executable named `kubectl-<name>` on the `PATH` as `kubectl <name>`, so
installing the plugin means putting the binary on the `PATH`.

### Release binary

The plugin has its own releases, tagged `kubectl-vexr-v<version>` (the controller's are
`v<version>`). Every [plugin release](https://github.com/sfotiadis/vexr/releases?q=kubectl-vexr)
has archives for Linux, macOS and Windows (amd64 and arm64):

```sh
VERSION=0.1.0 OS=darwin ARCH=arm64   # OS: linux, darwin, windows; ARCH: amd64, arm64
TAG="kubectl-vexr-v${VERSION}"
curl -fsSLO "https://github.com/sfotiadis/vexr/releases/download/${TAG}/kubectl-vexr_${VERSION}_${OS}_${ARCH}.tar.gz"
tar -xzf "kubectl-vexr_${VERSION}_${OS}_${ARCH}.tar.gz" kubectl-vexr
sudo install kubectl-vexr /usr/local/bin/
kubectl vexr version
```

On Windows, extract `kubectl-vexr.exe` into a directory on the `PATH`.

The `checksums.txt` of a release is signed with cosign (keyless). To verify a download:

```sh
curl -fsSLO "https://github.com/sfotiadis/vexr/releases/download/${TAG}/checksums.txt"
curl -fsSLO "https://github.com/sfotiadis/vexr/releases/download/${TAG}/checksums.txt.sigstore.json"
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/sfotiadis/vexr/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing checksums.txt   # macOS: shasum -a 256 --check --ignore-missing
```

### With Go

```sh
go install github.com/sfotiadis/vexr/cmd/kubectl-vexr@kubectl-vexr-v0.1.0   # a plugin release
go install github.com/sfotiadis/vexr/cmd/kubectl-vexr@main                  # the latest code
```

`@latest` would resolve to the latest *controller* tag, which may carry an older plugin.
`kubectl vexr version` prints the Go pseudo-version for these builds (e.g.
`v0.1.4-0.20261208132200-4fc2248a1b2c`): its last part is the commit, the numbers before it
come from the controller's tags and say nothing about the plugin version.

## Usage

### `top`: what needs action

```sh
kubectl vexr top -A                          # all namespaces, P1 and P2
kubectl vexr top -n shop --min-priority P3   # one namespace, down to P3
kubectl vexr top -A --limit 10
kubectl vexr top -A --by-image               # one row per image: the actual work
```

Lists one row per container, ordered by the highest priority, then the number of P1 and P2
findings, then exposure. Workloads with one assessment per pod (CloudNativePG clusters,
Strimzi pod sets, …) get one row per pod, e.g. `postgres in Pod/db-2`: the same image can
have different priorities in different pods, for example when a LoadBalancer only selects
the primary. `explain` always shows this resource. `--min-priority` (default `P2`) sets the least urgent priority that
is still listed.

The same image often runs in many containers, e.g. a database operator's images in every
namespace. `--by-image` lists one row per image (repository and tag), which is usually one
update or one VEX statement:

```console
$ kubectl vexr top -A --by-image
IMAGE                 USED IN                     HIGHEST  P1  P2  P3  FIXED  EXPOSURE           TOP FINDINGS
ghcr.io/acme/web:1.0  1 workload                  P1       1   0   4   1/1    internet-observed  CVE-2026-1111
ghcr.io/acme/db:8.0   12 workloads, 6 namespaces  P2       0   1   9   0/1    cluster            CVE-2026-4444

2 images in 13 containers, 1 P1 and 1 P2 findings. Each finding counts once per image. Details: kubectl vexr explain <CVE>
```

A vulnerability counts once per image, with its most urgent priority in any container.
`FIXED` is how many of the listed findings have a fixed version in the distribution or project.
That does not mean a newer upstream image already has it; `explain <image>` helps to decide.

### `explain <image>`: what is in an image and what to do about it

The step after `top --by-image`. The findings are split by what helps:

```console
$ kubectl vexr explain ghcr.io/acme/db:8.0
ghcr.io/acme/db:8.0
    runs in     2 workloads, 4 containers
                shop/StatefulSet/db (db, 3 pods)
                billing/StatefulSet/db (db)
    exposure    cluster

Fixed version exists (1)
    The distribution or project has fixed these packages; the image does not have the fix yet.
    Use a newer image if it contains the fixes, or rebuild this one with the package updates.
    Check a newer image before switching: trivy image ghcr.io/acme/db:<newer tag>
    Waiting for upstream: bridge with a time-limited exception (setPriority, until), not VEX.

    PRIO  ID             PACKAGE    INSTALLED  FIXED   EPSS   KEV
    P2    CVE-2026-4444  libc6 +3   2.36-9     2.36-10 0.012  -

No fix yet (1)
    An update does not help. Check whether they apply to this image; if not:
    kubectl vexr suppress ghcr.io/acme/db:8.0

    PRIO  ID             PACKAGE    INSTALLED  FIXED   EPSS   KEV
    P2    CVE-2026-5555  zlib1g     1.2.13     -       0.034  -
```

- An image is anything with a tag, a digest or a registry: `ghcr.io/org/app:1.0`, `nginx:1.27`,
  `docker.io/org/app`, a shortened digest as `explain` shows it. `org/app` alone reads as
  `<kind>/<name>`; add the tag or `docker.io/`.
- It searches all namespaces unless `-n` is given. A finding counts once, with its most urgent
  priority in any container; `explain <ID>` shows it per container.
- An operating system past its end of life is named at the top: rebuild on a supported base.

### `explain <ID>`: why a vulnerability has its priority

```console
$ kubectl vexr explain CVE-2026-1111
CVE-2026-1111  openssl: remote code execution
  severity CRITICAL (CVSS 9.8) · EPSS 0.943 · CISA KEV (ransomware) · actively exploited · attack vector network

Affected containers (2)

P1  shop/Deployment/web  container nginx
    rule        kev-internet-remote
    package     openssl 3.0.13 → 3.0.15
                libssl3 3.0.13 → 3.0.15
    image       ghcr.io/acme/web:1.0
    exposure    internet-observed
                · Ingress shop/web
                · Hubble: ingress from the internet observed
    blast       high
                · privileged container
    reasons     · rule kev-internet-remote: Actively exploited (CISA KEV / SSVC), remotely exploitable and reachable from the internet
                · actively exploited (CISA KEV, known ransomware use)
                · ...

P2  shop/Deployment/api  container app
    ...
```

The ID can be a CVE or any other ID Trivy reports (GHSA, …). A CVE also finds findings that
list it as an alias. The same vulnerability can have different priorities in different
containers, because exposure, blast radius and namespace criticality differ;
by default only the containers where it is P1 or P2 are shown, `--min-priority all` shows
every container.

### `explain <kind>/<name>`: one workload

```sh
kubectl vexr explain deploy/web -n shop
kubectl vexr explain deploy/web -n shop --min-priority all  # also P3 and P4
kubectl vexr explain sts/db -n shop
```

Shows the context of every container of the workload (image, exposure, egress, blast radius,
criticality, each with its reasons) and its P1 and P2 findings. `--min-priority P3` or
`all` shows more; the counts per priority are always complete. A vulnerability that affects
several packages of a distribution (libc6, libc-bin, locales) is one row, e.g. `libc6 +3`;
`explain <ID>` lists every package. The kubectl short names `deploy`, `sts`,
`ds`, `rs`, `cj`, `job` and `po` are accepted.

### `suppress <kind>/<name>`: choose findings of a workload and explain them

The usual way: start from the workload, tick the findings that do not apply, and give a reason
for each. The plugin asks for everything else.

```console
$ kubectl vexr suppress deploy/web -n shop -f vex/shop.json --min-priority P3
shop/Deployment/web

Select the findings that do not apply (space: select, a: all, enter: continue, q: cancel)
> [x] P2  CVE-2026-1111  libssl3, openssl  fix available, KEV
  [ ] P3  CVE-2026-2222  zlib              no fix

CVE-2026-1111 · libssl3, openssl
  Why does it not apply?
  > vulnerable_code_not_in_execute_path
  Explanation
  > TLS is terminated by the ingress; the app never calls the affected function.

CVE-2026-1111 · libssl3, openssl
  applies to   ghcr.io/acme/web, this build only (sha256:4fc2248a1b2c…)
  runs in      shop/Deployment/web

Write 1 statement to vex/shop.json? [y/N] y
Wrote 1 statement to vex/shop.json
  CVE-2026-1111  not_affected  (libssl3, openssl)
Not active yet: commit and deploy the file (ConfigMap with label vexr.io/vex=true or vex.files).
```

- **Explanation:** written in `$VISUAL` or `$EDITOR` if set (lines starting with `#` are
  ignored), otherwise on one line. It becomes the `impact_statement`; an empty one cancels.
- **Scope:** suggested, not asked. With a fix available, the statement covers only the build
  running now, so that it lapses with the update. Without a fix, it covers the tag. Without a
  usable tag (none or `latest`) the preview warns.
- **runs in:** the statement applies to the image, wherever it runs. The preview therefore lists
  every workload with that image, in all namespaces. Confirm only if the explanation holds for
  all of them; otherwise fix the image instead.
- `--min-priority` (default `P2`, like `explain`) hides less urgent findings; the header counts
  them. `--min-priority all` offers everything.
- Findings already suppressed and end-of-life findings (handled with
  [exceptions](../../docs/concept.md#end-of-life-findings), not VEX) are not offered.
- Nothing is written before the confirmation; `q` or Ctrl-C cancels at any point.
- The author of a new file comes from `--author`, `VEXR_AUTHOR` or `git config user.name`.
- It needs a terminal. In scripts, use `suppress <ID>` with flags.

### `suppress <image>`: the same for every container of an image

```sh
kubectl vexr suppress ghcr.io/acme/db:8.0 -f vex/db.json
```

The same dialog as for a workload, over the image in all namespaces. It offers only findings
**without** a fixed version; for the others, a newer or rebuilt image is the answer
(`--include-fixed` offers them anyway, e.g. for a finding that does not apply while the update
is pending). The preview lists every workload that runs the image.

### `suppress <ID>`: record that a finding does not apply

`suppress` writes an [OpenVEX](https://openvex.dev) statement. The images and packages are
taken from the assessments that list the vulnerability, so the statement matches exactly what
runs in the cluster. The documents are meant to be kept as JSON files in a repository:

```console
$ kubectl vexr suppress CVE-2026-1111 -n shop --workload deploy/web \
    --justification vulnerable_code_not_in_execute_path \
    --impact "TLS is terminated by the ingress; the app never calls the affected function" \
    -f vex/shop.json
Added statement to vex/shop.json: CVE-2026-1111 not_affected for 1 image(s)
  pkg:oci/web?repository_url=ghcr.io/acme/web  (libssl3, openssl)
Running now in 1 container(s):
  shop/Deployment/web (nginx)
```

- Without `-f`, the document is printed to stdout (the summary goes to stderr).
- With `-f`, a new file is created (it needs `--author`, `VEXR_AUTHOR` or `git config user.name`), or the statement
  is added to the existing document. A statement for the same ID and the same images is
  replaced. Other fields, their order and statements written by other tools are kept;
  `version` is incremented and `last_updated` is set, so the diff stays small.
- `--status` is `not_affected` (default), `fixed`, `affected` or `under_investigation`. vexr
  suppresses findings with `not_affected` and `fixed`; the other two are only shown as a reason.
  `not_affected` needs a `--justification` (one of the five OpenVEX justifications) or an
  `--impact` statement; give both, the impact statement is what a reviewer reads.
- **Choosing the images.** A vulnerability may be exploitable in one image and not in
  another, so the statement only covers images you chose:
  - one image has the vulnerability: it is used;
  - several images: `--image` selects some (`registry/repo`, `registry/repo:tag`,
    `registry/prefix/*` or a `pkg:oci/…` URL; repeatable; a shortened digest as `explain` shows
    it works too), `--all-images` takes all of them.
    Without either, the plugin lists the images with their containers and asks in a terminal;
    in a script it stops with the list. An `--image` that matches nothing is an error.

  ```console
  $ kubectl vexr suppress CVE-2026-2222 -n shop --justification vulnerable_code_not_present -f vex/shop.json
  The vulnerability is in 3 images:
    [1] ghcr.io/acme/api  (curl, libcurl)
          shop/Deployment/api (app)
    [2] ghcr.io/acme/web  (curl, libcurl)
          shop/Deployment/web (nginx)
    [3] ghcr.io/acme/worker  (curl)
          shop/Deployment/worker (worker)
  Which images should the statement cover? (e.g. 1,3 or 2-4 or all; empty to cancel): 1,3
  ```
- `-n`/`-A` and `--workload` select where to look for the images, `--package` limits the
  statement to some packages, `--any-package` covers the vulnerability in any package of the
  images. `--pin tag` or `--pin digest` limits it to the image versions running now; the
  default covers every version of the repository, so that the statement survives rebuilds
  and has to be revoked deliberately.
- `--no-cluster --image …` writes a statement for images that are not running (yet), without
  reading the cluster; the `--image` values are written as products as given.

Before writing, the plugin checks the document with vexr's own matching against the findings
it was built from, so a statement that would not take effect is never written.

A VEX statement is about an **image**: it applies to every container that runs the image, in
every namespace, and it does not expire. To accept a risk for one workload or for a limited
time, use an exception in the vexr configuration instead (`exceptions` in
[config.example.yaml](../../docs/config.example.yaml)).

#### Getting the files into the cluster

vexr reads OpenVEX documents from ConfigMaps with the label `vexr.io/vex=true` (any key) and
from files (`vex.files`), and picks up changes without a restart. With kustomize, a directory
of JSON files becomes such a ConfigMap:

```yaml
# kustomization.yaml
configMapGenerator:
  - name: vex-documents
    namespace: vexr
    files:
      - vex/shop.json
      - vex/platform.json
    options:
      labels:
        vexr.io/vex: "true"
      disableNameSuffixHash: true
```

Without kustomize:

```sh
kubectl -n vexr create configmap vex-documents --from-file=vex/ --dry-run=client -o yaml \
  | kubectl label --local -f - vexr.io/vex=true -o yaml | kubectl apply -f -
```

The `vexr_vex_statements` metric shows how many statements are loaded, and
`kubectl vexr explain <ID>` shows a suppressed finding with the document it came from.

### Flags

| Flag | Default | Description |
|---|---|---|
| `-n`, `--namespace` | namespace of the kubeconfig context | namespace to read |
| `-A`, `--all-namespaces` | `false` | read all namespaces (not for `explain <kind>/<name>`). `explain <ID>` searches all namespaces unless `-n` is given; without the permission for that, it searches the current namespace and says so |
| `--context` | current context | kubeconfig context |
| `--kubeconfig` | `$KUBECONFIG`, `~/.kube/config` | kubeconfig file |
| `--color` | `auto` | `auto`, `always` or `never`; `auto` colors only terminals and honors `NO_COLOR` |
| `--min-priority` | `P2` | least urgent priority to show: `P1` to `P4`, or `all` for `explain` |
| `--limit` | `0` (all) | `top` only: maximum number of rows |

The flags of `suppress` are described above and in `kubectl vexr suppress --help`.

Exit codes: `0` success, `1` error, `2` the ID or workload was not found (`explain`).

## What the plugin can show

The plugin shows what the assessments contain. With the default configuration they list the
findings with the priorities P1 to P3 and at most 250 findings per container
(`assessments.includePriorities` and `assessments.maxFindings` in
[config.example.yaml](../../docs/config.example.yaml)). A P4 finding is counted in `top`, but
`explain <ID>` does not find it, and `suppress` needs `--no-cluster --image` for it. `explain <kind>/<name>` says when not all findings are listed.

Containers that are running but not scanned have no assessment. The
`vexr_unscanned_containers` metric reports them (see [alerting.md](../../docs/alerting.md)).

## Permissions

The plugin needs `get` and `list` on `vulnerabilityassessments.vexr.io`, for `-A` cluster-wide.
`suppress` needs the same: it writes files, never to the cluster. For the preview of
`suppress <kind>/<name>` it also lists cluster-wide; without that permission it checks only
the namespace and says so.
For example, for a team that should see its own namespace:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: vexr-viewer
rules:
  - apiGroups: ["vexr.io"]
    resources: ["vulnerabilityassessments"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: vexr-viewer
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: vexr-viewer
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: shop-developers
```

## Versions

The plugin is released separately from the controller, with its own version, tags
(`kubectl-vexr-v…`) and [changelog](CHANGELOG.md). It reads the `vexr.io/v1alpha1` API, so
it works with every controller version that writes this API. A new field in the API
shows up in the plugin once a plugin release uses it; older plugins ignore it.

Development: commits that only touch `cmd/kubectl-vexr/` go into the plugin's changelog
and release, not the controller's. A change that touches both (e.g. a new API field and its
display) appears in both.
