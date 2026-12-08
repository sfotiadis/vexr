package cli

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
)

func va(ns, kind, name, container string, ctx vexrv1alpha1.Context, sum vexrv1alpha1.Summary, findings ...vexrv1alpha1.Finding) vexrv1alpha1.VulnerabilityAssessment {
	return vexrv1alpha1.VulnerabilityAssessment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: strings.ToLower(kind) + "-" + name + "-" + container},
		Assessment: vexrv1alpha1.Assessment{
			Workload:  vexrv1alpha1.ObjectRef{Kind: kind, Name: name},
			Container: container,
			Image:     vexrv1alpha1.Image{Registry: "ghcr.io", Repository: "acme/" + name, Tag: "1.0"},
			Context:   ctx,
			Summary:   sum,
			Findings:  findings,
		},
	}
}

func fixtures() []vexrv1alpha1.VulnerabilityAssessment {
	kev := vexrv1alpha1.Finding{
		ID: "CVE-2026-1111", Priority: "P1", Rule: "kev-internet-remote", Package: "openssl",
		InstalledVersion: "3.0.13", FixedVersion: "3.0.15", Severity: "CRITICAL", Score: "9.8",
		EPSS: "0.94260", KEV: true, KEVRansomware: true, Exploitation: "active", AttackVector: "network",
		Title: "openssl: remote code execution", Reasons: []string{"actively exploited (CISA KEV)", "exposure internet-observed"},
	}
	kevLib := kev
	kevLib.Package, kevLib.InstalledVersion, kevLib.FixedVersion = "libssl3", "3.0.13", "3.0.15"
	kevInternal := kev
	kevInternal.Priority, kevInternal.Rule = "P2", "kev-cluster"
	kevInternal.Reasons = []string{"actively exploited (CISA KEV)", "exposure cluster"}
	ghsa := vexrv1alpha1.Finding{
		ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2026-2222"}, Priority: "P2", Package: "golang.org/x/net",
		InstalledVersion: "0.1.0", Severity: "HIGH", Exploitation: "poc", AttackVector: "network",
	}
	low := vexrv1alpha1.Finding{ID: "CVE-2026-3333", Priority: "P3", Package: "zlib", InstalledVersion: "1.2", Severity: "MEDIUM"}
	suppressed := low
	suppressed.ID, suppressed.Suppressed, suppressed.SuppressedBy = "CVE-2026-4444", true, "VEX not_affected (ops/vex)"

	internet := vexrv1alpha1.Context{
		Exposure: "internet-observed", ExposureReasons: []string{"Ingress shop/web"},
		BlastRadius: "high", BlastRadiusReasons: []string{"privileged container"}, Criticality: "high",
	}
	cluster := vexrv1alpha1.Context{Exposure: "cluster", BlastRadius: "normal", Criticality: "normal"}

	return []vexrv1alpha1.VulnerabilityAssessment{
		va("batch", "CronJob", "report", "main", cluster, vexrv1alpha1.Summary{Highest: "P3", P3: 1}, low),
		va("shop", "Deployment", "api", "app", cluster,
			vexrv1alpha1.Summary{Highest: "P2", P2: 2, P4: 7}, kevInternal, ghsa),
		va("shop", "Deployment", "web", "nginx", internet,
			vexrv1alpha1.Summary{Highest: "P1", P1: 2, P3: 1, P4: 112, Suppressed: 1}, kev, kevLib, low, suppressed),
		va("infra", "DaemonSet", "agent", "agent", cluster, vexrv1alpha1.Summary{Highest: "none"}),
	}
}

func TestTop(t *testing.T) {
	var buf bytes.Buffer
	if err := Top(&buf, fixtures(), TopOptions{MinPriority: "P2", ShowNamespace: true}, Style{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	lines := strings.Split(out, "\n")

	if !strings.HasPrefix(lines[0], "NAMESPACE") {
		t.Errorf("missing header: %q", lines[0])
	}
	if !strings.Contains(lines[1], "Deployment/web") || !strings.Contains(lines[1], "CVE-2026-1111") {
		t.Errorf("P1 workload should come first: %q", lines[1])
	}
	if !strings.Contains(lines[2], "Deployment/api") || !strings.Contains(lines[2], "CVE-2026-1111, GHSA-aaaa-bbbb-cccc") {
		t.Errorf("P2 workload second with its P2 findings: %q", lines[2])
	}
	if strings.Contains(out, "CronJob/report") || strings.Contains(out, "DaemonSet/agent") {
		t.Errorf("P3 and none must be filtered at --min-priority P2:\n%s", out)
	}
	if !strings.Contains(out, "2 containers, 2 P1 and 2 P2 findings") {
		t.Errorf("summary missing:\n%s", out)
	}
}

func TestTopLimitAndEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := Top(&buf, fixtures(), TopOptions{MinPriority: "P4", Limit: 1}, Style{}); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "(showing 1)") || strings.Contains(out, "NAMESPACE") {
		t.Errorf("limit or namespace column wrong:\n%s", out)
	}

	buf.Reset()
	if err := Top(&buf, fixtures()[3:], TopOptions{MinPriority: "P1"}, Style{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No workloads with findings at P1") {
		t.Errorf("empty message missing: %s", buf.String())
	}
}

// Colored cells must not break the column alignment: without the escape
// codes, the colored output must equal the plain output.
func TestColorAlignment(t *testing.T) {
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	render := map[string]func(*bytes.Buffer, Style) error{
		"top": func(b *bytes.Buffer, s Style) error {
			return Top(b, fixtures(), TopOptions{MinPriority: "P4", ShowNamespace: true}, s)
		},
		"explain workload": func(b *bytes.Buffer, s Style) error {
			_, err := ExplainWorkload(b, fixtures(), "Deployment", "web", ExplainOptions{}, s)
			return err
		},
	}
	for name, r := range render {
		var plain, colored bytes.Buffer
		if err := r(&plain, Style{}); err != nil {
			t.Fatal(err)
		}
		if err := r(&colored, Style{Color: true}); err != nil {
			t.Fatal(err)
		}
		if got := ansi.ReplaceAllString(colored.String(), ""); got != plain.String() {
			t.Errorf("%s: colored output misaligned:\n%s\nwant:\n%s", name, got, plain.String())
		}
	}
}

func TestExplainFinding(t *testing.T) {
	var buf bytes.Buffer
	found, err := ExplainFinding(&buf, fixtures(), "CVE-2026-1111", ExplainOptions{}, Style{})
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	out := buf.String()
	for _, want := range []string{
		"CVE-2026-1111  openssl: remote code execution",
		"severity CRITICAL (CVSS 9.8) · EPSS 0.943 · CISA KEV (ransomware) · actively exploited · attack vector network",
		"Affected containers (2)",
		"P1  shop/Deployment/web  container nginx",
		"package     openssl 3.0.13 → 3.0.15\n                libssl3 3.0.13 → 3.0.15\n",
		"· Ingress shop/web",
		"· privileged container",
		"reasons     · actively exploited (CISA KEV)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "P1  shop/Deployment/web") > strings.Index(out, "P2  shop/Deployment/api") {
		t.Errorf("P1 must be listed before P2:\n%s", out)
	}
}

func TestExplainFindingByAliasAndMissing(t *testing.T) {
	var buf bytes.Buffer
	found, err := ExplainFinding(&buf, fixtures(), "cve-2026-2222", ExplainOptions{}, Style{})
	if err != nil || !found || !strings.Contains(buf.String(), "GHSA-aaaa-bbbb-cccc (CVE-2026-2222)") {
		t.Errorf("alias lookup failed: found=%v err=%v\n%s", found, err, buf.String())
	}

	buf.Reset()
	found, err = ExplainFinding(&buf, fixtures(), "CVE-1999-0001", ExplainOptions{Where: "in namespace shop (-A searches all namespaces)"}, Style{})
	if err != nil || found || !strings.Contains(buf.String(), "not listed in any of 4 assessments in namespace shop (-A searches all namespaces).") {
		t.Errorf("missing ID: found=%v err=%v\n%s", found, err, buf.String())
	}
}

func TestExplainWorkload(t *testing.T) {
	kind, name, err := ParseWorkloadRef("deploy/web")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	found, err := ExplainWorkload(&buf, fixtures(), kind, name, ExplainOptions{}, Style{})
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	out := buf.String()
	for _, want := range []string{
		"P1  shop/Deployment/web  container nginx",
		"ghcr.io/acme/web:1.0",
		"P1 2 · P2 0 · P3 1 · P4 112 · suppressed 1",
		"criticality high",
		"CVE-2026-1111", "kev-internet-remote",
		"P3*", "* suppressed (VEX or exception)",
		"4 of 116 findings listed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	buf.Reset()
	found, err = ExplainWorkload(&buf, fixtures(), "StatefulSet", "db", ExplainOptions{}, Style{})
	if err != nil || found {
		t.Errorf("unknown workload: found=%v err=%v", found, err)
	}
}

func TestExplainMinPriority(t *testing.T) {
	var buf bytes.Buffer
	found, err := ExplainFinding(&buf, fixtures(), "CVE-2026-1111", ExplainOptions{MinPriority: "P1"}, Style{})
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	out := buf.String()
	if !strings.Contains(out, "Affected containers (2, 1 below P1 hidden)") ||
		!strings.Contains(out, "shop/Deployment/web") || strings.Contains(out, "shop/Deployment/api") {
		t.Errorf("P2 container must be hidden:\n%s", out)
	}

	buf.Reset()
	if _, err := ExplainFinding(&buf, fixtures(), "CVE-2026-3333", ExplainOptions{MinPriority: "P2"}, Style{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "None at P2 or more urgent; --min-priority all shows them") {
		t.Errorf("all hidden must be said:\n%s", buf.String())
	}

	buf.Reset()
	if _, err := ExplainWorkload(&buf, fixtures(), "Deployment", "web", ExplainOptions{MinPriority: "P2"}, Style{}); err != nil {
		t.Fatal(err)
	}
	out = buf.String()
	for _, want := range []string{"P1 2 · P2 0 · P3 1 · P4 112", "CVE-2026-1111", "2 findings below P2 hidden (--min-priority all shows them)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CVE-2026-3333") {
		t.Errorf("P3 finding must be hidden:\n%s", out)
	}

	buf.Reset()
	if _, err := ExplainWorkload(&buf, fixtures(), "CronJob", "report", ExplainOptions{MinPriority: "P1"}, Style{}); err != nil {
		t.Fatal(err)
	}
	out = buf.String()
	if !strings.Contains(out, "batch/CronJob/report: no container has findings at P1 or more urgent") ||
		!strings.Contains(out, "1 container below P1 hidden") || !strings.Contains(out, "    main (P3)") {
		t.Errorf("a workload with nothing urgent must say so and name its containers:\n%s", out)
	}

	// Per-pod workloads: the replica (P3) is hidden, the primary (P1) shown.
	buf.Reset()
	if _, err := ExplainWorkload(&buf, cnpg(), "Cluster", "pg", ExplainOptions{MinPriority: "P2"}, Style{}); err != nil {
		t.Fatal(err)
	}
	out = buf.String()
	if strings.Contains(out, "resource    Pod/pg-1") || !strings.Contains(out, "resource    Pod/pg-2") ||
		!strings.Contains(out, "postgres in Pod/pg-1 (P3)") {
		t.Errorf("the P3 container must be hidden and named:\n%s", out)
	}
}

// cnpg returns a CloudNativePG cluster with one assessment per pod: only the primary is
// exposed, so the same image and container have different priorities.
func cnpg() []vexrv1alpha1.VulnerabilityAssessment {
	f := vexrv1alpha1.Finding{ID: "CVE-2026-5555", Package: "libpq5", InstalledVersion: "17.1", Severity: "HIGH"}
	primary, replica := f, f
	primary.Priority, replica.Priority = "P1", "P3"
	lb := vexrv1alpha1.Context{Exposure: "internet-observed", ExposureReasons: []string{"Service db/pg-lb type LoadBalancer"}}
	in := vexrv1alpha1.Context{Exposure: "cluster"}
	items := []vexrv1alpha1.VulnerabilityAssessment{
		va("db", "Cluster", "pg", "postgres", in, vexrv1alpha1.Summary{Highest: "P3", P3: 1}, replica),
		va("db", "Cluster", "pg", "postgres", lb, vexrv1alpha1.Summary{Highest: "P1", P1: 1}, primary),
	}
	for i, pod := range []string{"pg-1", "pg-2"} {
		items[i].Name = "pod-" + pod + "-postgres"
		items[i].Assessment.Resource = vexrv1alpha1.ObjectRef{Kind: "Pod", Name: pod}
	}
	return items
}

func TestResourceShown(t *testing.T) {
	var buf bytes.Buffer
	if err := Top(&buf, cnpg(), TopOptions{MinPriority: "P1"}, Style{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Cluster/pg  postgres in Pod/pg-2  P1") {
		t.Errorf("top must name the pod when a workload has several pods, even if the others are filtered:\n%s", buf.String())
	}
	buf.Reset()
	if err := Top(&buf, fixtures(), TopOptions{MinPriority: "P2"}, Style{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), " in ") {
		t.Errorf("top must not name the resource without need:\n%s", buf.String())
	}

	buf.Reset()
	if _, err := ExplainWorkload(&buf, cnpg(), "Cluster", "pg", ExplainOptions{}, Style{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if i, j := strings.Index(out, "resource    Pod/pg-1"), strings.Index(out, "resource    Pod/pg-2"); i < 0 || j < i {
		t.Errorf("explain workload must show each pod, in order:\n%s", out)
	}

	buf.Reset()
	if _, err := ExplainFinding(&buf, cnpg(), "CVE-2026-5555", ExplainOptions{}, Style{}); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "P1  db/Cluster/pg  container postgres\n    resource    Pod/pg-2") {
		t.Errorf("explain ID must show the pod:\n%s", out)
	}

	cs, err := FindCandidates(cnpg(), suppressOpts("CVE-2026-5555"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"db/Cluster/pg (postgres in Pod/pg-1)", "db/Cluster/pg (postgres in Pod/pg-2)"}
	if len(cs) != 1 || !cmp.Equal(cs[0].Containers, want) {
		t.Errorf("suppress must list each pod: %+v", cs)
	}
}

func TestFindingTableGroupsPackages(t *testing.T) {
	f := func(id, pkg, prio string) vexrv1alpha1.Finding {
		return vexrv1alpha1.Finding{ID: id, Package: pkg, Priority: prio, InstalledVersion: "3.9.2-1"}
	}
	findings := []vexrv1alpha1.Finding{
		f("CVE-2023-24329", "libpython3.9-minimal", "P2"),
		f("CVE-2023-24329", "python3.9", "P2"),
		f("CVE-2023-24329", "libpython3.9-stdlib", "P2"),
		f("CVE-2023-45853", "zlib1g", "P2"),
		f("CVE-2023-24329", "python3.9-minimal", "P3"), // other priority: own row
	}
	var buf bytes.Buffer
	ew := &errWriter{w: &buf}
	findingTable(ew, findings, Style{})
	out := buf.String()
	if n := strings.Count(out, "CVE-2023-24329"); n != 2 {
		t.Errorf("want 2 rows for CVE-2023-24329 (P2 and P3), got %d:\n%s", n, out)
	}
	for _, want := range []string{"python3.9 +2", "zlib1g ", "python3.9-minimal", "+N: further packages"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "libpython3.9-stdlib") {
		t.Errorf("grouped packages must not get their own row:\n%s", out)
	}
}

func TestParseWorkloadRef(t *testing.T) {
	for in, want := range map[string]string{
		"deploy/web": "Deployment/web", "sts/db": "StatefulSet/db", "DS/agent": "DaemonSet/agent",
		"cronjobs/report": "CronJob/report", "Rollout/canary": "Rollout/canary",
	} {
		kind, name, err := ParseWorkloadRef(in)
		if err != nil || kind+"/"+name != want {
			t.Errorf("ParseWorkloadRef(%q) = %s/%s, %v; want %s", in, kind, name, err, want)
		}
	}
	for _, in := range []string{"web", "deploy/", "/web", "a/b/c"} {
		if _, _, err := ParseWorkloadRef(in); err == nil {
			t.Errorf("ParseWorkloadRef(%q) should fail", in)
		}
	}
}

func TestTopByImage(t *testing.T) {
	items := triageFixtures()
	var buf bytes.Buffer
	if err := TopByImage(&buf, items, TopOptions{MinPriority: "P3"}, Style{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	lines := strings.Split(out, "\n")
	if !strings.HasPrefix(lines[0], "IMAGE") || len(lines) < 2 {
		t.Fatalf("header: %q", out)
	}
	// One image in three containers, two namespaces; CVE-2026-111497 counts once although it is
	// in two containers and two packages; the suppressed finding is left out, the end-of-life
	// finding counts (without a fix).
	row := lines[1]
	for _, want := range []string{"docker.io/nginxinc/nginx-unprivileged:1.31.7-alpine", "2 workloads, 2 namespaces",
		"P2", "1/3", "CVE-2026-125350"} {
		if !strings.Contains(row, want) {
			t.Errorf("%q missing in %q", want, row)
		}
	}
	if fields := strings.Fields(row); !slices.Contains(fields, "0") {
		t.Errorf("P1 count: %q", row)
	}
	if !strings.Contains(out, "1 image in 3 containers, 0 P1 and 1 P2 findings") {
		t.Errorf("summary:\n%s", out)
	}

	buf.Reset()
	if err := TopByImage(&buf, items, TopOptions{MinPriority: "P1"}, Style{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No images with findings at P1") {
		t.Errorf("empty: %s", buf.String())
	}
}
