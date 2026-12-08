package cli

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/internal/vex"
)

const (
	digestA = "sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e"
	digestB = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func nginx(ns, workload, pod, digest string, findings ...vexrv1alpha1.Finding) vexrv1alpha1.VulnerabilityAssessment {
	return vexrv1alpha1.VulnerabilityAssessment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: pod + "-nginx"},
		Assessment: vexrv1alpha1.Assessment{
			Workload:  vexrv1alpha1.ObjectRef{Kind: "Deployment", Name: workload},
			Resource:  vexrv1alpha1.ObjectRef{Kind: "ReplicaSet", Name: pod},
			Container: "nginx",
			Image: vexrv1alpha1.Image{Registry: "index.docker.io", Repository: "nginxinc/nginx-unprivileged",
				Tag: "1.31.7-alpine", Digest: digest},
			Findings: findings,
		},
	}
}

func triageFixtures() []vexrv1alpha1.VulnerabilityAssessment {
	xslt := vexrv1alpha1.Finding{ID: "CVE-2026-125350", Priority: "P2", Package: "libxslt", FixedVersion: "1.1.43-r4", KEV: true}
	brotli := vexrv1alpha1.Finding{ID: "CVE-2026-111497", Priority: "P3", Package: "brotli-libs"}
	curl := vexrv1alpha1.Finding{ID: "CVE-2026-111497", Priority: "P3", Package: "libcurl"}
	done := vexrv1alpha1.Finding{ID: "CVE-2026-0001", Priority: "P2", Package: "musl", Suppressed: true}
	eol := vexrv1alpha1.Finding{ID: "EOSL-alpine-3.20", Kind: "end-of-life", Priority: "P3", Package: "alpine", InstalledVersion: "3.20"}
	return []vexrv1alpha1.VulnerabilityAssessment{
		nginx("loki", "loki-gateway", "loki-gateway-1", digestA, xslt, brotli, curl, done, eol),
		// rolling update: a second build of the same image
		nginx("loki", "loki-gateway", "loki-gateway-2", digestB, brotli),
		// the same image in another namespace
		nginx("web", "frontend", "frontend-1", digestA, xslt),
	}
}

func TestWorkloadPicks(t *testing.T) {
	picks, suppressed, eol, found := WorkloadPicks(triageFixtures(), "Deployment", "loki-gateway")
	if !found || suppressed != 1 || eol != 1 {
		t.Fatalf("found=%v suppressed=%d eol=%d", found, suppressed, eol)
	}
	want := []Pick{
		{ID: "CVE-2026-125350", Priority: "P2", KEV: true, FixAvailable: true, Packages: []string{"libxslt"},
			Repository: "docker.io/nginxinc/nginx-unprivileged", Images: []vexrv1alpha1.Image{triageFixtures()[0].Assessment.Image}},
		{ID: "CVE-2026-111497", Priority: "P3", Packages: []string{"brotli-libs", "libcurl"},
			Repository: "docker.io/nginxinc/nginx-unprivileged",
			Images:     []vexrv1alpha1.Image{triageFixtures()[0].Assessment.Image, triageFixtures()[1].Assessment.Image}},
	}
	if d := cmp.Diff(want, picks); d != "" {
		t.Error(d)
	}
	if _, _, _, found := WorkloadPicks(triageFixtures(), "Deployment", "nope"); found {
		t.Error("unknown workload found")
	}
}

func TestFilterPicks(t *testing.T) {
	picks, _, _, _ := WorkloadPicks(triageFixtures(), "Deployment", "loki-gateway")
	if shown, hidden := FilterPicks(picks, "P2"); len(shown) != 1 || shown[0].Priority != "P2" || hidden != 1 {
		t.Errorf("P2: %v hidden %d", shown, hidden)
	}
	if shown, hidden := FilterPicks(picks, ""); len(shown) != 2 || hidden != 0 {
		t.Errorf("all: %v hidden %d", shown, hidden)
	}
}

func TestSuggestScope(t *testing.T) {
	img := func(tag, digest string) []vexrv1alpha1.Image {
		return []vexrv1alpha1.Image{{Repository: "r", Tag: tag, Digest: digest}}
	}
	tests := []struct {
		name    string
		pick    Pick
		pin     string
		warning bool
	}{
		{"fix and digest: this build", Pick{FixAvailable: true, Images: img("1.0", digestA)}, PinDigest, false},
		{"no fix: tag", Pick{Images: img("1.0", digestA)}, PinTag, false},
		{"fix without digest: tag", Pick{FixAvailable: true, Images: img("1.0", "")}, PinTag, false},
		{"latest: build", Pick{Images: img("latest", digestA)}, PinDigest, true},
		{"nothing: every version", Pick{Images: img("", "")}, PinNone, true},
	}
	for _, tt := range tests {
		pin, warning := SuggestScope(tt.pick)
		if pin != tt.pin || (warning != "") != tt.warning {
			t.Errorf("%s: got %s %q", tt.name, pin, warning)
		}
	}
}

func TestPlanPickAndRunsIn(t *testing.T) {
	items := triageFixtures()
	picks, _, _, _ := WorkloadPicks(items, "Deployment", "loki-gateway")
	o := SuppressOptions{Status: vex.StatusNotAffected, Justification: "vulnerable_code_not_in_execute_path", Now: now}

	// libxslt, pinned to the build: covers that digest, which frontend runs too.
	o.Pin = PinDigest
	p, err := PlanPick(items, "Deployment", "loki-gateway", picks[0], o)
	if err != nil {
		t.Fatal(err)
	}
	if got := productIDs(p.Statement); len(got) != 1 {
		t.Errorf("products: %v", got)
	}
	if d := cmp.Diff([]string{"loki/Deployment/loki-gateway", "web/Deployment/frontend"}, RunsIn(items, p.Statement)); d != "" {
		t.Error(d)
	}
	if got := ScopeLabel(picks[0], PinDigest); got != "docker.io/nginxinc/nginx-unprivileged, this build only (sha256:b5047b9b7684…)" {
		t.Errorf("scope label: %s", got)
	}

	// brotli, pinned to both builds of the rolling update, with both packages.
	p, err = PlanPick(items, "Deployment", "loki-gateway", picks[1], o)
	if err != nil {
		t.Fatal(err)
	}
	if got := productIDs(p.Statement); len(got) != 2 {
		t.Errorf("one product per build expected: %v", got)
	}
	for _, subs := range productIDs(p.Statement) {
		if d := cmp.Diff([]string{"brotli-libs", "libcurl"}, subs); d != "" && !cmp.Equal([]string{"brotli-libs"}, subs) {
			t.Errorf("packages: %v", subs)
		}
	}
	if got := ScopeLabel(picks[1], PinTag); got != "docker.io/nginxinc/nginx-unprivileged:1.31.7-alpine" {
		t.Errorf("tag label: %s", got)
	}
}

func TestFilterCandidatesShortDigest(t *testing.T) {
	o := suppressOpts("CVE-2026-125350")
	o.Pin = PinDigest
	cs, err := FindCandidates(triageFixtures(), o)
	if err != nil {
		t.Fatal(err)
	}
	got, err := FilterCandidates(cs, []string{"nginxinc/nginx-unprivileged:1.31.7-alpine@sha256:b5047b9b7684"})
	if err != nil || len(got) != 1 {
		t.Fatalf("short digest as shown by explain: %v %v", got, err)
	}
	if _, err := FilterCandidates(cs, []string{"nginxinc/nginx-unprivileged@sha256:ffff"}); err == nil {
		t.Error("a digest prefix of another image must not match")
	}
}
