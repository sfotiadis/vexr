package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/vexdoc"
	"github.com/sfotiadis/vexr/internal/vex"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func suppressOpts(id string) SuppressOptions {
	return SuppressOptions{ID: id, Status: vex.StatusNotAffected,
		Justification: "vulnerable_code_not_in_execute_path", Pin: PinNone, Now: now}
}

func productIDs(st vex.Statement) map[string][]string {
	out := map[string][]string{}
	for _, p := range st.Products {
		out[p.ID] = []string{}
		for _, c := range p.Subcomponents {
			out[p.ID] = append(out[p.ID], c.ID)
		}
	}
	return out
}

func images(cs []Candidate) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Image)
	}
	return out
}

// plan builds and writes a statement for the candidates and checks it with the controller's matcher.
func plan(t *testing.T, cs []Candidate, o SuppressOptions) SuppressPlan {
	t.Helper()
	p, err := PlanSuppress(cs, o)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := vexdoc.NewDocument("urn:uuid:test", "test", now, p.Statement)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(doc); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFindCandidates(t *testing.T) {
	cs, err := FindCandidates(fixtures(), suppressOpts("cve-2026-1111"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"ghcr.io/acme/api", "ghcr.io/acme/web"}, images(cs)); diff != "" {
		t.Errorf("images (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"libssl3", "openssl"}, cs[1].Packages); diff != "" {
		t.Errorf("packages (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"shop/Deployment/web (nginx)"}, cs[1].Containers); diff != "" {
		t.Errorf("containers (-want +got):\n%s", diff)
	}

	p := plan(t, cs, suppressOpts("cve-2026-1111"))
	want := map[string][]string{
		"pkg:oci/api?repository_url=ghcr.io/acme/api": {"openssl"},
		"pkg:oci/web?repository_url=ghcr.io/acme/web": {"libssl3", "openssl"},
	}
	if diff := cmp.Diff(want, productIDs(p.Statement)); diff != "" {
		t.Errorf("products (-want +got):\n%s", diff)
	}
	if p.Statement.Vulnerability.Name != "CVE-2026-1111" || len(p.Statement.Vulnerability.Aliases) != 0 {
		t.Errorf("vulnerability: %+v", p.Statement.Vulnerability)
	}
	if len(p.Containers) != 2 {
		t.Errorf("containers: %v", p.Containers)
	}
}

// A statement for some images must not cover the others: that is the point of choosing.
func TestFilterCandidates(t *testing.T) {
	cs, err := FindCandidates(fixtures(), suppressOpts("CVE-2026-1111"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{"ghcr.io/acme/web", "ghcr.io/acme/web:1.0", "pkg:oci/web?repository_url=ghcr.io/acme/web"} {
		got, err := FilterCandidates(cs, []string{pattern})
		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		if diff := cmp.Diff([]string{"ghcr.io/acme/web"}, images(got)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", pattern, diff)
		}
	}
	got, err := FilterCandidates(cs, []string{"ghcr.io/acme/*"})
	if err != nil || len(got) != 2 {
		t.Errorf("prefix: %v %v", images(got), err)
	}

	web, _ := FilterCandidates(cs, []string{"ghcr.io/acme/web"})
	p := plan(t, web, suppressOpts("CVE-2026-1111"))
	doc, _ := vexdoc.NewDocument("urn:uuid:test", "test", now, p.Statement)
	d, _ := vex.Parse(doc)
	store := vex.NewStore()
	store.Replace(map[string][]*vex.Document{"new": {d}})
	if _, ok := store.Match(vex.Target{Vulnerability: "CVE-2026-1111", Image: "ghcr.io/acme/api", Package: "openssl"}); ok {
		t.Error("a statement for web must not suppress the finding in api")
	}

	for _, bad := range []string{"ghcr.io/acme/web:2.0", "ghcr.io/other/web"} {
		if _, err := FilterCandidates(cs, []string{"ghcr.io/acme/api", bad}); err == nil ||
			!strings.Contains(err.Error(), "[1] ghcr.io/acme/api") {
			t.Errorf("%s: want an error listing the images, got %v", bad, err)
		}
	}
}

func TestSelectCandidates(t *testing.T) {
	cs := []Candidate{{Image: "a"}, {Image: "b"}, {Image: "c"}, {Image: "d"}}
	for answer, want := range map[string][]string{
		"all": {"a", "b", "c", "d"}, "2": {"b"}, "1,3": {"a", "c"}, " 2-4 \n": {"b", "c", "d"}, "4 1": {"a", "d"},
	} {
		got, err := SelectCandidates(cs, answer)
		if err != nil {
			t.Errorf("%q: %v", answer, err)
			continue
		}
		if diff := cmp.Diff(want, images(got)); diff != "" {
			t.Errorf("%q (-want +got):\n%s", answer, diff)
		}
	}
	for _, bad := range []string{"", "0", "5", "3-2", "x", "1-x"} {
		if _, err := SelectCandidates(cs, bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestFindCandidatesAliasDockerHubAndPin(t *testing.T) {
	items := fixtures()
	// Trivy reports Docker Hub images with the registry index.docker.io.
	items[1].Assessment.Image = vexrv1alpha1.Image{Registry: "index.docker.io", Repository: "library/api",
		Tag: "2.1", Digest: "sha256:0123456789abcdef"}

	o := suppressOpts("CVE-2026-2222") // the alias of GHSA-aaaa-bbbb-cccc
	o.Pin = PinTag
	cs, err := FindCandidates(items, o)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"docker.io/library/api:2.1"}, images(cs)); diff != "" {
		t.Errorf("images (-want +got):\n%s", diff)
	}
	p := plan(t, cs, o)
	if got := p.Statement.Vulnerability.Aliases; !cmp.Equal(got, []string{"GHSA-AAAA-BBBB-CCCC"}) {
		t.Errorf("aliases: %v", got)
	}
	if got := p.Statement.Products[0].ID; got != "pkg:oci/api?repository_url=docker.io/library/api&tag=2.1" {
		t.Errorf("product: %s", got)
	}
	if got, err := FilterCandidates(cs, []string{"api"}); err != nil || len(got) != 1 {
		t.Errorf("Docker Hub short name must match: %v %v", images(got), err)
	}

	o.Pin = PinDigest
	if cs, err = FindCandidates(items, o); err != nil {
		t.Fatal(err)
	}
	p = plan(t, cs, o)
	if got := p.Statement.Products[0].ID; got != "pkg:oci/api@sha256%3A0123456789abcdef?repository_url=docker.io/library/api" {
		t.Errorf("product: %s", got)
	}

	o.ID = "CVE-2026-1111" // web has no digest
	if _, err := FindCandidates(items, o); err == nil || !strings.Contains(err.Error(), "no image digest") {
		t.Errorf("want digest error, got %v", err)
	}
}

func TestFindCandidatesFilters(t *testing.T) {
	o := suppressOpts("CVE-2026-1111")
	o.WorkloadKind, o.WorkloadName = "Deployment", "web"
	o.Packages = []string{"openssl"}
	cs, err := FindCandidates(fixtures(), o)
	if err != nil {
		t.Fatal(err)
	}
	p := plan(t, cs, o)
	want := map[string][]string{"pkg:oci/web?repository_url=ghcr.io/acme/web": {"openssl"}}
	if diff := cmp.Diff(want, productIDs(p.Statement)); diff != "" {
		t.Errorf("products (-want +got):\n%s", diff)
	}

	o = suppressOpts("CVE-2026-1111")
	o.AnyPackage = true
	if cs, err = FindCandidates(fixtures(), o); err != nil {
		t.Fatal(err)
	}
	for _, pr := range plan(t, cs, o).Statement.Products {
		if len(pr.Subcomponents) != 0 {
			t.Errorf("--any-package must leave out subcomponents: %+v", pr)
		}
	}
}

func TestSuppressErrors(t *testing.T) {
	if _, err := FindCandidates(fixtures(), suppressOpts("CVE-2026-9999")); err == nil ||
		!strings.Contains(err.Error(), "--no-cluster --image") {
		t.Errorf("want not-found error, got %v", err)
	}
	o := suppressOpts("CVE-2026-1111")
	o.Pin = "latest"
	if _, err := FindCandidates(fixtures(), o); err == nil {
		t.Error("invalid pin must fail")
	}
	cs, _ := FindCandidates(fixtures(), suppressOpts("CVE-2026-1111"))
	o = suppressOpts("CVE-2026-1111")
	o.Justification = ""
	if _, err := PlanSuppress(cs, o); err == nil {
		t.Error("not_affected without justification or impact must fail")
	}
	if _, err := PlanSuppress(nil, suppressOpts("CVE-2026-1111")); err == nil {
		t.Error("no candidates must fail")
	}
}

func TestPlanSuppressImages(t *testing.T) {
	o := suppressOpts("CVE-2026-9999")
	o.Packages = []string{"zlib"}
	p, err := PlanSuppressImages([]string{"ghcr.io/acme/*"}, o)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string][]string{"ghcr.io/acme/*": {"zlib"}}, productIDs(p.Statement)); diff != "" {
		t.Errorf("products (-want +got):\n%s", diff)
	}
}

func TestVerifyDetectsMismatch(t *testing.T) {
	cs, err := FindCandidates(fixtures(), suppressOpts("CVE-2026-1111"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := PlanSuppress(cs, suppressOpts("CVE-2026-1111"))
	if err != nil {
		t.Fatal(err)
	}
	other := p.Statement
	other.Products = []vex.Product{{ID: "ghcr.io/acme/other"}}
	doc, err := vexdoc.NewDocument("urn:uuid:test", "test", now, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(doc); err == nil {
		t.Error("Verify must fail for a statement that does not cover the findings")
	}
}
