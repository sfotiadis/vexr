package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sfotiadis/vexr/internal/vex"
)

func TestIsImageRef(t *testing.T) {
	for arg, want := range map[string]bool{
		"ghcr.io/cloudnative-pg/postgresql:15.2":    true,
		"nginx:1.27":                                true,
		"nginxinc/nginx-unprivileged:1.31.7-alpine": true,
		"docker.io/nginxinc/nginx-unprivileged":     true,
		"repo@sha256:b5047b9b7684":                  true,
		"localhost/app":                             true,
		"pkg:oci/app?repository_url=ghcr.io/x/app":  true,
		"deploy/web":                                false,
		"Cluster/cnpg-cluster":                      false,
		"CVE-2026-1111":                             false,
		"GHSA-aaaa-bbbb-cccc":                       false,
	} {
		if got := IsImageRef(arg); got != want {
			t.Errorf("%s: got %v", arg, got)
		}
	}
}

func TestExplainImage(t *testing.T) {
	var buf bytes.Buffer
	found, err := ExplainImage(&buf, triageFixtures(), "nginxinc/nginx-unprivileged:1.31.7-alpine", ExplainOptions{MinPriority: "P3"}, Style{})
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	out := buf.String()
	for _, want := range []string{
		"docker.io/nginxinc/nginx-unprivileged:1.31.7-alpine",
		"2 workloads, 3 containers",
		"loki/Deployment/loki-gateway", "web/Deployment/frontend",
		"builds      2 running",
		"Fixed version exists (1)", "CVE-2026-125350",
		"No fix yet (1)", "CVE-2026-111497", "libcurl +1",
		"kubectl vexr suppress nginxinc/nginx-unprivileged:1.31.7-alpine",
		"trivy image docker.io/nginxinc/nginx-unprivileged:<newer tag>",
		"1 finding suppressed",
		"end of life ! alpine 3.20: no more security updates",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q missing:\n%s", want, out)
		}
	}
	if strings.Index(out, "Fixed version exists") > strings.Index(out, "No fix yet") {
		t.Error("fixed findings come first")
	}

	buf.Reset()
	found, _ = ExplainImage(&buf, triageFixtures(), "nginx:1.27", ExplainOptions{Where: "in all namespaces"}, Style{})
	if found || !strings.Contains(buf.String(), "No container runs nginx:1.27") || !strings.Contains(buf.String(), "--by-image") {
		t.Errorf("unknown image:\n%s", buf.String())
	}
}

func TestImagePicksAndPlan(t *testing.T) {
	items := triageFixtures()
	ref := "nginxinc/nginx-unprivileged:1.31.7-alpine"
	all, suppressed, eol, found := ImagePicks(items, ref)
	if !found || len(all) != 2 || suppressed != 1 || eol != 1 {
		t.Fatalf("picks=%v suppressed=%d eol=%d", all, suppressed, eol)
	}
	picks, fixed := WithoutFixed(all)
	if len(picks) != 1 || picks[0].ID != "CVE-2026-111497" || fixed != 1 {
		t.Fatalf("without fixed: %v fixed=%d", picks, fixed)
	}

	// No fix: pinned to the tag, so it covers both builds and both namespaces.
	o := SuppressOptions{Status: vex.StatusNotAffected, Justification: "component_not_present", Pin: PinTag, Now: now}
	p, err := PlanImagePick(items, ref, picks[0], o)
	if err != nil {
		t.Fatal(err)
	}
	if got := RunsIn(items, p.Statement); len(got) != 2 {
		t.Errorf("runs in: %v", got)
	}

	// A shortened digest limits the image to that build.
	short := "nginxinc/nginx-unprivileged@sha256:b5047b9b7684"
	if picks, _, _, found := ImagePicks(items, short); !found || len(picks) != 2 {
		t.Errorf("short digest: %v", picks)
	}
}
