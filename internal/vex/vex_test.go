package vex

import (
	"testing"
)

const docV2 = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/postgres",
  "author": "platform team",
  "timestamp": "2026-11-01T10:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-76642"},
      "products": [{
        "@id": "pkg:oci/postgresql?repository_url=ghcr.io/cloudnative-pg/postgresql",
        "subcomponents": [{"@id": "pkg:deb/debian/bsdutils"}]
      }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path"
    },
    {
      "vulnerability": {"name": "CVE-2026-1111"},
      "products": [{"@id": "ghcr.io/cloudnative-pg/*"}],
      "status": "not_affected",
      "justification": "component_not_present"
    },
    {
      "vulnerability": {"name": "CVE-2026-1111"},
      "products": [{"@id": "ghcr.io/cloudnative-pg/postgresql:17.12-standard-trixie"}],
      "status": "affected",
      "timestamp": "2026-11-20T10:00:00Z"
    }
  ]
}`

const docV1 = `{
  "@id": "legacy",
  "timestamp": "2026-10-01T10:00:00Z",
  "statements": [
    {"vulnerability": "CVE-2026-2222", "products": ["nginx"], "status": "fixed"}
  ]
}`

func TestMatch(t *testing.T) {
	d2, err := Parse([]byte(docV2))
	if err != nil {
		t.Fatal(err)
	}
	d1, err := Parse([]byte(docV1))
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.Replace(map[string][]*Document{"cm/a": {d2}, "file/b": {d1}})

	pg := Target{
		Image: "ghcr.io/cloudnative-pg/postgresql", Tag: "17.12-standard-trixie", Digest: "sha256:14f7",
		Package: "bsdutils", PURL: "pkg:deb/debian/bsdutils@2.41.5-0%2Bdeb13u1?arch=amd64&distro=debian-13.8&epoch=1",
	}

	tests := []struct {
		name       string
		target     Target
		wantFound  bool
		wantStatus string
	}{
		{"purl product + subcomponent", with(pg, "CVE-2026-76642", ""), true, StatusNotAffected},
		{"other package not matched", with(pg, "CVE-2026-76642", "util-linux"), false, ""},
		{"latest statement wins", with(pg, "CVE-2026-1111", ""), true, StatusAffected},
		{"wildcard for other tag", withTag(with(pg, "CVE-2026-1111", ""), "16"), true, StatusNotAffected},
		{"docker hub short name v0.0.1", Target{Vulnerability: "cve-2026-2222", Image: "docker.io/library/nginx", Package: "x"}, true, StatusFixed},
		{"unknown cve", with(pg, "CVE-2000-0001", ""), false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, found := s.Match(tt.target)
			if found != tt.wantFound || d.Status != tt.wantStatus {
				t.Errorf("got found=%v status=%q, want %v %q", found, d.Status, tt.wantFound, tt.wantStatus)
			}
		})
	}
}

func with(t Target, cve, pkg string) Target {
	t.Vulnerability = cve
	if pkg != "" {
		t.Package, t.PURL = pkg, "pkg:deb/debian/"+pkg+"@1"
	}
	return t
}

func withTag(t Target, tag string) Target { t.Tag = tag; return t }

func TestNormalizeImage(t *testing.T) {
	for in, want := range map[string]string{
		"nginx":                     "docker.io/library/nginx",
		"bitnami/redis":             "docker.io/bitnami/redis",
		"docker.io/nginx":           "docker.io/library/nginx",
		"index.docker.io/foo/bar":   "docker.io/foo/bar",
		"ghcr.io/Org/App":           "ghcr.io/org/app",
		"localhost:5000/app":        "localhost:5000/app",
		"registry.example.com/team": "registry.example.com/team",
	} {
		if got := normalizeImage(in); got != want {
			t.Errorf("normalizeImage(%q) = %q, want %q", in, got, want)
		}
	}
}
