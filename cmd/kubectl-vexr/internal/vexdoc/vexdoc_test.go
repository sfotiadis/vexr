package vexdoc

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sfotiadis/vexr/internal/vex"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func statement(id, status string, products ...string) vex.Statement {
	st := vex.Statement{Vulnerability: vex.Vulnerability{Name: id}, Status: status, Timestamp: &now}
	if status == vex.StatusNotAffected {
		st.Justification = "vulnerable_code_not_in_execute_path"
	}
	for _, p := range products {
		st.Products = append(st.Products, vex.Product{ID: p, Subcomponents: []vex.Component{{ID: "openssl"}}})
	}
	return st
}

func TestNewDocumentRoundTrip(t *testing.T) {
	st := statement("CVE-2026-1111", vex.StatusNotAffected, "pkg:oci/web?repository_url=ghcr.io/acme/web")
	st.ImpactStatement = "TLS is terminated by the proxy & <never> by the app"
	data, err := NewDocument("urn:uuid:1", "Platform <p@example.com>", now, st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "& <never>") {
		t.Errorf("HTML characters must not be escaped:\n%s", data)
	}
	if !strings.HasPrefix(string(data), "{\n  \"@context\": \""+Context+"\",\n  \"@id\"") {
		t.Errorf("unexpected field order:\n%s", data)
	}

	doc, err := vex.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	s := vex.NewStore()
	s.Replace(map[string][]*vex.Document{"new": {doc}})
	d, ok := s.Match(vex.Target{Vulnerability: "CVE-2026-1111", Image: "ghcr.io/acme/web", Tag: "1.0", Package: "openssl"})
	if !ok || !d.Suppresses() {
		t.Errorf("written document does not suppress: %+v %v", d, ok)
	}
	if _, ok := s.Match(vex.Target{Vulnerability: "CVE-2026-1111", Image: "ghcr.io/acme/web", Package: "zlib"}); ok {
		t.Error("statement must be limited to its subcomponents")
	}
}

func TestValidateStatement(t *testing.T) {
	for name, st := range map[string]vex.Statement{
		"no justification": {Vulnerability: vex.Vulnerability{Name: "CVE-1"}, Status: vex.StatusNotAffected, Products: []vex.Product{{ID: "*"}}},
		"bad justification": {Vulnerability: vex.Vulnerability{Name: "CVE-1"}, Status: vex.StatusNotAffected,
			Justification: "because", Products: []vex.Product{{ID: "*"}}},
		"bad status":  {Vulnerability: vex.Vulnerability{Name: "CVE-1"}, Status: "ignored", Products: []vex.Product{{ID: "*"}}},
		"no products": {Vulnerability: vex.Vulnerability{Name: "CVE-1"}, Status: vex.StatusFixed},
		"no id":       {Status: vex.StatusFixed, Products: []vex.Product{{ID: "*"}}},
	} {
		if err := ValidateStatement(st); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	impactOnly := vex.Statement{Vulnerability: vex.Vulnerability{Name: "CVE-1"}, Status: vex.StatusNotAffected,
		ImpactStatement: "not reachable", Products: []vex.Product{{ID: "*"}}}
	if err := ValidateStatement(impactOnly); err != nil {
		t.Errorf("an impact statement alone is enough: %v", err)
	}
}

// AddStatement must keep what it does not know: field order, unknown fields and the
// statements of other tools, so that a document in a repository only changes where needed.
func TestAddStatement(t *testing.T) {
	existing := `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/1",
  "author": "Security",
  "role": "vex.Document Creator",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 4,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-1111"},
      "products": [{"@id": "ghcr.io/acme/web"}],
      "status": "under_investigation",
      "status_notes": "kept as is"
    },
    {
      "vulnerability": {"name": "CVE-2026-2222"},
      "products": [{"@id": "ghcr.io/acme/api"}],
      "status": "affected",
      "action_statement": "update to 2.0"
    }
  ]
}`
	later := now.Add(time.Hour)

	// A different vulnerability is appended.
	out, replaced, err := AddStatement([]byte(existing), later, statement("CVE-2026-3333", vex.StatusFixed, "ghcr.io/acme/web"))
	if err != nil || replaced {
		t.Fatalf("replaced=%v err=%v", replaced, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != 5.0 || doc["last_updated"] != "2026-12-08T13:00:00Z" ||
		doc["timestamp"] != "2026-01-01T00:00:00Z" || doc["role"] != "vex.Document Creator" {
		t.Errorf("document fields wrong: %v", doc)
	}
	if n := len(doc["statements"].([]any)); n != 3 {
		t.Errorf("want 3 statements, got %d", n)
	}
	for _, want := range []string{`"status_notes": "kept as is"`, `"action_statement": "update to 2.0"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("unknown field lost: %s\n%s", want, out)
		}
	}
	order := []string{`"@context"`, `"@id"`, `"author"`, `"role"`, `"timestamp"`, `"version"`, `"statements"`, `"last_updated"`}
	pos := -1
	for _, k := range order {
		i := strings.Index(string(out), k)
		if i < pos {
			t.Errorf("field order changed at %s:\n%s", k, out)
		}
		pos = i
	}

	// The same vulnerability and products: the statement is replaced, the newest wins.
	out, replaced, err = AddStatement(out, later, statement("cve-2026-1111", vex.StatusNotAffected, "ghcr.io/acme/web"))
	if err != nil || !replaced {
		t.Fatalf("replaced=%v err=%v", replaced, err)
	}
	parsed, err := vex.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Statements) != 3 || parsed.Statements[0].Status != vex.StatusNotAffected {
		t.Errorf("statement not replaced in place: %+v", parsed.Statements)
	}

	// Writing the result again changes nothing but version and last_updated.
	again, _, err := AddStatement(out, later, statement("cve-2026-1111", vex.StatusNotAffected, "ghcr.io/acme/web"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Replace(string(again), `"version": 7`, `"version": 6`, 1) != string(out) {
		t.Errorf("rewrite is not stable:\n%s\nvs\n%s", again, out)
	}
}

func TestAddStatementRejectsInvalid(t *testing.T) {
	if _, _, err := AddStatement([]byte(`{"statements": []}`), now, statement("CVE-1", vex.StatusFixed, "*")); err == nil {
		t.Error("a document without statements is not OpenVEX")
	}
	if _, _, err := AddStatement([]byte(`[1]`), now, statement("CVE-1", vex.StatusFixed, "*")); err == nil {
		t.Error("expected an error for a non-object")
	}
}
