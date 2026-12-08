package config

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

func TestDefaultsValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}

// The documented example must stay valid and identical to the defaults.
func TestExampleMatchesDefaults(t *testing.T) {
	data, err := os.ReadFile("../../docs/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(Default(), cfg, cmpopts.EquateEmpty(), cmpopts.IgnoreUnexported(Exception{})); diff != "" {
		t.Errorf("docs/config.example.yaml differs from the defaults (-default +example):\n%s", diff)
	}
}

func TestParseOverrides(t *testing.T) {
	cfg, err := Parse([]byte(`
exposure:
  gateways:
    private: [infra/internal]
scoring:
  rules:
    - name: only
      priority: P2
      when: {exploitation: [active]}
exceptions:
  - cve: CVE-2026-1
    action: suppress
    reason: test
    until: "2026-12-31"
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Exposure.Gateways.Mode != "auto" || cfg.Exposure.Gateways.Private[0] != "infra/internal" {
		t.Errorf("gateways: %+v", cfg.Exposure.Gateways)
	}
	if len(cfg.Scoring.Rules) != 1 {
		t.Errorf("rules should be replaced: %d", len(cfg.Scoring.Rules))
	}
	if want := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC); !cfg.Exceptions[0].Expiry().Equal(want) {
		t.Errorf("expiry = %v, want %v", cfg.Exceptions[0].Expiry(), want)
	}
}

// A rule in the file must not inherit conditions from the default rule at the same index, and
// parsing must not modify the defaults.
func TestParseRulesReplaceDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`
scoring:
  rules:
    - name: only-kev
      priority: P1
      when: {kev: true}
    - name: second
      priority: P2
      when: {severity: [CRITICAL]}
`))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Scoring.Rules
	if len(r) != 2 || r[0].When.Exposure != nil || r[0].When.AttackVector != nil || r[0].When.Exploitation != nil || r[1].When.MinEPSS != nil {
		t.Errorf("rules inherited default conditions: %+v", r)
	}
	if diff := cmp.Diff(DefaultRules(), Default().Scoring.Rules); diff != "" {
		t.Errorf("defaults changed after parsing: %s", diff)
	}
	if got := Default().Scoring.Rules[0].When.Exposure; len(got) != 2 || got[0] != ExposureInternetObserved {
		t.Errorf("default rule exposure was modified: %v", got)
	}
}

func TestParseErrors(t *testing.T) {
	for name, in := range map[string]string{
		"unknown field":      "foo: bar",
		"bad priority":       "scoring: {defaultPriority: P9}",
		"bad rule value":     "scoring: {rules: [{name: x, priority: P1, when: {exposure: [public]}}]}",
		"duplicate rule":     "scoring: {rules: [{name: x, priority: P1}, {name: x, priority: P2}]}",
		"bad rule kind":      "scoring: {rules: [{name: x, priority: P1, when: {kind: [eol]}}]}",
		"exception action":   "exceptions: [{cve: CVE-1, action: ignore, reason: r}]",
		"exception reason":   "exceptions: [{cve: CVE-1, action: suppress}]",
		"exception date":     "exceptions: [{cve: CVE-1, action: suppress, reason: r, until: tomorrow}]",
		"bad nodePort":       "exposure: {nodePort: maybe}",
		"bad cidr":           "exposure: {privateCIDRs: [10.0.0.0/33]}",
		"hubble w/o address": "hubble: {enabled: true, address: \"\"}",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected error", name)
		} else if strings.TrimSpace(err.Error()) == "" {
			t.Errorf("%s: empty error", name)
		}
	}
}

func TestShift(t *testing.T) {
	if P2.Shift(-1) != P1 || P1.Shift(-1) != P1 || P3.Shift(1) != P4 || P4.Shift(2) != P4 {
		t.Error("Shift is wrong")
	}
}
