//go:build live

// Live tests against the real feed endpoints: go test -tags live ./internal/feeds/
package feeds

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/sfotiadis/vexr/internal/config"
)

func TestLiveFeeds(t *testing.T) {
	cfg := config.Default().Feeds
	client := &http.Client{Timeout: 2 * time.Minute}
	ctx := context.Background()

	kev := NewKEV(cfg.KEV.URL, client, cfg.UserAgent)
	if _, err := kev.Refresh(ctx); err != nil {
		t.Fatalf("KEV: %v", err)
	}
	t.Logf("KEV entries: %d", kev.Status().Entries)
	if _, ok := kev.Lookup("CVE-2021-44228"); !ok {
		t.Error("KEV should contain Log4Shell")
	}

	epss := NewEPSS(cfg.EPSS.URL, client, cfg.UserAgent)
	if _, err := epss.Refresh(ctx); err != nil {
		t.Fatalf("EPSS: %v", err)
	}
	s, ok := epss.Lookup("CVE-2021-44228")
	t.Logf("EPSS entries: %d, Log4Shell: %+v", epss.Status().Entries, s)
	if !ok || s.Score < 0.5 {
		t.Error("unexpected EPSS score for Log4Shell")
	}

	cve := NewCVEClient(CVEOptions{BaseURL: cfg.CVE.BaseURL, OSVBaseURL: cfg.CVE.OSVBaseURL, UserAgent: cfg.UserAgent, RequestsPerSecond: 1}, client, logr.Discard())
	osv, err := cve.fetch(ctx, "GHSA-jfh8-c2jp-5v3q")
	if err != nil || len(osv.Aliases) == 0 || osv.Aliases[0] != "CVE-2021-44228" {
		t.Errorf("OSV GHSA-jfh8-c2jp-5v3q: %+v %v", osv, err)
	}
	t.Logf("GHSA-jfh8-c2jp-5v3q aliases: %v", osv.Aliases)
	for _, id := range []string{"CVE-2021-44228", "CVE-2024-3094"} {
		info, err := cve.fetch(ctx, id)
		if err != nil {
			t.Fatalf("CVE %s: %v", id, err)
		}
		t.Logf("%s: %+v", id, info)
		if info.AttackVector != "network" {
			t.Errorf("%s: attack vector = %q, want network", id, info.AttackVector)
		}
	}
}
