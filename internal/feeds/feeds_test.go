package feeds

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

const kevJSON = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "vulnerabilities": [
    {"cveID": "CVE-2026-0001", "vendorProject": "OpenSSL", "product": "OpenSSL", "vulnerabilityName": "x",
     "dateAdded": "2026-11-01", "dueDate": "2026-11-22", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "cve-2025-1234", "knownRansomwareCampaignUse": "Unknown"}
  ]
}`

func TestKEVRefreshConditional(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, kevJSON)
	}))
	defer srv.Close()

	k := NewKEV(srv.URL, srv.Client(), "test")
	changed, err := k.Refresh(context.Background())
	if err != nil || !changed {
		t.Fatalf("first refresh: changed=%v err=%v", changed, err)
	}
	e, ok := k.Lookup("cve-2026-0001")
	if !ok || !e.Ransomware || e.DueDate != "2026-11-22" {
		t.Errorf("lookup: %+v %v", e, ok)
	}
	if _, ok := k.Lookup("CVE-2025-1234"); !ok {
		t.Error("IDs must be normalized to upper case")
	}
	changed, err = k.Refresh(context.Background())
	if err != nil || changed {
		t.Errorf("second refresh should be not modified: changed=%v err=%v", changed, err)
	}
	if k.Status().Entries != 2 || k.Status().LastSuccess.IsZero() {
		t.Errorf("status: %+v", k.Status())
	}
}

func TestEPSSRefresh(t *testing.T) {
	csv := "#model_version:v2025.03.14,score_date:2026-11-27T00:00:00+0000\n" +
		"cve,epss,percentile\n" +
		"CVE-2026-0001,0.94512,0.99912\n" +
		"CVE-1999-0001,0.01,0.2\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gz := gzip.NewWriter(w)
		_, _ = io.WriteString(gz, csv)
		gz.Close()
	}))
	defer srv.Close()

	e := NewEPSS(srv.URL+"/epss.csv.gz", srv.Client(), "test")
	if _, err := e.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, ok := e.Lookup("CVE-2026-0001")
	if !ok || s.Score < 0.945 || s.Score > 0.946 || s.Percentile < 0.999 {
		t.Errorf("lookup: %+v %v", s, ok)
	}
	if _, ok := e.Lookup("GHSA-xxxx"); ok {
		t.Error("non-CVE IDs must not match")
	}
}

const cveRecord = `{
  "dataType": "CVE_RECORD", "dataVersion": "5.1",
  "cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"},
  "containers": {
    "cna": {"metrics": [{"cvssV3_1": {"vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "HIGH"}}]},
    "adp": [{
      "providerMetadata": {"shortName": "CISA-ADP"},
      "metrics": [
        {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "poc"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}},
        {"cvssV3_1": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}
      ]
    }]
  }
}`

func TestParseCVERecord(t *testing.T) {
	info, err := ParseCVERecord([]byte(cveRecord))
	if err != nil {
		t.Fatal(err)
	}
	want := CVEInfo{AttackVector: "network", Exploitation: "poc", Automatable: "yes", TechnicalImpact: "total", BaseSeverity: "CRITICAL"}
	if !reflect.DeepEqual(info, want) {
		t.Errorf("got %+v, want %+v", info, want)
	}
	rejected, _ := ParseCVERecord([]byte(`{"cveMetadata":{"state":"REJECTED"}}`))
	if !rejected.NotFound {
		t.Error("rejected CVE should be NotFound")
	}
}

func TestOSVAliases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/osv/GHSA-jfh8-c2jp-5v3q" {
			_, _ = io.WriteString(w, `{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228","PYSEC-1"]}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewCVEClient(CVEOptions{
		BaseURL: srv.URL + "/cve/", OSVBaseURL: srv.URL + "/osv/", RequestsPerSecond: 100, Concurrency: 1,
		CacheTTL: time.Hour, NegativeCacheTTL: time.Hour,
	}, srv.Client(), logr.Discard())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Start(ctx) }()

	c.Lookup("GHSA-jfh8-c2jp-5v3q")
	deadline := time.After(5 * time.Second)
	for {
		if info, ok := c.Lookup("GHSA-jfh8-c2jp-5v3q"); ok {
			if len(info.Aliases) != 1 || info.Aliases[0] != "CVE-2021-44228" {
				t.Errorf("aliases = %v", info.Aliases)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("OSV lookup did not complete")
		case <-time.After(20 * time.Millisecond):
		}
	}

	off := NewCVEClient(CVEOptions{RequestsPerSecond: 1}, nil, logr.Discard())
	if _, ok := off.Lookup("GHSA-x"); ok || off.Pending() != 0 {
		t.Error("non-CVE IDs must not be queued without an OSV URL")
	}
}

func TestCVEClientLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "CVE-2026-0001") {
			_, _ = io.WriteString(w, cveRecord)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	changed := make(chan struct{}, 10)
	c := NewCVEClient(CVEOptions{
		BaseURL: srv.URL + "/api/cve/", RequestsPerSecond: 100, Concurrency: 2,
		CacheTTL: time.Hour, NegativeCacheTTL: time.Hour, CacheFile: t.TempDir() + "/cache.json",
	}, srv.Client(), logr.Discard())
	c.OnChange = func() { changed <- struct{}{} }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Start(ctx); close(done) }()

	if _, ok := c.Lookup("CVE-2026-0001"); ok {
		t.Fatal("first lookup must miss")
	}
	c.Lookup("CVE-2026-9999")
	c.Lookup("GHSA-abcd") // ignored

	deadline := time.After(5 * time.Second)
	for {
		info, ok1 := c.Lookup("CVE-2026-0001")
		missing, ok2 := c.Lookup("CVE-2026-9999")
		if ok1 && ok2 {
			if info.AttackVector != "network" || !missing.NotFound {
				t.Errorf("unexpected info %+v / %+v", info, missing)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("lookups did not complete")
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	<-done

	// The cache is persisted on shutdown and loaded on start.
	c2 := NewCVEClient(CVEOptions{CacheFile: c.opts.CacheFile, CacheTTL: time.Hour, NegativeCacheTTL: time.Hour, RequestsPerSecond: 1}, nil, logr.Discard())
	c2.loadCache()
	if info, ok := c2.Lookup("CVE-2026-0001"); !ok || info.AttackVector != "network" {
		t.Errorf("cache not persisted: %+v %v", info, ok)
	}
}
