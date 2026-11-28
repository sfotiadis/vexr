package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
)

// CVEInfo holds the enrichment extracted from a CVE record (CVE JSON 5 format),
// including the CISA ADP "Vulnrichment" container.
type CVEInfo struct {
	// AttackVector is network, adjacent, local, physical or "" if unknown.
	AttackVector string `json:"av,omitempty"`
	// Exploitation is the CISA SSVC decision point: none, poc, active or "".
	Exploitation string `json:"ex,omitempty"`
	// Automatable is the CISA SSVC decision point: yes, no or "".
	Automatable string `json:"au,omitempty"`
	// TechnicalImpact is the CISA SSVC decision point: total, partial or "".
	TechnicalImpact string `json:"ti,omitempty"`
	// BaseSeverity is the highest CVSS base severity in the record.
	BaseSeverity string `json:"sev,omitempty"`
	// Aliases are the CVE IDs of a non-CVE vulnerability ID (from OSV).
	Aliases []string `json:"al,omitempty"`
	// NotFound is true if the record does not exist (e.g. reserved or rejected).
	NotFound  bool      `json:"nf,omitempty"`
	FetchedAt time.Time `json:"at"`
}

// CVEOptions configures the CVE client.
type CVEOptions struct {
	BaseURL           string
	RequestsPerSecond float64
	Concurrency       int
	CacheTTL          time.Duration
	NegativeCacheTTL  time.Duration
	CacheFile         string
	UserAgent         string
	// OSVBaseURL resolves non-CVE IDs to CVE aliases; empty disables it.
	OSVBaseURL string
}

// CVEClient looks up CVE records lazily: Lookup returns cached data immediately and
// queues missing or expired IDs for background fetching. OnChange is called (throttled
// by the caller) when new data arrives.
type CVEClient struct {
	statusTracker
	opts     CVEOptions
	client   *http.Client
	limiter  *rate.Limiter
	log      logr.Logger
	OnChange func()

	mu      sync.Mutex
	cache   map[string]CVEInfo
	pending map[string]struct{}
	queue   []string
	dirty   bool
	wake    chan struct{}
}

// NewCVEClient creates a CVE client.
func NewCVEClient(opts CVEOptions, client *http.Client, log logr.Logger) *CVEClient {
	c := &CVEClient{
		opts:    opts,
		client:  client,
		limiter: rate.NewLimiter(rate.Limit(opts.RequestsPerSecond), max(1, int(opts.RequestsPerSecond))),
		log:     log,
		cache:   map[string]CVEInfo{},
		pending: map[string]struct{}{},
		wake:    make(chan struct{}, 1),
	}
	c.status.Name = "cve"
	return c
}

// Lookup returns cached information for a CVE. Missing or expired entries are queued.
func (c *CVEClient) Lookup(id string) (CVEInfo, bool) {
	id = NormalizeID(id)
	if id == "" || (!strings.HasPrefix(id, "CVE-") && c.opts.OSVBaseURL == "") {
		return CVEInfo{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	info, ok := c.cache[id]
	if !ok || c.expired(info) {
		if _, queued := c.pending[id]; !queued {
			c.pending[id] = struct{}{}
			c.queue = append(c.queue, id)
			select {
			case c.wake <- struct{}{}:
			default:
			}
		}
	}
	return info, ok
}

// Set stores information for a CVE (tests).
func (c *CVEClient) Set(id string, info CVEInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info.FetchedAt = time.Now()
	c.cache[NormalizeID(id)] = info
}

// Pending returns the number of queued lookups.
func (c *CVEClient) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.queue)
}

func (c *CVEClient) expired(info CVEInfo) bool {
	ttl := c.opts.CacheTTL
	if info.NotFound {
		ttl = c.opts.NegativeCacheTTL
	}
	return time.Since(info.FetchedAt) > ttl
}

// Start runs the fetch workers. It implements manager.Runnable.
func (c *CVEClient) Start(ctx context.Context) error {
	c.loadCache()
	var wg sync.WaitGroup
	for range c.opts.Concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.worker(ctx)
		}()
	}
	if c.opts.CacheFile != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					c.saveCache()
					return
				case <-t.C:
					c.saveCache()
				}
			}
		}()
	}
	// Notify about new data at most every 30s while lookups are in progress.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.mu.Lock()
				changed := c.dirty
				c.dirty = false
				c.mu.Unlock()
				if changed && c.OnChange != nil {
					c.OnChange()
				}
			}
		}
	}()
	wg.Wait()
	return nil
}

func (c *CVEClient) next() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) == 0 {
		return "", false
	}
	id := c.queue[0]
	c.queue = c.queue[1:]
	return id, true
}

func (c *CVEClient) worker(ctx context.Context) {
	for {
		id, ok := c.next()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-c.wake:
				continue
			case <-time.After(5 * time.Second):
				continue
			}
		}
		if err := c.limiter.Wait(ctx); err != nil {
			return
		}
		info, err := c.fetch(ctx, id)
		c.mu.Lock()
		delete(c.pending, id)
		if err == nil {
			c.cache[id] = info
			c.dirty = true
			entries := len(c.cache)
			c.mu.Unlock()
			c.record(entries, nil)
			continue
		}
		c.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		c.record(-1, err)
		c.log.V(1).Info("CVE lookup failed", "cve", id, "error", err.Error())
		var re retryAfterError
		if errors.As(err, &re) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(re.d):
			}
		}
	}
}

type retryAfterError struct{ d time.Duration }

func (e retryAfterError) Error() string { return fmt.Sprintf("rate limited, retry after %s", e.d) }

func (c *CVEClient) fetch(ctx context.Context, id string) (CVEInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	url, parse := c.opts.BaseURL+id, ParseCVERecord
	if !strings.HasPrefix(id, "CVE-") {
		url, parse = c.opts.OSVBaseURL+id, ParseOSVRecord
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return CVEInfo{}, err
	}
	req.Header.Set("User-Agent", c.opts.UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return CVEInfo{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return CVEInfo{NotFound: true, FetchedAt: time.Now()}, nil
	case http.StatusTooManyRequests:
		return CVEInfo{}, retryAfterError{d: time.Minute}
	default:
		return CVEInfo{}, fmt.Errorf("unexpected status %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return CVEInfo{}, err
	}
	info, err := parse(data)
	if err != nil {
		return CVEInfo{}, err
	}
	info.FetchedAt = time.Now()
	return info, nil
}

// NormalizeID upper-cases CVE IDs. Other IDs are case-sensitive in OSV (GHSA-jfh8-c2jp-5v3q)
// and are only trimmed.
func NormalizeID(id string) string {
	id = strings.TrimSpace(id)
	if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
		return strings.ToUpper(id)
	}
	return id
}

// ParseOSVRecord extracts the CVE aliases of an OSV vulnerability record.
func ParseOSVRecord(data []byte) (CVEInfo, error) {
	var rec struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return CVEInfo{}, fmt.Errorf("decoding OSV record: %w", err)
	}
	var info CVEInfo
	for _, a := range rec.Aliases {
		if a = strings.ToUpper(strings.TrimSpace(a)); strings.HasPrefix(a, "CVE-") {
			info.Aliases = append(info.Aliases, a)
		}
	}
	return info, nil
}

// cvssMetric is a CVSS metric object of the CVE JSON 5 format.
type cvssMetric struct {
	VectorString string `json:"vectorString"`
	BaseSeverity string `json:"baseSeverity"`
}

type cveMetric struct {
	CVSSV40 *cvssMetric `json:"cvssV4_0"`
	CVSSV31 *cvssMetric `json:"cvssV3_1"`
	CVSSV30 *cvssMetric `json:"cvssV3_0"`
	Other   *struct {
		Type    string `json:"type"`
		Content struct {
			Options []map[string]string `json:"options"`
		} `json:"content"`
	} `json:"other"`
}

type cveContainer struct {
	ProviderMetadata struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Metrics []cveMetric `json:"metrics"`
}

// ParseCVERecord extracts attack vector, severity and CISA SSVC decision points from a
// CVE JSON 5 record. If several CVSS vectors exist, the most severe attack vector wins.
func ParseCVERecord(data []byte) (CVEInfo, error) {
	var rec struct {
		CVEMetadata struct {
			State string `json:"state"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA cveContainer   `json:"cna"`
			ADP []cveContainer `json:"adp"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return CVEInfo{}, fmt.Errorf("decoding CVE record: %w", err)
	}
	var info CVEInfo
	if strings.EqualFold(rec.CVEMetadata.State, "REJECTED") {
		info.NotFound = true
		return info, nil
	}
	containers := append([]cveContainer{rec.Containers.CNA}, rec.Containers.ADP...)
	for _, ct := range containers {
		for _, m := range ct.Metrics {
			for _, cv := range []*cvssMetric{m.CVSSV40, m.CVSSV31, m.CVSSV30} {
				if cv == nil {
					continue
				}
				if av := attackVector(cv.VectorString); avRank(av) > avRank(info.AttackVector) {
					info.AttackVector = av
				}
				if sev := strings.ToUpper(cv.BaseSeverity); sevRank(sev) > sevRank(info.BaseSeverity) {
					info.BaseSeverity = sev
				}
			}
			if m.Other != nil && strings.EqualFold(m.Other.Type, "ssvc") {
				for _, opt := range m.Other.Content.Options {
					for k, v := range opt {
						v = strings.ToLower(strings.TrimSpace(v))
						switch strings.ToLower(k) {
						case "exploitation":
							info.Exploitation = v
						case "automatable":
							info.Automatable = v
						case "technical impact":
							info.TechnicalImpact = v
						}
					}
				}
			}
		}
	}
	return info, nil
}

func attackVector(vector string) string {
	for _, part := range strings.Split(vector, "/") {
		switch part {
		case "AV:N":
			return "network"
		case "AV:A":
			return "adjacent"
		case "AV:L":
			return "local"
		case "AV:P":
			return "physical"
		}
	}
	return ""
}

func avRank(av string) int {
	switch av {
	case "network":
		return 4
	case "adjacent":
		return 3
	case "local":
		return 2
	case "physical":
		return 1
	}
	return 0
}

func sevRank(s string) int {
	switch s {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

func (c *CVEClient) loadCache() {
	if c.opts.CacheFile == "" {
		return
	}
	data, err := os.ReadFile(c.opts.CacheFile)
	if err != nil {
		if !os.IsNotExist(err) {
			c.log.Error(err, "reading CVE cache file")
		}
		return
	}
	var cache map[string]CVEInfo
	if err := json.Unmarshal(data, &cache); err != nil {
		c.log.Error(err, "parsing CVE cache file, starting empty")
		return
	}
	c.mu.Lock()
	for k, v := range cache {
		if _, ok := c.cache[k]; !ok {
			c.cache[k] = v
		}
	}
	n := len(c.cache)
	c.dirty = true
	c.mu.Unlock()
	c.record(n, nil)
	c.log.Info("loaded CVE cache", "entries", n)
}

func (c *CVEClient) saveCache() {
	c.mu.Lock()
	data, err := json.Marshal(c.cache)
	c.mu.Unlock()
	if err != nil {
		c.log.Error(err, "encoding CVE cache")
		return
	}
	tmp := c.opts.CacheFile + ".tmp"
	if err := os.MkdirAll(filepath.Dir(c.opts.CacheFile), 0o750); err != nil {
		c.log.Error(err, "creating CVE cache directory")
		return
	}
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		c.log.Error(err, "writing CVE cache")
		return
	}
	if err := os.Rename(tmp, c.opts.CacheFile); err != nil {
		c.log.Error(err, "renaming CVE cache")
	}
}
