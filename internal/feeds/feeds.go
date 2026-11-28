// Package feeds fetches and caches external vulnerability intelligence:
// CISA KEV, FIRST EPSS and per-CVE records from CVE.org (CVSS vectors, CISA SSVC).
package feeds

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
)

// Status describes the health of a feed.
type Status struct {
	Name        string
	LastSuccess time.Time
	LastError   error
	Entries     int
	Errors      uint64
}

// Feed is a periodically refreshed bulk data source.
type Feed interface {
	Name() string
	// Refresh fetches the feed and reports whether the data changed.
	Refresh(ctx context.Context) (changed bool, err error)
	Status() Status
}

// statusTracker implements the bookkeeping shared by all feeds.
type statusTracker struct {
	mu     sync.RWMutex
	status Status
}

func (s *statusTracker) record(entries int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status.LastError = err
	if err != nil {
		s.status.Errors++
		return
	}
	s.status.LastSuccess = time.Now()
	if entries >= 0 {
		s.status.Entries = entries
	}
}

func (s *statusTracker) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// httpGetter performs conditional GET requests (ETag / Last-Modified).
type httpGetter struct {
	client    *http.Client
	userAgent string
	etag      string
	lastMod   string
}

// get returns the body and headers, or notModified=true. The caller must close the body.
func (g *httpGetter) get(ctx context.Context, url string) (body io.ReadCloser, hdr http.Header, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, false, err
	}
	req.Header.Set("User-Agent", g.userAgent)
	if g.etag != "" {
		req.Header.Set("If-None-Match", g.etag)
	}
	if g.lastMod != "" {
		req.Header.Set("If-Modified-Since", g.lastMod)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, nil, false, err
	}
	switch {
	case resp.StatusCode == http.StatusNotModified:
		_ = resp.Body.Close()
		return nil, nil, true, nil
	case resp.StatusCode != http.StatusOK:
		_ = resp.Body.Close()
		return nil, nil, false, fmt.Errorf("GET %s: unexpected status %s", url, resp.Status)
	}
	return resp.Body, resp.Header, false, nil
}

// commit remembers the validators of a successfully processed response.
func (g *httpGetter) commit(h http.Header) {
	g.etag, g.lastMod = h.Get("ETag"), h.Get("Last-Modified")
}

// Runner refreshes feeds periodically. It implements manager.Runnable.
type Runner struct {
	Feeds     []Feed
	Intervals map[string]time.Duration
	OnChange  func()
	Log       logr.Logger
}

// Start runs one goroutine per feed until ctx is canceled.
func (r *Runner) Start(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, f := range r.Feeds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.loop(ctx, f, r.Intervals[f.Name()])
		}()
	}
	wg.Wait()
	return nil
}

func (r *Runner) loop(ctx context.Context, f Feed, interval time.Duration) {
	log := r.Log.WithValues("feed", f.Name())
	retry := 30 * time.Second
	for {
		next := interval
		changed, err := f.Refresh(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Error(err, "refreshing feed failed", "retryIn", retry)
			next = retry
			retry = min(retry*2, interval, 30*time.Minute)
		default:
			retry = 30 * time.Second
			log.V(1).Info("feed refreshed", "changed", changed, "entries", f.Status().Entries)
			if changed && r.OnChange != nil {
				r.OnChange()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}

// cveKey packs a CVE ID (CVE-YYYY-NNNN…) into a compact map key.
func cveKey(id string) (uint64, bool) {
	if len(id) < 9 || !strings.EqualFold(id[:4], "CVE-") {
		return 0, false
	}
	rest := id[4:]
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return 0, false
	}
	year, err1 := strconv.ParseUint(rest[:i], 10, 32)
	num, err2 := strconv.ParseUint(rest[i+1:], 10, 32)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return year<<32 | num, true
}
