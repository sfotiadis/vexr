package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// EPSSScore is the FIRST Exploit Prediction Scoring System score of a CVE.
type EPSSScore struct {
	// Probability of exploitation activity in the next 30 days (0-1).
	Score float64
	// Percentile relative to all scored CVEs (0-1).
	Percentile float64
}

type epssValue struct{ score, pct float32 }

// EPSS holds the EPSS scores of all CVEs.
type EPSS struct {
	statusTracker
	url    string
	getter httpGetter

	mu        sync.RWMutex
	scores    map[uint64]epssValue
	scoreDate string
}

// NewEPSS creates the EPSS feed.
func NewEPSS(url string, client *http.Client, userAgent string) *EPSS {
	e := &EPSS{url: url, getter: httpGetter{client: client, userAgent: userAgent}, scores: map[uint64]epssValue{}}
	e.status.Name = e.Name()
	return e
}

// Name implements Feed.
func (e *EPSS) Name() string { return "epss" }

// Lookup returns the EPSS score of a CVE.
func (e *EPSS) Lookup(cve string) (EPSSScore, bool) {
	k, ok := cveKey(cve)
	if !ok {
		return EPSSScore{}, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	v, ok := e.scores[k]
	return EPSSScore{Score: float64(v.score), Percentile: float64(v.pct)}, ok
}

// Set sets a single score and marks the feed as loaded (tests).
func (e *EPSS) Set(cve string, s EPSSScore) {
	if k, ok := cveKey(cve); ok {
		e.mu.Lock()
		e.scores[k] = epssValue{float32(s.Score), float32(s.Percentile)}
		n := len(e.scores)
		e.mu.Unlock()
		e.record(n, nil)
	}
}

// Refresh implements Feed.
func (e *EPSS) Refresh(ctx context.Context) (bool, error) {
	body, hdr, notModified, err := e.getter.get(ctx, e.url)
	if err != nil {
		e.record(-1, err)
		return false, err
	}
	if notModified {
		e.record(-1, nil)
		return false, nil
	}
	defer body.Close()

	var r io.Reader = body
	if strings.HasSuffix(e.url, ".gz") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			e.record(-1, err)
			return false, fmt.Errorf("opening EPSS gzip: %w", err)
		}
		defer gz.Close()
		r = gz
	}
	scores, date, err := parseEPSS(r)
	if err != nil {
		e.record(-1, err)
		return false, err
	}
	e.mu.Lock()
	changed := date == "" || date != e.scoreDate || len(scores) != len(e.scores)
	e.scores, e.scoreDate = scores, date
	e.mu.Unlock()
	e.getter.commit(hdr)
	e.record(len(scores), nil)
	return changed, nil
}

// ParseEPSS parses the EPSS CSV (cve,epss,percentile) with optional "#model_version…" comment line.
func ParseEPSS(r io.Reader) (map[string]EPSSScore, error) {
	raw, _, err := parseEPSS(r)
	if err != nil {
		return nil, err
	}
	out := make(map[string]EPSSScore, len(raw))
	for k, v := range raw {
		out[fmt.Sprintf("CVE-%d-%04d", k>>32, k&0xffffffff)] = EPSSScore{float64(v.score), float64(v.pct)}
	}
	return out, nil
}

func parseEPSS(r io.Reader) (map[uint64]epssValue, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	scores := make(map[uint64]epssValue, 300_000)
	var date string
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		if line[0] == '#' {
			if i := bytes.Index(line, []byte("score_date:")); i >= 0 {
				date = string(line[i+len("score_date:"):])
			}
			continue
		}
		parts := bytes.Split(line, []byte(","))
		if len(parts) < 3 {
			continue
		}
		k, ok := cveKey(string(parts[0]))
		if !ok {
			continue // header line or non-CVE id
		}
		s, err1 := strconv.ParseFloat(string(parts[1]), 32)
		p, err2 := strconv.ParseFloat(string(bytes.TrimSpace(parts[2])), 32)
		if err1 != nil || err2 != nil {
			continue
		}
		scores[k] = epssValue{float32(s), float32(p)}
	}
	if err := sc.Err(); err != nil {
		return nil, "", fmt.Errorf("reading EPSS CSV: %w", err)
	}
	if len(scores) == 0 {
		return nil, "", fmt.Errorf("EPSS CSV contains no scores")
	}
	return scores, date, nil
}
