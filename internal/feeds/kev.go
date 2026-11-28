package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
)

// KEVEntry is an entry of the CISA Known Exploited Vulnerabilities catalog.
type KEVEntry struct {
	CVE        string
	Vendor     string
	Product    string
	Name       string
	DateAdded  string
	DueDate    string
	Ransomware bool
}

// KEV is the CISA KEV catalog.
type KEV struct {
	statusTracker
	url    string
	getter httpGetter

	mu      sync.RWMutex
	entries map[string]KEVEntry
}

// NewKEV creates the KEV feed.
func NewKEV(url string, client *http.Client, userAgent string) *KEV {
	k := &KEV{url: url, getter: httpGetter{client: client, userAgent: userAgent}, entries: map[string]KEVEntry{}}
	k.status.Name = k.Name()
	return k
}

// Name implements Feed.
func (k *KEV) Name() string { return "kev" }

// Lookup returns the KEV entry of a CVE.
func (k *KEV) Lookup(cve string) (KEVEntry, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	e, ok := k.entries[strings.ToUpper(cve)]
	return e, ok
}

// Refresh implements Feed.
func (k *KEV) Refresh(ctx context.Context) (bool, error) {
	body, hdr, notModified, err := k.getter.get(ctx, k.url)
	if err != nil {
		k.record(-1, err)
		return false, err
	}
	if notModified {
		k.record(-1, nil)
		return false, nil
	}
	defer body.Close()
	entries, err := ParseKEV(body)
	if err != nil {
		k.record(-1, err)
		return false, err
	}
	k.mu.Lock()
	changed := !maps.Equal(k.entries, entries)
	k.entries = entries
	k.mu.Unlock()
	k.getter.commit(hdr)
	k.record(len(entries), nil)
	return changed, nil
}

// SetEntries replaces the catalog and marks the feed as loaded (tests).
func (k *KEV) SetEntries(entries map[string]KEVEntry) {
	k.mu.Lock()
	k.entries = entries
	k.mu.Unlock()
	k.record(len(entries), nil)
}

// ParseKEV parses the CISA KEV JSON catalog.
func ParseKEV(r io.Reader) (map[string]KEVEntry, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVEID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decoding KEV catalog: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("KEV catalog contains no vulnerabilities")
	}
	out := make(map[string]KEVEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		out[id] = KEVEntry{
			CVE: id, Vendor: v.VendorProject, Product: v.Product, Name: v.VulnerabilityName,
			DateAdded: v.DateAdded, DueDate: v.DueDate,
			Ransomware: strings.EqualFold(v.KnownRansomwareCampaignUse, "Known"),
		}
	}
	return out, nil
}
