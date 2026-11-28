// Package netutil contains helpers to classify addresses as public or private.
package netutil

import (
	"net/netip"
)

// Classifier decides whether addresses and prefixes are private (not internet-routable).
type Classifier struct {
	private []netip.Prefix
}

// NewClassifier creates a classifier with the given private ranges.
func NewClassifier(private []netip.Prefix) *Classifier { return &Classifier{private: private} }

// IsPublicIP reports whether s is a valid IP address outside all private ranges.
func (c *Classifier) IsPublicIP(s string) (public, valid bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false, false
	}
	a = a.Unmap()
	for _, p := range c.private {
		if p.Contains(a) {
			return false, true
		}
	}
	return true, true
}

// CIDRIncludesPublic reports whether the CIDR contains any address outside the private ranges.
// Invalid CIDRs are treated as public (conservative).
func (c *Classifier) CIDRIncludesPublic(s string) bool {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return true
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	for _, r := range c.private {
		if r.Addr().Is4() == p.Addr().Is4() && p.Bits() >= r.Bits() && r.Contains(p.Addr()) {
			return false
		}
	}
	return true
}
