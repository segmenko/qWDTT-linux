package net

import (
	"net"
	"strings"
	"sync"
)

// Router is the application-level bypass selector for SOCKS5 dial interception.
type Router struct {
	mu         sync.RWMutex
	domains    []string
	ipMatchers []net.IPNet
}

// NewRouter creates a new Router.
func NewRouter(domains, ips []string) *Router {
	r := &Router{}
	r.Update(domains, ips)
	return r
}

// Update hot-reloads bypass lists.
func (r *Router) Update(domains, ips []string) {
	dcopy := make([]string, len(domains))
	for i, d := range domains {
		dcopy[i] = strings.ToLower(strings.TrimSpace(d))
	}
	nets := make([]net.IPNet, 0, len(ips))
	for _, ip := range ips {
		if n, ok := parseIPNetEntry(ip); ok {
			nets = append(nets, n)
		}
	}
	r.mu.Lock()
	r.domains = dcopy
	r.ipMatchers = nets
	r.mu.Unlock()
}

// Resolve decides upstream for a SOCKS5 connection.
func (r *Router) Resolve(host string) (upstream string, matched bool) {
	if host == "" {
		return "tun", false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if ip := net.ParseIP(host); ip != nil {
		for _, n := range r.ipMatchers {
			if n.Contains(ip) {
				return "direct", true
			}
		}
		return "tun", false
	}

	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range r.domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return "direct", true
		}
	}
	return "tun", false
}

// NormalizeDomainPattern canonicalizes a bypass pattern for suffix matching:
// lowercased, trailing dot and a leading "*." removed.
func NormalizeDomainPattern(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	p = strings.TrimSuffix(p, ".")
	p = strings.TrimPrefix(p, "*.")
	return p
}

// DomainMatches reports whether host matches any pattern by exact name or as
// a subdomain (any depth, label-boundary aware). Patterns are normalized with
// NormalizeDomainPattern; host is lowercased with trailing dot stripped.
func DomainMatches(patterns []string, host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, p := range patterns {
		np := NormalizeDomainPattern(p)
		if np == "" {
			continue
		}
		if h == np || strings.HasSuffix(h, "."+np) {
			return true
		}
	}
	return false
}

// SnapshotDomains returns a copy of bypass domains.
func (r *Router) SnapshotDomains() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, len(r.domains))
	copy(out, r.domains)
	return out
}

func parseIPNetEntry(s string) (net.IPNet, bool) {
	if _, ipnet, err := net.ParseCIDR(s); err == nil && ipnet != nil {
		return *ipnet, true
	}
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return net.IPNet{}, false
	}
	mask := net.CIDRMask(32, 32)
	if ip.To4() == nil {
		mask = net.CIDRMask(128, 128)
	}
	return net.IPNet{IP: ip.Mask(mask), Mask: mask}, true
}
