// Package opsec implements operational security for ARTEX red team operations.
// It provides RedGuard traffic filtering, proxy chain construction, domain
// generation, and burn-on-compromise infrastructure to keep C2 servers
// hidden and operators safe.
//
// Build: go build ./opsec/...

package opsec

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"
)

// FilterRule is a single RedGuard filter rule.
type FilterRule struct {
	Action      string   `json:"action"`       // allow, deny, redirect
	Source      string   `json:"source"`       // CIDR or IP
	Destination string   `json:"destination"`  // CIDR or IP
	Ports       []int    `json:"ports"`        // port list, empty = all
	Protocols   []string `json:"protocols"`    // tcp, udp, http, dns, etc.
	Domains     []string `json:"domains"`      // domain match (http/dns only)
	Reason      string   `json:"reason"`       // human-readable reason
	Enabled     bool     `json:"enabled"`
}

// RedGuard filters incoming/outgoing traffic to protect C2 infrastructure.
// It implements allow-lists, domain fronting detection, and sandbox/EDR IP
// blocking so only legitimate operator traffic reaches the teamserver.
type RedGuard struct {
	rules []FilterRule
}

// NewRedGuard creates a RedGuard traffic filter.
func NewRedGuard() *RedGuard {
	return &RedGuard{}
}

// AddRule appends a filter rule. Rules are evaluated in order; first match wins.
func (r *RedGuard) AddRule(rule FilterRule) {
	r.rules = append(r.rules, rule)
}

// Evaluate checks a connection attempt against all rules. Returns action and
// the matching rule (if any).
func (r *RedGuard) Evaluate(srcIP, dstIP string, port int, proto string, domain string) (string, *FilterRule) {
	for i := range r.rules {
		rule := &r.rules[i]
		if !rule.Enabled {
			continue
		}
		if !ipMatches(srcIP, rule.Source) {
			continue
		}
		if rule.Destination != "" && !ipMatches(dstIP, rule.Destination) {
			continue
		}
		if len(rule.Ports) > 0 && !intIn(port, rule.Ports) {
			continue
		}
		if len(rule.Protocols) > 0 && !strIn(proto, rule.Protocols) {
			continue
		}
		if len(rule.Domains) > 0 && domain != "" && !domainMatch(domain, rule.Domains) {
			continue
		}
		return rule.Action, rule
	}
	return "deny", nil
}

// DefaultRedGuard returns a production-ready OpSec filter:
// - Allow only known operator IPs
// - Deny known EDR/sandbox/ASN ranges
// - Deny non-fronted direct connections to C2
// - Allow domain-fronted CDN traffic
func DefaultRedGuard() *RedGuard {
	rg := NewRedGuard()

	// Allow operator egress IPs (red team operator home/office)
	rg.AddRule(FilterRule{
		Action:    "allow",
		Source:    "1.2.3.4/32", // operator IP — replace with real
		Enabled:   true,
		Reason:    "operator allow-list",
	})

	// Deny known security vendor / EDR / sandbox IP ranges
	rg.AddRule(FilterRule{
		Action:      "deny",
		Destination: "104.16.0.0/12", // Cloudflare (common EDR proxy)
		Reason:      "security vendor ASN",
	})
	rg.AddRule(FilterRule{
		Action:      "deny",
		Destination: "13.104.0.0/14", // Microsoft Defender ATP
		Reason:      "EDR telemetry",
	})
	rg.AddRule(FilterRule{
		Action:      "deny",
		Destination: "3.0.0.0/8",     // Amazon (common scanner origin)
		Reason:      "cloud scanner range",
	})

	// Deny direct C2 without domain fronting
	rg.AddRule(FilterRule{
		Action:    "deny",
		Domains:   []string{"c2.teamserver.local"},
		Reason:    "direct C2 without fronting",
	})

	// Allow domain-fronted traffic through CDN
	rg.AddRule(FilterRule{
		Action:    "allow",
		Domains:   []string{"cloudfront.net", "akamaiedge.net", "fastly.net"},
		Reason:    "domain fronting CDN",
	})

	// Default deny everything else
	rg.AddRule(FilterRule{
		Action:    "deny",
		Reason:    "default deny",
	})

	return rg
}

// ProxyChain is a multi-hop proxy chain for operator anonymity.
type ProxyChain struct {
	hops []string // "host:port" entries
	rot  int      // current rotation index
}

// NewProxyChain creates a proxy chain from a list of hop addresses.
func NewProxyChain(hops []string) *ProxyChain {
	return &ProxyChain{hops: hops}
}

// NextHop returns the next proxy in rotation and advances the index.
func (pc *ProxyChain) NextHop() string {
	if len(pc.hops) == 0 {
		return ""
	}
	hop := pc.hops[pc.rot]
	pc.rot = (pc.rot + 1) % len(pc.hops)
	return hop
}

// AddHop appends a proxy hop to the chain.
func (pc *ProxyChain) AddHop(addr string) {
	pc.hops = append(pc.hops, addr)
}

// RemoveHop removes a proxy hop by address.
func (pc *ProxyChain) RemoveHop(addr string) {
	for i, h := range pc.hops {
		if h == addr {
			pc.hops = append(pc.hops[:i], pc.hops[i+1:]...)
			if pc.rot >= len(pc.hops) {
				pc.rot = 0
			}
			return
		}
	}
}

// Length returns the number of hops.
func (pc *ProxyChain) Length() int {
	return len(pc.hops)
}

// DomainGenerator generates algorithmic C2 domains for burn-on-compromise.
// Uses a seed + counter to produce domains that look legitimate but are
// disposable.
type DomainGenerator struct {
	seed   string
	counter uint64
	tlds   []string
}

// NewDomainGenerator creates a domain generator with a random seed.
func NewDomainGenerator() *DomainGenerator {
	seed := make([]byte, 8)
	rand.Read(seed)
	return &DomainGenerator{
		seed:   hex.EncodeToString(seed),
		tlds:   []string{".com", ".net", ".org", ".io", ".co", ".app", ".dev", ".cloud"},
	}
}

// Next generates the next domain in the sequence.
func (dg *DomainGenerator) Next() string {
	n := new(big.Int).SetUint64(dg.counter).String()
	dg.counter++
	label := dg.seed[:6] + n
	if len(label) > 20 {
		label = label[:20]
	}
	tld := dg.tlds[int(dg.counter)%len(dg.tlds)]
	return label + tld
}

// BurnSignal indicates whether a C2 server should be burned (destroyed).
type BurnSignal struct {
	Burn       bool   `json:"burn"`
	Reason     string `json:"reason"`
	Compromised bool  `json:"compromised"`
	Timestamp  string `json:"timestamp"`
}

// CheckBurn evaluates burn conditions: detection alerts, sandbox hits,
// operator command, or time-based expiration.
func CheckBurn(alerts int, sandboxHits int, operatorCommand bool, maxAge time.Duration, started time.Time) BurnSignal {
	if operatorCommand {
		return BurnSignal{Burn: true, Reason: "operator burn command", Compromised: false, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	}
	if alerts > 5 {
		return BurnSignal{Burn: true, Reason: fmt.Sprintf("high detection alert count: %d", alerts), Compromised: true, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	}
	if sandboxHits > 0 {
		return BurnSignal{Burn: true, Reason: fmt.Sprintf("sandbox detection: %d hits", sandboxHits), Compromised: true, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	}
	if time.Since(started) > maxAge {
		return BurnSignal{Burn: true, Reason: "max age exceeded", Compromised: false, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	}
	return BurnSignal{Burn: false, Reason: "clean", Compromised: false, Timestamp: time.Now().UTC().Format(time.RFC3339)}
}

// ----- internal helpers -----

func ipMatches(ipStr, cidr string) bool {
	if cidr == "" {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		// Treat as exact IP match
		return ipStr == cidr
	}
	return ipNet.Contains(ip)
}

func intIn(v int, list []int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func strIn(s string, list []string) bool {
	for _, x := range list {
		if strings.EqualFold(s, x) {
			return true
		}
	}
	return false
}

func domainMatch(domain string, patterns []string) bool {
	for _, p := range patterns {
		if strings.EqualFold(domain, p) {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:]
			if strings.HasSuffix(domain, suffix) {
				return true
			}
		}
		if strings.HasSuffix(domain, "."+p) {
			return true
		}
	}
	return false
}

// URLDomain extracts the domain from a URL string.
func URLDomain(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Hostname()
}

// LogBurn logs a burn decision for audit.
func LogBurn(sig BurnSignal) {
	log.Printf("[opsec] BURN decision: burn=%v reason=%s compromised=%v time=%s",
		sig.Burn, sig.Reason, sig.Compromised, sig.Timestamp)
}
