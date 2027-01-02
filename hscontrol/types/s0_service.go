package types

// S0 PROTOTYPE of Tailscale Services. Scratch code: never merge. Everything about
// the one Service is hard-coded; see "S0" in .agents/plans/services.md.

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"tailscale.com/tailcfg"
)

const (
	// S0ServiceName is the hard-coded Service.
	S0ServiceName = tailcfg.ServiceName("svc:web")
	// S0HostTag is the tag whose nodes host it, without any approval.
	S0HostTag = "tag:s0-host"
	// S0ServicePort is the only port the Service advertises.
	S0ServicePort = 443
)

// S0VIPs are the Service's addresses, inside the default node prefixes and far
// from what the sequential allocator hands out in a test.
var S0VIPs = []netip.Addr{
	netip.MustParseAddr("100.100.90.10"),
	netip.MustParseAddr("fd7a:115c:a1e0::5a0a"),
}

var s0Enabled atomic.Bool

// S0Enable turns the Service on or off for the process.
func S0Enable(on bool) { s0Enabled.Store(on) }

// S0VIPPrefixes is S0VIPs as /32 and /128.
func S0VIPPrefixes() []netip.Prefix {
	ret := make([]netip.Prefix, 0, len(S0VIPs))
	for _, ip := range S0VIPs {
		ret = append(ret, netip.PrefixFrom(ip, ip.BitLen()))
	}

	return ret
}

// S0HostedVIPs returns the VIPs nv hosts. They are destinations only: no caller
// may use them as a source.
func (nv NodeView) S0HostedVIPs() []netip.Addr {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.s0HostedVIPs()
}

func (node *Node) s0HostedVIPs() []netip.Addr {
	if !s0Enabled.Load() || !slices.Contains(node.Tags, S0HostTag) {
		return nil
	}

	return S0VIPs
}

// S0CanReachService reports whether the policy lets nv reach a VIP.
func (nv NodeView) S0CanReachService(matchers []matcher.Match) bool {
	if !nv.Valid() || !s0Enabled.Load() {
		return false
	}

	return slices.ContainsFunc(matchers, func(m matcher.Match) bool {
		return m.SrcsContainsIPs(nv.IPs()...) && m.DestsContainsIP(S0VIPs...)
	})
}

// S0ServiceDomain is the Service's name without a trailing dot.
func S0ServiceDomain(cfg *Config) string {
	return S0ServiceName.WithoutPrefix() + "." + strings.TrimSuffix(
		cfg.DNSConfig.BaseDomain,
		".",
	)
}

// S0CertDomain returns the Service's name if nv may get a certificate for it.
func (nv NodeView) S0CertDomain(cfg *Config) (string, bool) {
	if len(nv.S0HostedVIPs()) == 0 || !nv.Approved() || nv.IsExpired() ||
		!cfg.DNSConfig.Certificates.Enabled {
		return "", false
	}

	return S0ServiceDomain(cfg), true
}

// S0SetDNSCall is one request that reached /machine/set-dns.
type S0SetDNSCall struct {
	Node   string
	Name   string
	Type   string
	Value  string
	Result string
}

var (
	s0CallsMu sync.Mutex
	s0Calls   []S0SetDNSCall
)

// S0RecordSetDNS remembers a request to /machine/set-dns and its validation.
func S0RecordSetDNS(nv NodeView, req tailcfg.SetDNSRequest, err error) {
	if !s0Enabled.Load() {
		return
	}

	result := "accepted"
	if err != nil {
		result = "refused: " + err.Error()
	}

	s0CallsMu.Lock()
	defer s0CallsMu.Unlock()

	s0Calls = append(s0Calls, S0SetDNSCall{
		Node: nv.GivenName(), Name: req.Name, Type: req.Type,
		Value: req.Value, Result: result,
	})
}

// S0TakeSetDNSCalls returns the recorded requests and forgets them.
func S0TakeSetDNSCalls() []S0SetDNSCall {
	s0CallsMu.Lock()
	defer s0CallsMu.Unlock()

	ret := s0Calls
	s0Calls = nil

	return ret
}
