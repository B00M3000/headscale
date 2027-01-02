package types

import (
	"strings"

	hsdns "github.com/juanfont/headscale/hscontrol/dns"
)

// CertDomains returns the names the node may get a TLS certificate for: its
// own, see [NodeView.CertDomain], and then those of the Services it may host,
// by name. The names the node is sent, its https capability and the ACME
// challenges it may publish all come from here, so they never differ.
//
// Its own name comes first, or there is none at all: programs that use tsnet
// take the first one for the name of the machine.
func (nv NodeView) CertDomains(cfg *Config) []string {
	own, ok := nv.CertDomain(cfg)
	if !ok {
		return nil
	}

	domains := []string{own}

	if !cfg.Services.Enabled || cfg.hostableServices == nil ||
		cfg.DNSConfig.BaseDomain == "" {
		return domains
	}

	for _, label := range cfg.hostableServices(nv) {
		domain := label + "." + cfg.DNSConfig.BaseDomain
		if cfg.certifiable(domain) {
			domains = append(domains, domain)
		}
	}

	return domains
}

// SetHostableServices tells [NodeView.CertDomains] the DNS labels of the
// Services that a node may host and that have their name, in order. Call it
// before the config is shared; labels must be safe for concurrent use.
func (c *Config) SetHostableServices(labels func(NodeView) []string) {
	c.hostableServices = labels
}

// certifiable reports whether a certificate for domain, the name of a node or
// a Service, covers and answers for nothing but that node or Service.
func (c *Config) certifiable(domain string) bool {
	// Names from before renames were lowercased can differ from another
	// node's name by case only, while the challenge record cannot.
	if domain != strings.ToLower(domain) || len(ACMEChallengePrefix+domain) > 253 {
		return false
	}

	// A node names itself through its hostname, so it must not get a
	// certificate for a name the operator gave to something else. A wildcard
	// order shares its challenge record with the bare name, so names below
	// this one are covered too.
	if c.extraRecordAt(domain, true) {
		return false
	}

	// A node may publish only the challenges of names it may have, which
	// keeps it from other names' certificates only where the provider
	// answers each name's challenge apart.
	iso, ok := c.DNSProvider().(hsdns.Isolator)

	return !ok || iso.Isolates(domain)
}
