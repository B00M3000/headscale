package types

import (
	"net/netip"
	"strings"
	"testing"

	hsdns "github.com/juanfont/headscale/hscontrol/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// acmeDNSFor is a provider that answers each name's challenge apart for
// registered names only.
func acmeDNSFor(t *testing.T, names ...string) hsdns.Provider {
	t.Helper()

	config := map[string]any{}
	for _, name := range names {
		config[name] = map[string]any{
			"username":   "user",
			"password":   "pass",
			"subdomain":  strings.ReplaceAll(name, ".", "-"),
			"server_url": "https://auth.acme-dns.io",
		}
	}

	p, err := hsdns.NewProvider(
		"acmedns",
		map[string]any{"config": config},
		func(string) (any, bool) { return nil, false },
		func(_, v string) (string, error) { return v, nil },
	)
	require.NoError(t, err)

	return p
}

// TestCertDomains: the node's own name comes first or there is none, each
// Service's name is held to what a node's is, and the https capability says
// whether there is one.
func TestCertDomains(t *testing.T) {
	const base = "ts.example.com"

	longBase := strings.Repeat("b.", 87) + "example.com"
	long := strings.Repeat("a", 63)

	for _, tt := range []struct {
		name     string
		node     string
		pending  bool
		base     string
		hosts    []string
		provider hsdns.Provider
		change   func(*Config)
		want     []string
	}{
		{
			name: "hosts nothing",
			node: "box",
			want: []string{"box." + base},
		},
		{
			name:  "own name first, whatever the order of the names",
			node:  "box",
			hosts: []string{"alpha", "web"},
			want:  []string{"box." + base, "alpha." + base, "web." + base},
		},
		{
			name:  "Services off",
			node:  "box",
			hosts: []string{"web"},
			change: func(c *Config) {
				c.Services.Enabled = false
			},
			want: []string{"box." + base},
		},
		{
			name:  "certificates off",
			node:  "box",
			hosts: []string{"web"},
			change: func(c *Config) {
				c.DNSConfig.Certificates.Enabled = false
			},
		},
		{
			name:    "waits for approval",
			node:    "box",
			pending: true,
			hosts:   []string{"web"},
		},
		{
			// Without its own name first, tsnet would take web for it.
			name:  "own name is an extra record",
			node:  "printer",
			hosts: []string{"web"},
		},
		{
			name:  "own name has upper case",
			node:  "Box",
			hosts: []string{"web"},
		},
		{
			name:  "own name too long",
			node:  long,
			base:  longBase,
			hosts: []string{"web"},
		},
		{
			name:     "own name not isolated",
			node:     "box",
			hosts:    []string{"web"},
			provider: acmeDNSFor(t, "web."+base),
		},
		{
			name:     "Service's name not isolated",
			node:     "box",
			hosts:    []string{"db", "web"},
			provider: acmeDNSFor(t, "box."+base, "web."+base),
			want:     []string{"box." + base, "web." + base},
		},
		{
			name:  "Service's name is too long",
			node:  "box",
			base:  longBase,
			hosts: []string{long, "web"},
			want:  []string{"box." + longBase, "web." + longBase},
		},
		{
			name:  "Service's name has upper case",
			node:  "box",
			hosts: []string{"Web"},
			want:  []string{"box." + base},
		},
		{
			name:  "Service's name is an extra record",
			node:  "box",
			hosts: []string{"printer", "web"},
			want:  []string{"box." + base, "web." + base},
		},
		{
			// A wildcard order for *.lab would cover it.
			name:  "extra record below the Service's name",
			node:  "box",
			hosts: []string{"lab", "web"},
			want:  []string{"box." + base, "web." + base},
		},
		{
			// dns.base_domain may end in a dot.
			name:  "extra records with a dot after the base domain",
			node:  "box",
			base:  base + ".",
			hosts: []string{"lab", "printer", "web"},
			want:  []string{"box." + base + ".", "web." + base + "."},
		},
		{
			name: "own name is an extra record, with a dot after the base domain",
			node: "printer",
			base: base + ".",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Services.Enabled = true
			cfg.DNSConfig.MagicDNS = true
			cfg.DNSConfig.BaseDomain = base
			cfg.DNSConfig.Certificates.Enabled = true
			cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
				{Name: "Printer." + base, Type: "A", Value: "100.64.0.3"},
				{Name: "nas.lab." + base + ".", Type: "A", Value: "100.64.0.4"},
			}

			if tt.base != "" {
				cfg.DNSConfig.BaseDomain = tt.base
			}

			if tt.change != nil {
				tt.change(cfg)
			}

			cfg.StartDNS(tt.provider)
			cfg.SetHostableServices(func(NodeView) []string { return tt.hosts })

			node := (&Node{
				ID:        1,
				GivenName: tt.node,
				Approved:  !tt.pending,
				Tags:      []string{"tag:web"},
				Hostinfo:  &tailcfg.Hostinfo{},
			}).View()

			assert.Equal(t, tt.want, node.CertDomains(cfg))

			tn, err := node.TailNode(
				0,
				func(NodeID) []netip.Prefix { return nil },
				cfg,
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, len(tt.want) > 0, tn.HasCap(nodecap.HTTPS))
		})
	}
}
