package mapper

// S0 PROTOTYPE of Tailscale Services. Scratch code: never merge.

import (
	"encoding/json"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

func s0JSON(v any) []tailcfg.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}

	return []tailcfg.RawMessage{tailcfg.RawMessage(b)}
}

// s0Sees reports whether nv hosts the Service or may reach it.
func (b *MapResponseBuilder) s0Sees(nv types.NodeView) bool {
	if len(nv.S0HostedVIPs()) > 0 {
		return true
	}

	matchers, err := b.mapper.state.MatchersForNode(nv)
	if err != nil {
		b.addError(err)
		return false
	}

	return nv.S0CanReachService(matchers)
}

// s0SelfNode adds the VIPs to a host's own entry, after the ServesRoute filter,
// and the capabilities that name the Service to the host and its viewers.
func (b *MapResponseBuilder) s0SelfNode(nv types.NodeView, tn *tailcfg.Node) {
	if !b.s0Sees(nv) {
		return
	}

	tn.CapMap[tailcfg.NodeCapability(
		"services/"+types.S0ServiceName.WithoutPrefix(),
	)] = s0JSON(map[string]any{
		"Name":  types.S0ServiceName,
		"Addrs": types.S0VIPs,
		"Ports": []string{"tcp:443"},
	})

	if len(nv.S0HostedVIPs()) == 0 {
		return
	}

	tn.CapMap[nodecap.ServiceHost] = s0JSON(tailcfg.ServiceIPMappings{
		types.S0ServiceName: types.S0VIPs,
	})
	tn.AllowedIPs = append(tn.AllowedIPs, types.S0VIPPrefixes()...)
	tn.PrimaryRoutes = append(tn.PrimaryRoutes, types.S0VIPPrefixes()...)
}

// s0PeerNode adds the VIPs to a host's entry in the map of a viewer that may
// reach them.
func s0PeerNode(
	viewer, peer types.NodeView,
	matchers []matcher.Match,
	tn *tailcfg.Node,
) {
	if len(peer.S0HostedVIPs()) == 0 || !viewer.S0CanReachService(matchers) {
		return
	}

	tn.AllowedIPs = append(tn.AllowedIPs, types.S0VIPPrefixes()...)
	tn.PrimaryRoutes = append(tn.PrimaryRoutes, types.S0VIPPrefixes()...)
}

// s0DNS adds the Service's name for those who see it, and its certificate name
// for its hosts, after their own.
func (b *MapResponseBuilder) s0DNS(nv types.NodeView, cfg *tailcfg.DNSConfig) {
	if !b.s0Sees(nv) || b.mapper.cfg.DNSConfig.BaseDomain == "" {
		return
	}

	domain := types.S0ServiceDomain(b.mapper.cfg)

	for _, ip := range types.S0VIPs {
		cfg.ExtraRecords = append(
			cfg.ExtraRecords,
			tailcfg.DNSRecord{Name: domain + ".", Value: ip.String()},
		)
	}

	if d, ok := nv.S0CertDomain(b.mapper.cfg); ok {
		cfg.CertDomains = append(cfg.CertDomains, d)
	}
}
