package mapper

import (
	"encoding/json"
	"net/netip"
	"slices"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// How Tailscale Services appear in a map response, as Tailscale SaaS sends
// them. Which ones a node may know of is [state.State.ServicesFor]'s to say;
// nothing here asks the policy.

// servicePrefixes returns the addresses of those services that host serves,
// as routes to it. They come after its own addresses and every route: they
// are no routes an admin approves, and types.Config.ServesRoute, which drops
// routes inside the range of the nodes, says nothing of them.
func servicePrefixes(
	services []state.ServedService,
	host types.NodeID,
) []netip.Prefix {
	var prefixes []netip.Prefix

	for _, svc := range services {
		if svc.Host != host {
			continue
		}

		for _, ip := range svc.Addrs {
			prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}

	return prefixes
}

// addServiceRoutes makes tn, the entry of host, lead to the Services it
// serves.
func addServiceRoutes(
	tn *tailcfg.Node,
	services []state.ServedService,
	host types.NodeID,
) {
	if len(services) == 0 {
		return
	}

	prefixes := servicePrefixes(services, host)
	tn.AllowedIPs = append(tn.AllowedIPs, prefixes...)
	tn.PrimaryRoutes = append(tn.PrimaryRoutes, prefixes...)
}

// addServiceCaps adds the capabilities that tell node id of services to its
// own entry: services/<name> for each, and the addresses to accept for those
// it serves.
func addServiceCaps(
	capMap tailcfg.NodeCapMap,
	services []state.ServedService,
	id types.NodeID,
) error {
	hosted := make(tailcfg.ServiceIPMappings)

	for _, svc := range services {
		details, err := json.Marshal(tailcfg.ServiceDetails{
			Name:  svc.Name,
			Addrs: svc.Addrs,
			Ports: svc.Ports,
		})
		if err != nil {
			return err
		}

		name := nodecap.Cap(
			string(nodecap.ServicesPrefix) + svc.Name.WithoutPrefix(),
		)
		capMap[name] = []tailcfg.RawMessage{tailcfg.RawMessage(details)}

		if svc.Host == id {
			hosted[svc.Name] = svc.Addrs
		}
	}

	if len(hosted) == 0 {
		return nil
	}

	// One value with every Service: clients read it as a whole.
	mappings, err := json.Marshal(hosted)
	if err != nil {
		return err
	}

	capMap[nodecap.ServiceHost] = []tailcfg.RawMessage{
		tailcfg.RawMessage(mappings),
	}

	return nil
}

// addServiceRecords makes the names of services resolve, also for clients
// that do not know of Services.
func addServiceRecords(
	dns *tailcfg.DNSConfig,
	services []state.ServedService,
	baseDomain string,
) {
	if baseDomain == "" {
		return
	}

	for _, svc := range services {
		for _, ip := range svc.Addrs {
			dns.ExtraRecords = append(dns.ExtraRecords, tailcfg.DNSRecord{
				Name:  svc.Name.WithoutPrefix() + "." + baseDomain + ".",
				Value: ip.String(),
			})
		}
	}
}

// serviceMoves adds to changed, the peers node is about to get again, every
// node that had the addresses of a Service one of them has now, so that
// no two peers of node ever have the same address. It returns all of them,
// and then those that are no peers any more, for node to drop.
func (m *mapper) serviceMoves(
	nodeID types.NodeID,
	changed []types.NodeID,
) ([]types.NodeID, []types.NodeID) {
	former := m.state.FormerServiceHosts(nodeID, changed)
	if len(former) == 0 {
		return changed, nil
	}

	peers := m.state.ListPeers(nodeID, former...)
	dropped := slices.DeleteFunc(slices.Clone(former), func(id types.NodeID) bool {
		return slices.ContainsFunc(
			peers.AsSlice(),
			func(p types.NodeView) bool { return p.ID() == id },
		)
	})

	return slices.Concat(changed, former), dropped
}

// takeServiceRemovals takes out of resp the peers that [mapper.serviceMoves]
// drops, those not in asked, and returns them for a response of their own; see
// [withRemovals].
func takeServiceRemovals(
	resp *tailcfg.MapResponse,
	asked []types.NodeID,
) []tailcfg.NodeID {
	if resp == nil || len(resp.PeersRemoved) == len(asked) {
		return nil
	}

	var taken, kept []tailcfg.NodeID

	for _, id := range resp.PeersRemoved {
		if slices.ContainsFunc(
			asked,
			func(a types.NodeID) bool { return a.NodeID() == id },
		) {
			kept = append(kept, id)
		} else {
			taken = append(taken, id)
		}
	}

	resp.PeersRemoved = kept

	return taken
}
