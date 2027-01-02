package v2

import (
	"net/netip"
	"slices"

	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/util/set"
)

// The addresses of Services (VIPs) lie in the range of the nodes' own, but
// follow rules of their own: only the node that serves one is told of rules to
// it, and none of them is ever a source.

// withoutVIPSources returns what src, a source that resolved to ips, stands
// for without the addresses of Services. A node can send from the addresses
// it serves, so a range that holds one would give that node what the range is
// allowed. A wildcard stays whole: it allows every node already, and clients
// get it as the ranges Tailscale sends.
func (pol *Policy) withoutVIPSources(src Alias, ips ResolvedAddresses) ResolvedAddresses {
	if pol == nil || len(pol.services) == 0 {
		return ips
	}

	prefix, ok := pol.sourcePrefix(src)
	if !ok {
		return ips
	}

	var b netipx.IPSetBuilder

	b.AddPrefix(prefix)

	for _, addrs := range pol.services {
		for _, ip := range addrs {
			b.Remove(ip)
		}
	}

	kept, err := newResolvedAddresses(b.IPSet())
	if err != nil {
		return nil
	}

	return kept
}

// sourcePrefix returns the addresses src spells out, if it does. Every other
// source stands for nodes, by the addresses of their own.
func (pol *Policy) sourcePrefix(src Alias) (netip.Prefix, bool) {
	switch a := src.(type) {
	case *Prefix:
		return netip.Prefix(*a), true
	case *Host:
		if pol == nil {
			return netip.Prefix{}, false
		}

		p, ok := pol.Hosts[*a]

		return netip.Prefix(p), ok
	default:
		return netip.Prefix{}, false
	}
}

// sourcesCover reports whether a source of a rule spells out a range that
// holds one of ips.
func (pol *Policy) sourcesCover(ips ...netip.Addr) bool {
	if pol == nil {
		return false
	}

	covers := func(src Alias) bool {
		p, ok := pol.sourcePrefix(src)

		return ok && slices.ContainsFunc(ips, p.Contains)
	}

	for _, acl := range pol.ACLs {
		if slices.ContainsFunc(acl.Sources, covers) {
			return true
		}
	}

	for _, g := range pol.Grants {
		if slices.ContainsFunc(g.Sources, covers) {
			return true
		}
	}

	return false
}

// SourcesCover reports whether a source of the policy spells out a range that
// holds one of ips. Creating or deleting a Service with such an address
// changes the sources in the filters of nodes that do not serve it.
func (pm *PolicyManager) SourcesCover(ips ...netip.Addr) bool {
	if pm == nil {
		return false
	}

	pm.mu.RLock()
	defer pm.mu.RUnlock()

	return pm.pol.sourcesCover(ips...)
}

// servicesChangeRules reports whether the policy compiles to something else
// with next than with prev: it names a Service whose addresses differ, or a
// source covers such an address.
func (pol *Policy) servicesChangeRules(prev, next Services) bool {
	if slices.ContainsFunc(pol.namedServices(), func(n tailcfg.ServiceName) bool {
		return !slices.Equal(prev[n], next[n])
	}) {
		return true
	}

	moved := func(a, b Services) bool {
		for name, ips := range a {
			if !slices.Equal(ips, b[name]) && pol.sourcesCover(ips...) {
				return true
			}
		}

		return false
	}

	return moved(prev, next) || moved(next, prev)
}

// withoutForeignVIPs drops the destinations of reduced that are the address of
// a Service node does not serve. A router gets every rule its routes cover,
// and would learn of Services it has no access to. It loses nothing: no
// traffic to them goes through it.
func (pm *PolicyManager) withoutForeignVIPs(
	node types.NodeView,
	reduced []tailcfg.FilterRule,
) []tailcfg.FilterRule {
	if len(pm.services) == 0 ||
		len(node.SubnetRoutes()) == 0 && len(node.ExitRoutes()) == 0 {
		return reduced
	}

	foreign := make(set.Set[string], 2*len(pm.services))
	hosted := node.HostedVIPs()

	for _, ips := range pm.services {
		for _, ip := range ips {
			if !slices.Contains(hosted.AsSlice(), ip) {
				foreign.Add(ip.String())
			}
		}
	}

	isForeign := func(d tailcfg.NetPortRange) bool { return foreign.Contains(d.IP) }
	kept := reduced[:0]

	for _, rule := range reduced {
		if slices.ContainsFunc(rule.DstPorts, isForeign) {
			rule.DstPorts = slices.DeleteFunc(slices.Clone(rule.DstPorts), isForeign)
			if len(rule.DstPorts) == 0 {
				continue
			}
		}

		kept = append(kept, rule)
	}

	return kept
}

// invalidateHostCache drops the filter of every node that serves other
// Services than it did in prev. It is no policy change: no other node's
// filter depends on it.
func (pm *PolicyManager) invalidateHostCache(
	prev map[types.NodeID]types.NodeView,
) {
	if pm.services == nil {
		return
	}

	for id, node := range pm.nodesByID {
		if before, ok := prev[id]; ok && !node.SameHostedVIPs(before) {
			pm.filterRulesMap.Delete(id)
		}
	}
}
