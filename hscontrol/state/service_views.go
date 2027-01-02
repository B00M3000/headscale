package state

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"go4.org/netipx"
	"tailscale.com/net/tsaddr"
	"tailscale.com/util/set"
)

// What each node is told of Services: those it serves, and those the policy
// lets it reach. Everything a node is sent about one derives from
// [State.ServicesFor], so a name is never sent without access.

// ServicesFor returns the Services node may know of, by name. Without
// services.enabled, or while none is served, it costs nothing.
func (s *State) ServicesFor(node types.NodeView) []ServedService {
	served := s.nodeStore.Snapshot().services
	if len(served) == 0 {
		return nil
	}

	return s.visibleServices(node, served, s.hostsWithoutIPv4(served))
}

// hostsWithoutIPv4 returns the hosts of served that have the node attribute
// disable-ipv4. Nobody gets the IPv4 address of a Service that leads to one.
func (s *State) hostsWithoutIPv4(served []ServedService) set.Set[types.NodeID] {
	disabled := make(set.Set[types.NodeID])

	for _, svc := range served {
		for _, id := range svc.holders {
			if s.ipv4Disabled(id) {
				disabled.Add(id)
			}
		}
	}

	return disabled
}

func (s *State) ipv4Disabled(id types.NodeID) bool {
	_, disabled := s.polMan.NodeCapMap(id)[types.NodeAttrDisableIPv4]

	return disabled
}

func onlyIPv6(addrs []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(addrs), netip.Addr.Is4)
}

// visibleServices returns those of served that node serves or may reach, each
// as the node has it: it leads to one host, and to no IPv4 address of one in
// noIPv4. A
// rule gives access to a Service when it has the node, or a subnet it routes,
// as a source and an address of the Service as a destination, as for a peer:
// whatever the port, and also for a capability alone. A route in the range of
// the nodes brings no source: behind it there are none of the nodes' addresses,
// though it covers them.
func (s *State) visibleServices(
	node types.NodeView,
	all []ServedService,
	noIPv4 set.Set[types.NodeID],
) []ServedService {
	if len(all) == 0 || !node.Approved() {
		return nil
	}

	served := make([]ServedService, 0, len(all))

	for _, svc := range all {
		svc = svc.seenBy(node.ID())
		if noIPv4.Contains(svc.Host) {
			svc.Addrs = onlyIPv6(svc.Addrs)
		}

		if len(svc.Addrs) > 0 {
			served = append(served, svc)
		}
	}

	visible := make([]bool, len(served))
	hidden := 0

	for i, svc := range served {
		visible[i] = svc.Host == node.ID()
		if !visible[i] {
			hidden++
		}
	}

	matchers, err := s.polMan.MatchersForNode(node)
	if err != nil {
		matchers = nil
	}

	ips, routes := node.IPs(), s.rangesBehind(node)

	for i := range matchers {
		if hidden == 0 {
			break
		}

		m := &matchers[i]
		if !m.SrcsContainsIPs(ips...) && !m.SrcsOverlapsRanges(routes) {
			continue
		}

		for j, svc := range served {
			if !visible[j] && m.DestsContainsIP(svc.Addrs...) {
				visible[j] = true
				hidden--
			}
		}
	}

	if hidden == len(served) {
		return nil
	}

	onlyV6 := s.ipv4Disabled(node.ID())
	out := make([]ServedService, 0, len(served)-hidden)

	for i, svc := range served {
		if !visible[i] {
			continue
		}

		if onlyV6 {
			svc.Addrs = onlyIPv6(svc.Addrs)
		}

		if len(svc.Addrs) > 0 {
			out = append(out, svc)
		}
	}

	return out
}

// rangesBehind returns the addresses that node routes for machines that are no
// nodes: its subnet routes without the range of the nodes, except for 4via6.
func (s *State) rangesBehind(node types.NodeView) []netipx.IPRange {
	routes := node.SubnetRoutes()
	if len(routes) == 0 {
		return nil
	}

	var b netipx.IPSetBuilder

	for _, r := range routes {
		b.AddPrefix(r)
	}

	for _, p := range []*netip.Prefix{s.cfg.Prefixes.V4, s.cfg.Prefixes.V6} {
		if p != nil {
			b.RemovePrefix(*p)
		}
	}

	for _, r := range routes {
		if tsaddr.IsViaPrefix(r) {
			b.AddPrefix(r)
		}
	}

	ranges, err := b.IPSet()
	if err != nil {
		return nil
	}

	return ranges.Ranges()
}

// FormerServiceHosts returns the nodes that the node id may hold with an
// address that one of peers has now; see [ServedService.FormerHosts].
func (s *State) FormerServiceHosts(
	id types.NodeID,
	peers []types.NodeID,
) []types.NodeID {
	if len(peers) == 0 || len(s.nodeStore.Snapshot().services) == 0 {
		return nil
	}

	node, ok := s.nodeStore.GetNode(id)
	if !ok {
		return nil
	}

	var former []types.NodeID

	for _, svc := range s.ServicesFor(node) {
		if !slices.Contains(peers, svc.Host) {
			continue
		}

		for _, host := range svc.FormerHosts {
			if host != id && !slices.Contains(peers, host) {
				former = append(former, host)
			}
		}
	}

	slices.Sort(former)

	return slices.Compact(former)
}

// serviceViews remembers what each node was last told of Services, to tell
// exactly those nodes that have to learn something new.
type serviceViews struct {
	mu sync.Mutex
	// gen is the [Snapshot.viewGen] last was worked out from.
	gen  uint64
	last map[types.NodeID][]ServedService
}

// drainServiceViews returns the changes for every node whose Services differ
// from those of the last call: another Service, address, port or host, or
// access gained or lost. A snapshot in which nothing of that can have changed
// costs one comparison.
func (s *State) drainServiceViews() []change.Change {
	if s.serviceStore == nil {
		return nil
	}

	v := &s.serviceViews

	v.mu.Lock()
	defer v.mu.Unlock()

	// Read under mu, so an older snapshot never comes after a newer one.
	snap := s.nodeStore.Snapshot()
	if v.gen == snap.viewGen {
		return nil
	}

	v.gen = snap.viewGen

	if len(snap.services) == 0 && len(v.last) == 0 {
		return nil
	}

	var changes []change.Change

	noIPv4 := s.hostsWithoutIPv4(snap.services)
	last := make(map[types.NodeID][]ServedService)

	for _, node := range snap.allNodes {
		id := node.ID()

		now := s.visibleServices(node, snap.services, noIPv4)
		if len(now) > 0 {
			last[id] = now
		}

		changes = append(
			changes,
			serviceViewChange(id, snap.peersByNode[id], v.last[id], now)...,
		)
	}

	v.last = last

	return changes
}

// serviceViewChange is what brings the node id, which has peers, from the
// Services prev to now. Each change renders from the state of then, so the
// order in which two of them arrive does not matter.
func serviceViewChange(
	id types.NodeID,
	peers []types.NodeID,
	prev, now []ServedService,
) []change.Change {
	if slices.EqualFunc(prev, now, ServedService.sameView) {
		return nil
	}

	self := change.Change{
		Reason:      "services changed",
		TargetNode:  id,
		IncludeSelf: true,
	}

	// whole is a node whose filter or set of peers changes too.
	whole := false

	// moved takes in a Service that differs between the two in where it leads.
	moved := func(hosts ...types.NodeID) {
		self.IncludeDNS = true

		for _, host := range hosts {
			switch {
			case host == id, !slices.Contains(peers, host):
				whole = true
			default:
				self.PeersChanged = append(self.PeersChanged, host)
			}
		}
	}

	for _, p := range prev {
		i, ok := slices.BinarySearchFunc(now, p.Name, serviceAt)

		switch {
		case !ok:
			moved(p.holders...)
		case p.Host != now[i].Host || !slices.Equal(p.Addrs, now[i].Addrs):
			moved(slices.Concat(p.holders, now[i].holders)...)
		case !slices.Equal(p.holders, now[i].holders):
			// It goes where it did. Another host came or went as a peer.
			moved(notInBoth(p.holders, now[i].holders)...)
		}
	}

	for _, n := range now {
		if _, ok := slices.BinarySearchFunc(prev, n.Name, serviceAt); !ok {
			moved(n.holders...)
		}
	}

	if !whole {
		slices.Sort(self.PeersChanged)
		self.PeersChanged = slices.Compact(self.PeersChanged)

		return []change.Change{self}
	}

	self.PeersChanged = nil
	all := change.PolicyChange()
	all.Reason, all.TargetNode = self.Reason, id

	return []change.Change{self, all}
}

// notInBoth returns what only one of a and b has.
func notInBoth(a, b []types.NodeID) []types.NodeID {
	return slices.DeleteFunc(slices.Concat(a, b), func(id types.NodeID) bool {
		return slices.Contains(a, id) && slices.Contains(b, id)
	})
}
