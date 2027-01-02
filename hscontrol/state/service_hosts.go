package state

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
)

// Which machine serves each Service is decided in the NodeStore's writer, as
// the last step of every batch, and published with the nodes in one snapshot.
// So no reader ever sees two machines that take the visitors of one Service,
// and a machine loses them in the same snapshot that takes away its tag,
// approval or expiry. How one is chosen is in service_failover.go.

// ServedService is a Service that a machine has. It is shared between
// snapshots; do not change it.
type ServedService struct {
	Name  tailcfg.ServiceName
	Addrs []netip.Addr
	Ports []tailcfg.ProtoPortRange

	// Host is the machine the addresses lead to. In a snapshot that is where
	// everybody goes who is not in kept, and in what [State.ServicesFor]
	// returns, where that one node goes.
	Host types.NodeID

	// FormerHosts had the addresses before Host. A node may still hold an
	// entry of one with them, so it must get that entry again, or lose it,
	// no later than it gets the entry of Host.
	FormerHosts []types.NodeID

	// holders are Host and every machine that drains the Service and still
	// has visitors, in order. Each accepts traffic for the addresses.
	holders []types.NodeID

	// kept is where the nodes go that had the Service when its host began to
	// drain it, see [hostHistory.kept].
	kept map[types.NodeID]types.NodeID
}

func (v ServedService) equal(o ServedService) bool {
	return v.sameView(o) && slices.Equal(v.FormerHosts, o.FormerHosts) &&
		maps.Equal(v.kept, o.kept)
}

// sameView reports whether a node that is sent v needs nothing new for o.
func (v ServedService) sameView(o ServedService) bool {
	return v.Name == o.Name && v.Host == o.Host &&
		slices.Equal(v.holders, o.holders) &&
		slices.Equal(v.Addrs, o.Addrs) && slices.Equal(v.Ports, o.Ports)
}

// seenBy is v as the node id has it, which goes to one machine only.
func (v ServedService) seenBy(id types.NodeID) ServedService {
	host, ok := v.kept[id]
	v.kept = nil

	if !ok {
		return v
	}

	// The node may hold an entry of any other holder too, from before.
	former := slices.Concat(v.FormerHosts, v.holders)
	slices.Sort(former)
	former = slices.DeleteFunc(
		slices.Compact(former),
		func(f types.NodeID) bool { return f == host },
	)

	v.Host, v.FormerHosts = host, former

	return v
}

// hostHistory is who serves a Service, 0 for nobody, and who did before.
type hostHistory struct {
	current types.NodeID
	former  []types.NodeID

	// kept has the nodes that go to a machine that drains the Service, by
	// their ID, and that machine itself. It is shared; do not change it.
	kept map[types.NodeID]types.NodeID
}

func (h hostHistory) moveTo(id types.NodeID) hostHistory {
	former := slices.DeleteFunc(slices.Clone(h.former), func(f types.NodeID) bool {
		return f == id || f == h.current
	})

	if h.current != 0 {
		former = append(former, h.current)
	}

	return hostHistory{current: id, former: former, kept: h.kept}
}

// serve makes every snapshot from now on name the machine that serves each
// Service. lists is what the machines offer. Call it once, before the State
// is shared.
func (l *serviceStore) serve(lists *serviceLists) {
	if l == nil {
		return
	}

	l.lists = lists
	l.hosts = l.lastHosts()
	l.nodes.placeServices = l.place

	// Nobody has answered yet, but who has the name of a Service is known,
	// and who served it last.
	l.settleHosts()
}

// mayHost reports whether node may host svc: it is approved for it and as a
// device, tagged and not expired. Whether it offers svc does not count. The
// caller holds mu.
func (l *serviceStore) mayHost(svc *storedService, node types.NodeView) bool {
	a, decided := svc.approvals[node.ID()]

	return decided && !a.Withdrawn && !node.MachineKey().IsZero() &&
		a.MachineKey == node.MachineKey() &&
		node.Approved() && node.IsTagged() && !node.IsExpired()
}

// mayServe reports whether node offers svc as active, and, second, whether it
// may serve svc now: it may host it and offers it. Whether it is online does
// not count, see [serviceStore.standing]. One that is not active drains it: it
// keeps the connections it has and should get no new ones. The caller holds
// mu.
func (l *serviceStore) mayServe(
	svc *storedService,
	node *types.Node,
) (bool, bool) {
	if !l.mayHost(svc, node.View()) {
		return false, false
	}

	// The last host before a restart has not said yet that anything changed.
	if l.restored[svc.ID] == node.ID && l.lists.unheard(node) {
		return true, true
	}

	return l.lists.offers(node, svc.Name)
}

// place decides who serves each Service and gives nodes their addresses. It
// returns the Services that are served, prev itself if nothing changed. A
// Service without its name or an address is not served: its name would lead
// elsewhere. It runs in the NodeStore's writer.
func (l *serviceStore) place(
	prev []ServedService,
	nodes map[types.NodeID]types.Node,
) []ServedService {
	l.mu.RLock()
	defer l.mu.RUnlock()

	held := make(map[string]bool)

	for _, node := range nodes {
		label := strings.ToLower(node.GivenName)
		if _, ok := l.byLabel[label]; ok {
			held[label] = true
		}
	}

	l.heldLabels.Store(&held)

	var served []ServedService

	hosts := make(map[uint64]hostHistory, len(l.byLabel))
	vips := make(map[types.NodeID][]netip.Addr)

	for _, label := range slices.Sorted(maps.Keys(l.byLabel)) {
		svc := l.byLabel[label]
		addrs := svc.IPs()

		var host types.NodeID
		if len(addrs) > 0 && !held[label] && !isExtraRecord(l.cfg, label) {
			host = l.pick(svc, nodes)
		}

		history := l.hosts[svc.ID]
		if history.current != host {
			log.Info().
				Str(logService, svc.Name.String()).
				Uint64("old.node.id", history.current.Uint64()).
				Uint64(zf.NodeID, host.Uint64()).
				Msg("the node that serves a service changed; 0 is none")

			l.saveHost(svc.ID, host)
		}

		history = l.follow(svc, history, host, nodes)
		hosts[svc.ID] = history

		if host == 0 {
			continue
		}

		one := ServedService{
			Name:        svc.Name,
			Addrs:       addrs,
			Ports:       svc.Ports,
			Host:        host,
			FormerHosts: history.former,
			holders:     history.holders(),
			kept:        history.kept,
		}

		for _, id := range one.holders {
			vips[id] = append(vips[id], addrs...)
		}

		served = append(served, one)
	}

	l.hosts = hosts

	// Every node, not only the hosts: a write can carry an old copy of one.
	for id, node := range nodes {
		if !slices.Equal(node.HostedVIPs, vips[id]) {
			node.HostedVIPs = vips[id]
			nodes[id] = node
		}
	}

	if slices.EqualFunc(prev, served, ServedService.equal) {
		return prev
	}

	return served
}

// placeServicesIn runs [NodeStore.placeServices] on the nodes of a batch. It
// reports the Services served, and whether a node got or lost the address of
// one, which changes who reaches whom.
func (s *NodeStore) placeServicesIn(
	prev *Snapshot,
	nodes map[types.NodeID]types.Node,
) ([]ServedService, bool) {
	if s.placeServices == nil {
		return nil, false
	}

	served := s.placeServices(prev.services, nodes)
	sameHolders := func(a, b ServedService) bool {
		return slices.Equal(a.holders, b.holders) && slices.Equal(a.Addrs, b.Addrs)
	}

	return served, !slices.EqualFunc(prev.services, served, sameHolders)
}

// sameServices reports whether a and b are one list: [serviceStore.place]
// returns the one it was given when nothing changed.
func sameServices(a, b []ServedService) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// settleHosts decides again who serves each Service, and returns once that is
// published.
func (l *serviceStore) settleHosts() {
	// On an error the NodeStore has stopped, and the server with it.
	_ = l.nodes.inWriter(func(map[types.NodeID]types.Node) {})
}

// decided reports whether anything was decided about the node and a Service,
// so that what the node offers can change who serves one.
func (l *serviceStore) decided(id types.NodeID) bool {
	return l != nil && len(l.decidedFor(id)) > 0
}

// servicesChanged brings nodes up to date after a write to a Service, its
// approvals or what a node offers, none of which writes to a node. It sends cs
// too. Call it after the write, without writeMu.
func (s *State) servicesChanged(cs ...change.Change) {
	if s.serviceStore == nil {
		return
	}

	s.serviceStore.settleHosts()

	// What each node has to learn is drained where changes are sent, see
	// [State.DrainSelfRefreshes].
	if send := s.sendServices.Load(); send != nil {
		(*send)(cs...)
	}
}

// serviceOffersSettled takes in what the node answered or reported.
func (s *State) serviceOffersSettled(id types.NodeID) {
	// Read before too: it may have stopped offering all it was approved for.
	before := s.serviceStore.decided(id)
	s.settleServiceOffers(id)

	if before || s.serviceStore.decided(id) {
		s.servicesChanged()
	}
}

// serviceAddressesChanged is [State.servicesChanged] for a Service with the
// addresses ips that was created or deleted.
func (s *State) serviceAddressesChanged(ips []netip.Addr) {
	// A range that is a source leaves them out, in the filter of any node.
	if s.serviceStore != nil && s.polMan.SourcesCover(ips...) {
		s.servicesChanged(change.PolicyOnly())

		return
	}

	s.servicesChanged()
}

// offers reports whether node lists the Service called name as active in its
// last answer, and, second, whether it lists it at all. While the node is asked for a newer list, the
// last one counts, so a host keeps what it serves when something else of it
// changes; a node that reports no Services at all offers none at once.
func (l *serviceLists) offers(
	node *types.Node,
	name tailcfg.ServiceName,
) (bool, bool) {
	if l == nil || node.Hostinfo == nil || node.Hostinfo.ServicesHash == "" {
		return false, false
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	for _, svc := range l.lists[node.ID].Services {
		if strings.EqualFold(string(svc.Name), string(name)) {
			return svc.Active, true
		}
	}

	return false, false
}

// unheard reports whether node offers Services by its stored report, and has
// said nothing of them since the start.
func (l *serviceLists) unheard(node *types.Node) bool {
	if l == nil || node.Hostinfo == nil || node.Hostinfo.ServicesHash == "" {
		return false
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	_, answered := l.lists[node.ID]

	return !answered && !l.heard.Contains(node.ID)
}

// serviceAt orders Services by name, as snapshots list them.
func serviceAt(v ServedService, name tailcfg.ServiceName) int {
	return cmp.Compare(v.Name, name)
}
