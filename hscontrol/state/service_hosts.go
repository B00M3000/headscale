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
// So no reader ever sees two machines with the addresses of one Service, and
// a machine loses them in the same snapshot that takes away its tag, approval
// or expiry.

// ServedService is a Service that a machine serves now. It is shared between
// snapshots; do not change it.
type ServedService struct {
	Name  tailcfg.ServiceName
	Addrs []netip.Addr
	Ports []tailcfg.ProtoPortRange

	// Host is the one machine that has the addresses.
	Host types.NodeID

	// FormerHosts had the addresses before Host. A node may still hold an
	// entry of one with them, so it must get that entry again, or lose it,
	// no later than it gets the entry of Host.
	FormerHosts []types.NodeID
}

func (v ServedService) equal(o ServedService) bool {
	return v.sameView(o) && slices.Equal(v.FormerHosts, o.FormerHosts)
}

// sameView reports whether a node that is sent v needs nothing new for o.
func (v ServedService) sameView(o ServedService) bool {
	return v.Name == o.Name && v.Host == o.Host &&
		slices.Equal(v.Addrs, o.Addrs) && slices.Equal(v.Ports, o.Ports)
}

// hostHistory is who serves a Service, 0 for nobody, and who did before.
type hostHistory struct {
	current types.NodeID
	former  []types.NodeID
}

func (h hostHistory) moveTo(id types.NodeID) hostHistory {
	former := slices.DeleteFunc(slices.Clone(h.former), func(f types.NodeID) bool {
		return f == id || f == h.current
	})

	if h.current != 0 {
		former = append(former, h.current)
	}

	return hostHistory{current: id, former: former}
}

// serve makes every snapshot from now on name the machine that serves each
// Service. lists is what the machines offer. Call it once, before the State
// is shared.
func (l *serviceStore) serve(lists *serviceLists) {
	if l == nil {
		return
	}

	l.lists = lists
	l.hosts = make(map[uint64]hostHistory)
	l.nodes.placeServices = l.place

	// Nobody has answered yet, but who has the name of a Service is known.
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
// not count: an offline machine keeps its Service. One that is not active
// drains it: it keeps the connections it has and should get no new ones. The
// caller holds mu.
func (l *serviceStore) mayServe(
	svc *storedService,
	node *types.Node,
) (bool, bool) {
	if !l.mayHost(svc, node.View()) {
		return false, false
	}

	return l.lists.offers(node, svc.Name)
}

// pick returns the one machine that serves svc, or 0. The machine that serves
// it keeps it while it may, also while it drains; then comes one that does not
// drain, and then the lowest ID. The caller holds mu.
func (l *serviceStore) pick(
	svc *storedService,
	nodes map[types.NodeID]types.Node,
) types.NodeID {
	current := l.hosts[svc.ID].current

	var (
		best       types.NodeID
		bestActive bool
	)

	for id := range svc.approvals {
		node, exists := nodes[id]
		if !exists {
			continue
		}

		active, ok := l.mayServe(svc, &node)
		if !ok {
			continue
		}

		if id == current {
			return id
		}

		if best == 0 || active && !bestActive || active == bestActive && id < best {
			best, bestActive = id, active
		}
	}

	return best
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

			history = history.moveTo(host)
		}

		hosts[svc.ID] = history

		if host == 0 {
			continue
		}

		vips[host] = append(vips[host], addrs...)
		served = append(served, ServedService{
			Name:        svc.Name,
			Addrs:       addrs,
			Ports:       svc.Ports,
			Host:        host,
			FormerHosts: history.former,
		})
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
	sameHost := func(a, b ServedService) bool {
		return a.Host == b.Host && slices.Equal(a.Addrs, b.Addrs)
	}

	return served, !slices.EqualFunc(prev.services, served, sameHost)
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

// serviceAt orders Services by name, as snapshots list them.
func serviceAt(v ServedService, name tailcfg.ServiceName) int {
	return cmp.Compare(v.Name, name)
}
