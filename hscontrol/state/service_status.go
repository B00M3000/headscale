package state

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

// What an admin sees of the Services: each with every machine that is approved
// for it or offers it, read from one snapshot of the nodes.

// ServiceApprovalLevel is who let a machine host a Service, in the words of
// Tailscale's API.
type ServiceApprovalLevel string

const (
	ServiceNotApproved    ServiceApprovalLevel = "not-approved"
	ServiceApprovedAuto   ServiceApprovalLevel = "approved:auto"
	ServiceApprovedManual ServiceApprovalLevel = "approved:manual"
)

// ServiceOffer is what a machine last said of a Service.
type ServiceOffer string

const (
	ServiceOfferActive ServiceOffer = "active"
	// ServiceOfferDraining is a machine that keeps the connections it has and
	// should get no new ones.
	ServiceOfferDraining ServiceOffer = "draining"
	ServiceOfferNone     ServiceOffer = "none"
	// ServiceOfferUnknown is a machine that offers some Services and has not
	// said which since the server started.
	ServiceOfferUnknown ServiceOffer = "unknown"
)

// ServiceObstacle is why a machine cannot serve any Service, approved or not.
type ServiceObstacle string

const (
	ServiceHostUntagged    ServiceObstacle = "untagged"
	ServiceHostExpired     ServiceObstacle = "expired"
	ServiceHostNotApproved ServiceObstacle = "deviceNotApproved"
)

// ServiceHostState is what a machine is to a Service now.
type ServiceHostState string

const (
	// ServiceHostServing is the one machine that new visitors go to. It is
	// connected, and answered when it was last asked.
	ServiceHostServing ServiceHostState = "serving"
	// ServiceHostStandby can take over.
	ServiceHostStandby ServiceHostState = "standby"
	// ServiceHostDraining wants no new connections, and another machine
	// serves. It keeps its Visitors.
	ServiceHostDraining ServiceHostState = "draining"
	// ServiceHostNotAnswering is connected and did not answer when asked.
	ServiceHostNotAnswering ServiceHostState = "notAnswering"
	ServiceHostOffline      ServiceHostState = "offline"
	// ServiceHostNotReady is not approved, does not offer the Service, or has
	// an obstacle.
	ServiceHostNotReady ServiceHostState = "notReady"
)

// ServiceStatus is a Service with its machines. One that machines offer and
// nobody defined has only its name and Hosts.
type ServiceStatus struct {
	types.Service

	// NameHolder is the node that has the Service's name instead of it, if it
	// is valid, and NameIsRecord is set when an extra DNS record has it. A
	// Service without its name is not served.
	NameHolder   types.NodeView
	NameIsRecord bool

	// Hosts are the nodes that something was decided about or that offer the
	// Service, by ID.
	Hosts []ServiceHost
}

// ServiceHost is a machine that is approved for a Service, or offers it.
type ServiceHost struct {
	Node     types.NodeView
	Approval ServiceApprovalLevel

	// Withdrawn is set when an admin took the approval back, which keeps the
	// policy from giving one while the machine offers the Service.
	Withdrawn bool

	Offer ServiceOffer
	// Ports are those the machine reports to listen on.
	Ports []tailcfg.ProtoPortRange

	Obstacles []ServiceObstacle

	State ServiceHostState
	// Visitors are the nodes that still go to a machine which drains the
	// Service, because they had it when that began.
	Visitors []types.NodeID
}

// Serving reports whether new visitors go to the machine and it is there for
// them.
func (h ServiceHost) Serving() bool { return h.State == ServiceHostServing }

// serviceOffer is one machine's offer of one Service.
type serviceOffer struct {
	node types.NodeView
	svc  *tailcfg.VIPService
}

// ServicesEnabled reports whether services.enabled is set.
func (s *State) ServicesEnabled() bool { return s.serviceStore != nil }

// ServicesStatus returns every Service, and every Service that a machine
// offers and nobody defined, each by name. Both are empty with Services off.
func (s *State) ServicesStatus() ([]ServiceStatus, []ServiceStatus) {
	l := s.serviceStore
	if l == nil {
		return nil, nil
	}

	defined, undefined := l.statuses()
	for i := range defined {
		s.onlyVisitors(&defined[i])
	}

	return defined, undefined
}

// onlyVisitors takes those nodes out of the Visitors of svc that have no access
// to it. The caller does not hold mu, which the policy may wait for.
func (s *State) onlyVisitors(svc *ServiceStatus) {
	for i := range svc.Hosts {
		host := &svc.Hosts[i]
		host.Visitors = slices.DeleteFunc(host.Visitors, func(id types.NodeID) bool {
			node, ok := s.nodeStore.GetNode(id)

			return !ok || !slices.ContainsFunc(
				s.ServicesFor(node),
				func(v ServedService) bool {
					return v.Name == svc.Name && v.Host == host.Node.ID()
				},
			)
		})
	}
}

// statuses is [State.ServicesStatus] with every Visitor there may be.
func (l *serviceStore) statuses() ([]ServiceStatus, []ServiceStatus) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	snap := l.nodes.Snapshot()
	offers := l.lists.byService(snap)
	names := namesIn(snap)

	defined := make([]ServiceStatus, 0, len(l.byLabel))
	for _, label := range slices.Sorted(maps.Keys(l.byLabel)) {
		defined = append(defined, l.status(l.byLabel[label], snap, names, offers[label]))
	}

	var undefined []ServiceStatus

	for _, label := range slices.Sorted(maps.Keys(offers)) {
		if _, ok := l.byLabel[label]; ok {
			continue
		}

		status := ServiceStatus{
			Name: tailcfg.ServiceName("svc:" + label),
		}
		for _, o := range offers[label] {
			status.Hosts = append(status.Hosts, newServiceHost(o.node, o.svc))
		}

		sortHosts(status.Hosts)

		undefined = append(undefined, status)
	}

	return defined, undefined
}

// ServiceStatus returns the Service called name, in any case, and false if
// nobody defined it.
func (s *State) ServiceStatus(name tailcfg.ServiceName) (ServiceStatus, bool) {
	if s.serviceStore == nil {
		return ServiceStatus{}, false
	}

	svc, ok := s.serviceStore.statusOf(name)
	if ok {
		s.onlyVisitors(&svc)
	}

	return svc, ok
}

// statusOf is [State.ServiceStatus] with every Visitor there may be.
func (l *serviceStore) statusOf(name tailcfg.ServiceName) (ServiceStatus, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	label := strings.ToLower(name.WithoutPrefix())

	svc, ok := l.byLabel[label]
	if !ok {
		return ServiceStatus{}, false
	}

	snap := l.nodes.Snapshot()

	return l.status(svc, snap, namesIn(snap), l.lists.byService(snap)[label]), true
}

// namesIn returns the node that has each name.
func namesIn(snap *Snapshot) map[string]types.NodeView {
	names := make(map[string]types.NodeView, len(snap.allNodes))
	for _, node := range snap.allNodes {
		names[strings.ToLower(node.GivenName())] = node
	}

	return names
}

// status describes svc as snap has it. The caller holds mu.
func (l *serviceStore) status(
	svc *storedService,
	snap *Snapshot,
	names map[string]types.NodeView,
	offers []serviceOffer,
) ServiceStatus {
	label := svc.Name.WithoutPrefix()
	out := ServiceStatus{
		Service:      svc.Clone(),
		NameHolder:   names[label],
		NameIsRecord: isExtraRecord(l.cfg, label),
	}

	hosts := make(map[types.NodeID]ServiceHost, len(offers)+len(svc.approvals))
	for _, o := range offers {
		hosts[o.node.ID()] = newServiceHost(o.node, o.svc)
	}

	for id, a := range svc.approvals {
		node, ok := snap.nodeViewsByID[id]
		// One for another machine, which had the ID before, is void.
		if !ok || node.MachineKey() != a.MachineKey {
			continue
		}

		host, offered := hosts[id]
		if !offered {
			host = newServiceHost(node, nil)
			if l.lists.unknown(node) {
				host.Offer = ServiceOfferUnknown
			}
		}

		switch {
		case a.Withdrawn:
			host.Withdrawn = true
		case a.Auto:
			host.Approval = ServiceApprovedAuto
		default:
			host.Approval = ServiceApprovedManual
		}

		hosts[id] = host
	}

	// Who serves it is of snap. A write that is not in there yet counts
	// already: nothing serves without an approval or its name.
	var served ServedService

	at, ok := slices.BinarySearchFunc(snap.services, svc.Name, serviceAt)
	if ok && !out.NameHolder.Valid() && !out.NameIsRecord &&
		slices.Equal(snap.services[at].Addrs, svc.IPs()) {
		served = snap.services[at]
	}

	for id, host := range hosts {
		node := snap.nodesByID[id]
		host.State = l.stateOf(svc, host, &node, served.Host == id)

		if host.State == ServiceHostDraining {
			for visitor, to := range served.kept {
				if to == id && visitor != id {
					host.Visitors = append(host.Visitors, visitor)
				}
			}

			slices.Sort(host.Visitors)
		}

		out.Hosts = append(out.Hosts, host)
	}

	sortHosts(out.Hosts)

	return out
}

// stateOf is what host, which is node, is to svc, and chosen whether new
// visitors go there. The caller holds mu.
func (l *serviceStore) stateOf(
	svc *storedService,
	host ServiceHost,
	node *types.Node,
	chosen bool,
) ServiceHostState {
	offers := host.Offer == ServiceOfferActive || host.Offer == ServiceOfferDraining ||
		host.Offer == ServiceOfferUnknown && l.restored[svc.ID] == node.ID

	if host.Approval == ServiceNotApproved || len(host.Obstacles) > 0 || !offers {
		return ServiceHostNotReady
	}

	switch l.standing(node) {
	case standingOffline:
		return ServiceHostOffline
	case standingSilent:
		return ServiceHostNotAnswering
	case standingAnswers:
	}

	switch {
	case chosen:
		return ServiceHostServing
	case host.Offer == ServiceOfferDraining:
		return ServiceHostDraining
	default:
		return ServiceHostStandby
	}
}

func sortHosts(hosts []ServiceHost) {
	slices.SortFunc(hosts, func(a, b ServiceHost) int {
		return cmp.Compare(a.Node.ID(), b.Node.ID())
	})
}

// newServiceHost is node without an approval, with svc as it offers it, or nil.
func newServiceHost(node types.NodeView, svc *tailcfg.VIPService) ServiceHost {
	host := ServiceHost{
		Node:     node,
		Approval: ServiceNotApproved,
		Offer:    ServiceOfferNone,
		State:    ServiceHostNotReady,
	}

	if svc != nil {
		host.Offer = ServiceOfferDraining
		if svc.Active {
			host.Offer = ServiceOfferActive
		}

		host.Ports = slices.Clone(svc.Ports)
	}

	// The checks of [serviceStore.mayServe].
	if !node.IsTagged() {
		host.Obstacles = append(host.Obstacles, ServiceHostUntagged)
	}

	if node.IsExpired() {
		host.Obstacles = append(host.Obstacles, ServiceHostExpired)
	}

	if !node.Approved() {
		host.Obstacles = append(host.Obstacles, ServiceHostNotApproved)
	}

	return host
}

// byService returns every offer of the nodes of snap, by the DNS label of the
// Service. It counts what [serviceLists.offers] does. The entries are shared;
// nothing changes them.
func (l *serviceLists) byService(snap *Snapshot) map[string][]serviceOffer {
	l.mu.Lock()
	defer l.mu.Unlock()

	offers := make(map[string][]serviceOffer)

	for id, list := range l.lists {
		node, ok := snap.nodeViewsByID[id]
		if !ok || !reportsServices(node) {
			continue
		}

		for _, svc := range list.Services {
			label := strings.ToLower(svc.Name.WithoutPrefix())
			offers[label] = append(offers[label], serviceOffer{node, svc})
		}
	}

	return offers
}

// unknown reports whether the node offers Services and never said which.
func (l *serviceLists) unknown(node types.NodeView) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	_, answered := l.lists[node.ID()]

	return !answered && reportsServices(node)
}

func reportsServices(node types.NodeView) bool {
	return node.Hostinfo().Valid() && node.Hostinfo().ServicesHash() != ""
}
