package state

import (
	"cmp"
	"slices"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
)

// Services and the policy meet here: the addresses that `svc:` stands for in
// a rule, and the hosts that autoApprovers.services approves.

// addresses returns every Service with its addresses, for the policy.
func (l *serviceStore) addresses() policyv2.Services {
	if l == nil {
		return nil
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	services := make(policyv2.Services, len(l.byLabel))
	for _, svc := range l.byLabel {
		services[svc.Name] = svc.IPs()
	}

	return services
}

// updatePolicy gives the policy the Services of now. The caller holds writeMu,
// so an older set never comes after a newer one.
func (l *serviceStore) updatePolicy() error {
	changed, err := l.polMan.SetServices(l.addresses())
	if err != nil {
		log.Error().
			Err(err).
			Msg("the policy cannot be compiled with the services that changed; its rules stay as they were")

		return err
	}

	if changed {
		l.nodes.RebuildPeerMaps()
	}

	return nil
}

// autoApproveServices approves the nodes, or every node if none is given, as
// hosts of the Services they offer and autoApprovers.services lets them host.
// It looks at what is so now, not at what changed, so it may run after any
// change: of an offer, a Service, the policy, or a node's tags, expiry or
// approval. A decision that exists stays, an admin's withdrawal too: unlike
// the announced routes of a node, its offers are forgotten in a restart, and
// each would come back as a new one.
func (s *State) autoApproveServices(ids ...types.NodeID) {
	if s.serviceStore != nil && s.autoApprove(ids) {
		s.servicesChanged()
	}
}

// lockWrites keeps every write to Services, automatic approvals too, waiting
// until the returned function is called.
func (l *serviceStore) lockWrites() func() {
	if l == nil {
		return func() {}
	}

	l.writeMu.Lock()

	return l.writeMu.Unlock
}

// autoApprove is [State.autoApproveServices], and reports whether it approved
// a node.
func (s *State) autoApprove(ids []types.NodeID) bool {
	l := s.serviceStore

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	if len(ids) == 0 {
		for _, node := range s.nodeStore.ListNodes().All() {
			if node.IsTagged() {
				ids = append(ids, node.ID())
			}
		}
	}

	approved := false
	for _, id := range ids {
		approved = s.autoApproveLocked(id) || approved
	}

	return approved
}

// autoApproveLocked is [State.autoApprove] for one node. The caller holds
// writeMu; a delete of the node waits for it in forget.
func (s *State) autoApproveLocked(id types.NodeID) bool {
	node, ok := s.nodeStore.GetNode(id)
	if !ok || !node.IsTagged() || node.IsExpired() || !node.Approved() ||
		node.MachineKey().IsZero() {
		return false
	}

	offered, _ := s.services.offered(id)
	approved := false

	for name, active := range offered {
		if !active || !s.polMan.NodeCanHostService(node, name) {
			continue
		}

		svc, ok := s.serviceStore.lookup(name)
		if !ok {
			continue
		}

		// One for another machine, which had the ID before, is void.
		a, decided := svc.approvals[id]
		if decided && a.MachineKey == node.MachineKey() {
			continue
		}

		err := s.serviceStore.saveApproval(svc, types.ServiceApproval{
			NodeID:     id,
			MachineKey: node.MachineKey(),
			Auto:       true,
		})
		if err != nil {
			log.Error().
				Err(err).
				EmbedObject(node).
				Str(logService, name.String()).
				Msg("a node was not approved to host a service automatically; its next report tries again")

			continue
		}

		approved = true

		log.Info().
			EmbedObject(node).
			Str(logService, name.String()).
			Msg("node approved to host a service automatically")
	}

	return approved
}

// settleServiceOffers brings the approvals of a node up to what it answered or
// reported. A Service it stopped offering loses an automatic approval, as an
// auto-approved route does that is no longer announced, and the withdrawal of
// one; the approval of an admin stays. While the node is offline, or has not
// answered yet, nothing is known to have stopped.
func (s *State) settleServiceOffers(id types.NodeID) {
	l := s.serviceStore
	if l == nil {
		return
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	offered, ok := s.services.offered(id)
	if !ok {
		return
	}

	for _, svc := range l.decidedFor(id) {
		_, listed := offered[svc.Name]
		if a := svc.approvals[id]; listed || (!a.Auto && !a.Withdrawn) {
			continue
		}

		err := l.dropApproval(svc, id)
		if err != nil {
			log.Error().
				Err(err).
				Uint64(zf.NodeID, id.Uint64()).
				Str(logService, svc.Name.String()).
				Msg("removing the automatic approval of a node that stopped offering a service")
		}
	}

	s.autoApproveLocked(id)
}

// decidedFor returns the Services with an approval or a withdrawal of the
// node.
func (l *serviceStore) decidedFor(id types.NodeID) []*storedService {
	l.mu.RLock()
	defer l.mu.RUnlock()

	var decided []*storedService

	for _, svc := range l.byLabel {
		if _, ok := svc.approvals[id]; ok {
			decided = append(decided, svc)
		}
	}

	slices.SortFunc(decided, func(a, b *storedService) int {
		return cmp.Compare(a.ID, b.ID)
	})

	return decided
}

// dropApproval removes what was decided about the node and svc. The caller
// holds writeMu.
func (l *serviceStore) dropApproval(svc *storedService, id types.NodeID) error {
	err := l.db.DeleteApproval(svc.ID, id)
	if err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	delete(svc.approvals, id)

	return nil
}
