package state

import (
	"slices"
	"sync"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"tailscale.com/util/set"
)

// Which nodes may get the certificate of a Service. [types.NodeView.CertDomains]
// has the rest of the decision, and asks [serviceStore.hostable] each time, so
// a node that may no longer host a Service is refused from then on. What is
// here beside that tells such a node, which is a courtesy: it stops asking.

// hostable returns the DNS labels of the Services that node may host and that
// have their name, in order. Whether the node offers them does not count: it
// needs the certificate when its first visitor comes. It is safe for
// concurrent use.
func (l *serviceStore) hostable(node types.NodeView) []string {
	if !node.Valid() || !node.IsTagged() {
		return nil
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	var labels []string

	for label, svc := range l.byLabel {
		if l.mayHost(svc, node) && l.hasItsName(label) {
			labels = append(labels, label)
		}
	}

	slices.Sort(labels)

	return labels
}

// hasItsName reports whether the Service called label has its name, and no
// node or extra DNS record does.
func (l *serviceStore) hasItsName(label string) bool {
	held := l.heldLabels.Load()

	return held != nil && !(*held)[label] && !isExtraRecord(l.cfg, label)
}

// serviceCerts remembers the Services each node was last told it may get a
// certificate for.
type serviceCerts struct {
	mu   sync.Mutex
	last map[types.NodeID][]string
}

// drainServiceCerts returns the nodes for which that differs from the last
// call. Each needs its DNS config again, which has the names, and no write has
// to know whom it concerns. Only nodes approved for a Service cost anything.
// What else decides about a certificate, the extra DNS records and the node's
// own name, sends the DNS config itself.
func (s *State) drainServiceCerts() []types.NodeID {
	if s.serviceStore == nil || !s.cfg.DNSConfig.Certificates.Enabled {
		return nil
	}

	c := &s.serviceCerts

	c.mu.Lock()
	defer c.mu.Unlock()

	var changed []types.NodeID

	// Read under mu, so an older answer never comes after a newer one.
	now := make(map[types.NodeID][]string)

	for id := range s.serviceStore.approvedNodes() {
		node, ok := s.nodeStore.GetNode(id)
		if !ok {
			continue
		}

		labels := s.serviceStore.hostable(node)
		if len(labels) == 0 {
			continue
		}

		now[id] = labels

		if slices.Equal(labels, c.last[id]) {
			continue
		}

		changed = append(changed, id)

		if _, ok := node.CertDomain(s.cfg); !ok {
			log.Warn().
				Uint64(zf.NodeID, id.Uint64()).
				Str(zf.NodeName, node.GivenName()).
				Strs("services", labels).
				Msg("node may host services, but not over HTTPS: its own name cannot have a certificate; rename the node")
		}
	}

	for id := range c.last {
		if _, ok := now[id]; !ok {
			changed = append(changed, id)
		}
	}

	c.last = now

	return changed
}

// approvedNodes returns every node approved for a Service, able to host it or
// not.
func (l *serviceStore) approvedNodes() set.Set[types.NodeID] {
	l.mu.RLock()
	defer l.mu.RUnlock()

	ids := make(set.Set[types.NodeID])

	for _, svc := range l.byLabel {
		for id, a := range svc.approvals {
			if !a.Withdrawn {
				ids.Add(id)
			}
		}
	}

	return ids
}
