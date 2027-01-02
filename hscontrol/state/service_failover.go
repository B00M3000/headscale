package state

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"tailscale.com/util/set"
)

// Which of several machines serves a Service, and what becomes of the one
// before. It stays with its host for as long as that one is connected, answers
// and does not drain it, since each move ends connections. The next one is
// chosen as the router of a subnet is: the oldest session, then the lowest ID.
//
// A client sends everything for one address to one machine, whatever the
// connection. So a drain goes by node: those that had the Service when it
// began stay with the draining host, which alone knows their connections, and
// all others go to the new one.

// serviceReturnTime is how long after a start the last host of a Service has
// to come back before another one takes over. A client waits up to half a
// minute between two tries, a little more with its jitter.
const serviceReturnTime = time.Minute

// failover is the part of [serviceStore] that outlives one choice.
type failover struct {
	// restored is who served each Service before the start, by its ID. It is
	// set once. Until such a machine is heard, it offers what it did.
	restored map[uint64]types.NodeID
	// waiting is set for [serviceReturnTime] after the start.
	waiting atomic.Bool

	// silent holds the machines that did not answer the prober, with the
	// session it asked; a new session is a new chance. mu of the serviceStore
	// guards it. It is not [types.Node.Unhealthy], which moves subnet routes.
	silent map[types.NodeID]uint64

	// saveMu guards unsaved, the hosts that changed since the last save, by
	// the ID of the Service. closed drops any later one.
	saveMu  sync.Mutex
	unsaved map[uint64]types.NodeID
	closed  bool
	// wake has room for one: that there is something to save.
	wake chan struct{}
}

// lastHosts is who served each Service before the start, as the first
// decision needs it. Call it once, before the State is shared.
func (l *serviceStore) lastHosts() map[uint64]hostHistory {
	l.mu.RLock()
	defer l.mu.RUnlock()

	hosts := make(map[uint64]hostHistory, len(l.byLabel))
	l.restored = make(map[uint64]types.NodeID)
	l.unsaved = make(map[uint64]types.NodeID)
	l.wake = make(chan struct{}, 1)

	for _, svc := range l.byLabel {
		if svc.LastHostID != 0 {
			hosts[svc.ID] = hostHistory{current: svc.LastHostID}
			l.restored[svc.ID] = svc.LastHostID
		}
	}

	l.waiting.Store(len(hosts) > 0)

	return hosts
}

// startServiceFailover saves from now on who serves each Service, and ends the
// wait for the last hosts in time. The returned stop saves what is left.
func (s *State) startServiceFailover() func() {
	l := s.serviceStore
	if l == nil {
		return func() {}
	}

	timer := time.AfterFunc(serviceReturnTime, func() {
		if l.waiting.CompareAndSwap(true, false) {
			s.servicesChanged()
		}
	})

	done := make(chan struct{})

	var saver sync.WaitGroup

	saver.Go(func() {
		for {
			select {
			case <-l.wake:
				l.saveHosts()
			case <-done:
				return
			}
		}
	})

	return sync.OnceFunc(func() {
		timer.Stop()

		l.saveMu.Lock()
		l.closed = true
		l.saveMu.Unlock()

		close(done)
		saver.Wait()
		l.saveHosts()
	})
}

// saveHost remembers to save who serves a Service. It never waits for the
// database: the NodeStore's writer calls it.
func (l *serviceStore) saveHost(service uint64, host types.NodeID) {
	l.saveMu.Lock()
	defer l.saveMu.Unlock()

	if l.closed {
		return
	}

	l.unsaved[service] = host

	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *serviceStore) saveHosts() {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	l.saveMu.Lock()
	hosts := l.unsaved
	l.unsaved = make(map[uint64]types.NodeID)
	l.saveMu.Unlock()

	if len(hosts) == 0 {
		return
	}

	err := l.db.SaveHosts(hosts)
	if err == nil {
		return
	}

	log.Error().
		Err(err).
		Msg("who serves the services was not saved; after a restart another node may serve one")

	// The next change tries again. What changed since is newer.
	l.saveMu.Lock()
	defer l.saveMu.Unlock()

	maps.Copy(hosts, l.unsaved)
	l.unsaved = hosts
}

// standing is how well a machine that may serve can be reached.
type standing int

const (
	// standingOffline has no session with Headscale.
	standingOffline standing = iota
	// standingSilent has one, and did not answer the prober.
	standingSilent
	standingAnswers
)

// standing tells how well node can be reached. The caller holds mu.
func (l *serviceStore) standing(node *types.Node) standing {
	switch session, silent := l.silent[node.ID]; {
	case !node.Online():
		return standingOffline
	case silent && session == node.SessionEpoch:
		return standingSilent
	default:
		return standingAnswers
	}
}

// awaited reports whether node served svc before the start, has not connected
// since, and still has time to.
func (l *serviceStore) awaited(svc *storedService, node *types.Node) bool {
	return l.waiting.Load() && node.SessionEpoch == 0 && l.restored[svc.ID] == node.ID
}

// candidate is a machine that may serve a Service.
type candidate struct {
	id       types.NodeID
	standing standing
	active   bool
	current  bool
	since    time.Time
}

// rank puts a machine that answers and takes new connections first, then one
// that answers and drains, and then any that is connected.
func (c candidate) rank() int {
	if c.standing == standingAnswers && c.active {
		return int(standingAnswers) + 1
	}

	return int(c.standing)
}

// compareCandidates orders the better one first. No two are equal.
func compareCandidates(a, b candidate) int {
	return cmp.Or(
		cmp.Compare(b.rank(), a.rank()),
		trueFirst(a.current, b.current),
		trueFirst(a.active, b.active),
		a.since.Compare(b.since),
		cmp.Compare(a.id, b.id),
	)
}

func trueFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	default:
		return 1
	}
}

// pick returns the one machine that new visitors of svc go to, or 0 when none
// may serve it. With none connected, the last one keeps it: the name still
// resolves, and nobody has to be told when that machine is back. The caller
// holds mu.
func (l *serviceStore) pick(
	svc *storedService,
	nodes map[types.NodeID]types.Node,
) types.NodeID {
	var best candidate

	for id := range svc.approvals {
		node, exists := nodes[id]
		if !exists {
			continue
		}

		active, ok := l.mayServe(svc, &node)
		if !ok {
			continue
		}

		c := candidate{
			id:       id,
			standing: l.standing(&node),
			active:   active,
			current:  id == l.hosts[svc.ID].current,
		}

		switch {
		case c.standing != standingOffline:
			c.since = node.SessionStart
		case l.awaited(svc, &node):
			c.standing = standingAnswers
		}

		if best.id == 0 || compareCandidates(c, best) < 0 {
			best = c
		}
	}

	return best.id
}

// follow is h after svc went to host, or stayed there. When the machine
// before only drains svc, every connected node that had it stays with that
// machine. Each leaves when it loses its connection to Headscale, and all do
// when that machine may not serve svc any more, goes offline or does not
// answer. The caller holds mu.
func (l *serviceStore) follow(
	svc *storedService,
	h hostHistory,
	host types.NodeID,
	nodes map[types.NodeID]types.Node,
) hostHistory {
	next := h

	if h.current != host {
		next = h.moveTo(host)

		if l.keeps(svc, h.current, nodes) {
			next.kept = l.withVisitorsOf(h, nodes)
		}
	}

	if len(next.kept) == 0 {
		return next
	}

	// Machines that still have a visitor.
	visited := make(set.Set[types.NodeID])
	kept := make(map[types.NodeID]types.NodeID, len(next.kept))

	if host != 0 {
		for id, to := range next.kept {
			node, exists := nodes[id]
			if exists && id != host && id != to && to != host &&
				node.Online() && l.keeps(svc, to, nodes) {
				kept[id] = to

				visited.Add(to)
			}
		}
	}

	for id := range visited {
		kept[id] = id
	}

	// The same map if nothing changed, as snapshots share it.
	if !maps.Equal(kept, next.kept) {
		next.kept = kept
	}

	return next
}

// keeps reports whether the machine id can go on with the connections to svc
// that it has. The caller holds mu.
func (l *serviceStore) keeps(
	svc *storedService,
	id types.NodeID,
	nodes map[types.NodeID]types.Node,
) bool {
	node, exists := nodes[id]
	if !exists {
		return false
	}

	_, ok := l.mayServe(svc, &node)

	return ok && l.standing(&node) == standingAnswers
}

// withVisitorsOf is h.kept with every node that may have a connection to the
// host of h: the connected ones that can reach it, for a Service or else. The
// caller leaves out those that are gone.
func (l *serviceStore) withVisitorsOf(
	h hostHistory,
	nodes map[types.NodeID]types.Node,
) map[types.NodeID]types.NodeID {
	kept := maps.Clone(h.kept)
	if kept == nil {
		kept = make(map[types.NodeID]types.NodeID)
	}

	// The snapshot before this batch. A node that comes with the batch has no
	// connection yet.
	for _, id := range l.nodes.Snapshot().peersByNode[h.current] {
		node, exists := nodes[id]
		if _, elsewhere := kept[id]; exists && !elsewhere && node.Online() {
			kept[id] = h.current
		}
	}

	return kept
}

// holders returns the machines that have the addresses, in order.
func (h hostHistory) holders() []types.NodeID {
	ids := make([]types.NodeID, 0, 1)
	if h.current != 0 {
		ids = append(ids, h.current)
	}

	for _, id := range h.kept {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}

	slices.Sort(ids)

	return ids
}

// sharedHosts returns the connected machines that may serve each Service,
// under its first address, for those Services that more than one may serve. A
// lone machine is in it only while it does not answer, so that it is asked
// again.
func (l *serviceStore) sharedHosts() map[netip.Prefix][]types.NodeID {
	if l == nil {
		return nil
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	nodes := l.nodes.Snapshot().nodesByID
	shared := make(map[netip.Prefix][]types.NodeID)

	for _, svc := range l.byLabel {
		var (
			ids    []types.NodeID
			silent bool
		)

		for _, id := range slices.Sorted(maps.Keys(svc.approvals)) {
			node, exists := nodes[id]
			if !exists || !node.Online() {
				continue
			}

			_, ok := l.mayServe(svc, &node)
			if !ok {
				continue
			}

			ids = append(ids, id)
			silent = silent || l.standing(&node) == standingSilent
		}

		addrs := svc.IPs()
		if len(addrs) > 0 && (len(ids) > 1 || silent) {
			shared[netip.PrefixFrom(addrs[0], addrs[0].BitLen())] = ids
		}
	}

	return shared
}

// hostsProbed takes in what the prober found of the machines in shared, and
// moves Services accordingly. It forgets any other machine.
func (s *State) hostsProbed(
	shared map[netip.Prefix][]types.NodeID,
	verdicts map[types.NodeID]HealthVerdict,
) {
	if s.serviceStore != nil && s.serviceStore.hear(shared, verdicts) {
		s.servicesChanged()
	}
}

// hear is [State.hostsProbed], and reports whether anything changed.
func (l *serviceStore) hear(
	shared map[netip.Prefix][]types.NodeID,
	verdicts map[types.NodeID]HealthVerdict,
) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	silent := make(map[types.NodeID]uint64)

	for _, ids := range shared {
		for _, id := range ids {
			session, before := l.silent[id]

			switch v, judged := verdicts[id]; {
			case judged && !v.Healthy:
				silent[id] = v.Session
			case !judged && before:
				silent[id] = session
			}
		}
	}

	if maps.Equal(silent, l.silent) {
		return false
	}

	for id := range silent {
		if _, before := l.silent[id]; !before {
			log.Warn().
				Uint64(zf.NodeID, id.Uint64()).
				Msg("a node that shares a service is connected and does not answer")
		}
	}

	l.silent = silent

	return true
}
