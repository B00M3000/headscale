package state

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/set"
)

// connect opens one session for each node, in order, so the first has the
// oldest.
func (l *serviceLab) connect(nodes ...types.NodeView) {
	l.t.Helper()

	for _, node := range nodes {
		_, epoch := l.Connect(node.ID())
		require.NotZero(l.t, epoch)
	}
}

// leave ends the one session of a node, after the wait for a reconnect.
func (l *serviceLab) leave(node types.NodeView) {
	l.t.Helper()

	_, err := l.Disconnect(node.ID(), 0)
	require.NoError(l.t, err)
}

// goesTo returns the machine that svc:web leads the node to, 0 for none.
func (l *serviceLab) goesTo(node types.NodeView) types.NodeID {
	l.t.Helper()

	now, ok := l.GetNodeByID(node.ID())
	require.True(l.t, ok)

	for _, svc := range l.ServicesFor(now) {
		if svc.Name == "svc:web" {
			return svc.Host
		}
	}

	return 0
}

// states is what ServiceStatus says of each host of svc:web.
func (l *serviceLab) states() map[string]ServiceHostState {
	l.t.Helper()
	l.seen()

	svc, _ := l.ServiceStatus("svc:web")
	states := make(map[string]ServiceHostState, len(svc.Hosts))

	for _, h := range svc.Hosts {
		states[h.Node.GivenName()] = h.State
	}

	return states
}

// newFailoverLab is newHostLab with the hosts a and b, a serving, and a
// machine that visits. All are connected.
func newFailoverLab(t *testing.T) (*serviceLab, types.NodeView, types.NodeView, types.NodeView) {
	t.Helper()

	l, nodes := newHostLab(t, "a", "b")
	viewer := l.join("viewer")
	l.connect(nodes[0], nodes[1], viewer)
	require.Equal(t, nodes[0].ID(), l.servedBy("svc:web"))

	return l, nodes[0], nodes[1], viewer
}

// prober asks the nodes that share something, as the server does. Those in
// dead do not answer.
func (l *serviceLab) prober(dead *set.Set[types.NodeID]) func() {
	p := NewHAHealthProber(
		l.State,
		types.HARouteConfig{ProbeInterval: time.Minute, ProbeTimeout: 20 * time.Millisecond},
		"http://unused",
		func(id types.NodeID) bool {
			node, ok := l.GetNodeByID(id)

			return ok && node.Online()
		},
	)

	return func() {
		p.ProbeOnce(l.t.Context(), func(cs ...change.Change) {
			for _, c := range cs {
				if c.PingRequest == nil || dead.Contains(c.TargetNode) {
					continue
				}

				_, id, _ := strings.Cut(c.PingRequest.URL, "id=")
				l.CompletePing(id)
			}
		})
	}
}

// TestServiceFailover: another machine takes over when the host is gone for
// good, keeps the Service when that one returns, and the node that visits is
// told of both in one change.
func TestServiceFailover(t *testing.T) {
	l, a, b, viewer := newFailoverLab(t)

	// A reconnect within the grace overlaps, or comes before the release.
	l.connect(a)
	l.leave(a)
	require.Equal(t, a.ID(), l.servedBy("svc:web"), "a short reconnect")

	domains := func() [][]string {
		return [][]string{l.serviceStore.hostable(a), l.serviceStore.hostable(b)}
	}
	before := domains()

	sent := l.viewChanges(func() { l.leave(a) })
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
	require.Equal(t, b.ID(), l.goesTo(viewer))
	require.Contains(
		t,
		sent[viewer.ID()],
		fmt.Sprintf("dns self %d %d", a.ID(), b.ID()),
	)
	require.Equal(t, map[string]ServiceHostState{
		"a": ServiceHostOffline, "b": ServiceHostServing,
	}, l.states())
	require.Equal(t, before, domains(), "who may have the certificate")

	l.connect(a)
	require.Equal(t, b.ID(), l.servedBy("svc:web"), "it returns as a standby")
	require.Equal(t, map[string]ServiceHostState{
		"a": ServiceHostStandby, "b": ServiceHostServing,
	}, l.states())

	node, _ := l.GetNodeByID(a.ID())
	require.Empty(t, node.HostedVIPs().AsSlice(), "a has no address of it")
	require.Equal(t, b.ID(), l.goesTo(a), "a is a visitor as any other")

	// With nobody there, the last one keeps the name, and serves nothing.
	l.leave(a)
	l.leave(b)
	require.Equal(t, b.ID(), l.goesTo(viewer))
	require.Equal(t, map[string]ServiceHostState{
		"a": ServiceHostOffline, "b": ServiceHostOffline,
	}, l.states())

	l.connect(a)
	require.Equal(t, a.ID(), l.servedBy("svc:web"), "the first to be there")
	require.Empty(t, l.nodeStore.PrimaryRoutes(), "a Service is no route")
}

// TestServiceFailoverOldestSession: of several that stand by, the one that has
// been connected the longest takes over, as for a subnet.
func TestServiceFailoverOldestSession(t *testing.T) {
	l, nodes := newHostLab(t, "a", "b", "c")
	a, b, c := nodes[0], nodes[1], nodes[2]
	l.connect(a, c, b)

	l.leave(a)
	require.Equal(t, c.ID(), l.servedBy("svc:web"))

	l.leave(c)
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
}

// TestServiceHostDoesNotAnswer: a host that is connected and does not answer
// loses the Service to one that does, stands by once it answers again, and
// keeps its routes all the while.
func TestServiceHostDoesNotAnswer(t *testing.T) {
	l, a, b, viewer := newFailoverLab(t)

	// A route of its own, which no other machine has.
	route := netip.MustParsePrefix("10.9.0.0/24")
	l.nodeStore.UpdateNode(a.ID(), func(n *types.Node) {
		n.Hostinfo.RoutableIPs = []netip.Prefix{route}
		n.ApprovedRoutes = []netip.Prefix{route}
	})

	dead := make(set.Set[types.NodeID])
	probe := l.prober(&dead)

	probe()
	probe()
	require.Equal(t, a.ID(), l.servedBy("svc:web"), "all answer")

	dead.Add(a.ID())
	probe()
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
	require.Equal(t, b.ID(), l.goesTo(viewer))
	require.Equal(t, map[string]ServiceHostState{
		"a": ServiceHostNotAnswering, "b": ServiceHostServing,
	}, l.states())

	// The health of a router is another matter.
	require.True(t, l.IsNodeHealthy(a.ID()))
	require.Equal(
		t,
		map[netip.Prefix]types.NodeID{route: a.ID()},
		l.nodeStore.PrimaryRoutes(),
	)

	dead.Delete(a.ID())
	probe()
	require.Equal(t, b.ID(), l.servedBy("svc:web"), "it stands by")
	require.Equal(t, ServiceHostStandby, l.states()["a"])

	// Nobody answers: no reason to move.
	dead.Add(a.ID())
	dead.Add(b.ID())
	probe()
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
	require.Equal(t, map[string]ServiceHostState{
		"a": ServiceHostNotAnswering, "b": ServiceHostNotAnswering,
	}, l.states())

	// A new session is a new chance, before any check of it.
	l.leave(a)
	l.connect(a)
	require.Equal(t, a.ID(), l.servedBy("svc:web"))

	// Alone and silent, b is asked until it answers.
	l.leave(a)
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
	require.Equal(t, ServiceHostNotAnswering, l.states()["b"])
	dead.Delete(b.ID())
	probe()
	require.Equal(t, ServiceHostServing, l.states()["b"])
	require.Empty(t, l.serviceStore.sharedHosts(), "then nobody is asked")
}

// TestServiceFreshSessionIsNotJudged: a machine that just connected may not
// have set itself up, so one silent check of it says nothing, and the check of
// the other waits for it.
func TestServiceFreshSessionIsNotJudged(t *testing.T) {
	l, a, b, _ := newFailoverLab(t)
	dead := set.Of(a.ID(), b.ID())
	probe := l.prober(&dead)

	probe()
	require.Empty(t, l.serviceStore.silent)

	dead.Delete(b.ID())
	probe()
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
}

// TestServiceDrain: who had the Service when its host began to drain it stays
// there, all others go to the next host, and the addresses leave the first
// when its last visitor does, or it may not serve any more.
func TestServiceDrain(t *testing.T) {
	for name, end := range map[string]func(l *serviceLab, a types.NodeView){
		"cleared": func(l *serviceLab, a types.NodeView) { l.offer(a) },
		"withdrawn": func(l *serviceLab, a types.NodeView) {
			require.NoError(l.t, l.WithdrawServiceHost("svc:web", a.ID()))
		},
		"offline": func(l *serviceLab, a types.NodeView) { l.leave(a) },
		"does not answer": func(l *serviceLab, a types.NodeView) {
			probe := l.prober(new(set.Of(a.ID())))
			probe()
			probe()
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, a, b, viewer := newFailoverLab(t)
			later := l.join("later")

			l.offer(a, "-web")
			require.Equal(t, a.ID(), l.goesTo(viewer), "it had the Service")
			require.Equal(t, a.ID(), l.goesTo(a))
			require.Equal(t, b.ID(), l.goesTo(later), "it was not connected")
			require.Equal(t, b.ID(), l.goesTo(b))
			require.Equal(t, map[string]ServiceHostState{
				"a": ServiceHostDraining, "b": ServiceHostServing,
			}, l.states())

			svc, _ := l.ServiceStatus("svc:web")
			require.Equal(t, []types.NodeID{viewer.ID()}, svc.Hosts[0].Visitors)

			l.connect(later)
			require.Equal(t, b.ID(), l.goesTo(later), "and goes on there")

			sent := l.viewChanges(func() { end(l, a) })
			require.Equal(t, b.ID(), l.goesTo(viewer))
			require.Contains(
				t,
				sent[viewer.ID()],
				fmt.Sprintf("dns self %d %d", a.ID(), b.ID()),
			)
			// It had a as a peer for the Service, though it never went there.
			require.Contains(
				t,
				sent[later.ID()],
				fmt.Sprintf("dns self %d", a.ID()),
			)

			node, _ := l.GetNodeByID(a.ID())
			require.Empty(t, node.HostedVIPs().AsSlice())
		})
	}
}

// TestServiceDrainEndsByItself: a visitor that disconnects has no connection
// left, and the last one takes the addresses with it.
func TestServiceDrainEndsByItself(t *testing.T) {
	l, a, b, viewer := newFailoverLab(t)
	second := l.join("second")
	l.connect(second)
	l.offer(a, "-web")

	l.leave(viewer)
	require.Equal(t, b.ID(), l.goesTo(viewer))
	require.Equal(t, a.ID(), l.goesTo(second))
	l.connect(viewer)
	require.Equal(t, b.ID(), l.goesTo(viewer))

	l.leave(second)
	require.Equal(t, b.ID(), l.goesTo(a), "nobody is left")

	svc, _ := l.ServiceStatus("svc:web")
	require.Equal(t, ServiceHostDraining, svc.Hosts[0].State)
	require.Empty(t, svc.Hosts[0].Visitors)

	// It wants connections again, and waits for its turn.
	l.offer(a, "web")
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
	require.Equal(t, ServiceHostStandby, l.states()["a"])
}

// TestServiceDrainAlone: with no other machine, the one that drains serves on,
// until one comes.
func TestServiceDrainAlone(t *testing.T) {
	l, a, b, viewer := newFailoverLab(t)
	l.leave(b)

	l.offer(a, "-web")
	require.Equal(t, a.ID(), l.servedBy("svc:web"))
	require.Equal(t, ServiceHostServing, l.states()["a"])

	l.connect(b)
	require.Equal(t, b.ID(), l.servedBy("svc:web"))
	require.Equal(t, a.ID(), l.goesTo(viewer))

	// b goes away: the one that drains is better than none.
	l.leave(b)
	require.Equal(t, a.ID(), l.servedBy("svc:web"))
}

// TestServiceDrainInTurn: two hosts drain one after the other, and each keeps
// its own visitors.
func TestServiceDrainInTurn(t *testing.T) {
	l, a, b, first := newFailoverLab(t)
	c := l.joinTagged("c", "tag:web")
	l.offer(c, "web")
	l.connect(c)

	l.offer(a, "-web")

	second := l.join("second")
	l.connect(second)
	l.offer(b, "-web")

	third := l.join("third")
	l.connect(third)

	require.Equal(
		t,
		[]types.NodeID{a.ID(), b.ID(), c.ID()},
		[]types.NodeID{l.goesTo(first), l.goesTo(second), l.goesTo(third)},
	)
	require.Equal(t, c.ID(), l.servedBy("svc:web"))

	svc, _ := l.ServiceStatus("svc:web")
	require.Equal(t, []types.NodeID{first.ID()}, svc.Hosts[0].Visitors)
	require.Equal(t, []types.NodeID{second.ID()}, svc.Hosts[1].Visitors)
}

// stopped starts to save hosts, runs do, and stops as the server does: the
// nodes leave after that.
func (l *serviceLab) stopped(do func(), nodes ...types.NodeView) {
	l.t.Helper()

	stop := l.StartServiceLists(
		func(types.NodeID) bool { return false },
		func(...change.Change) {},
	)

	do()
	stop()

	for _, node := range nodes {
		l.leave(node)
	}
}

// TestServiceHostAfterRestart: the last host is the host from the start on, and
// has some time to return before another one takes over.
func TestServiceHostAfterRestart(t *testing.T) {
	restarted := func(t *testing.T) (*serviceLab, types.NodeView, types.NodeView, types.NodeView) {
		t.Helper()

		l, a, b, viewer := newFailoverLab(t)
		// b serves, which the rules alone would not choose: a has the lower ID.
		l.stopped(func() { l.leave(a); l.connect(a) }, b, a)
		require.Equal(t, a.ID(), l.servedBy("svc:web"), "the last to leave")

		l.restart()
		require.Equal(t, b.ID(), l.goesTo(viewer), "before anybody is back")
		require.Equal(t, ServiceHostOffline, l.states()["b"])

		// The other one is faster.
		l.connect(a)
		l.answer(a, "web")
		require.Equal(t, b.ID(), l.servedBy("svc:web"))

		return l, a, b, viewer
	}

	t.Run("it returns", func(t *testing.T) {
		l, _, b, _ := restarted(t)
		l.connect(b)
		require.Equal(t, ServiceHostServing, l.states()["b"], "before it answered")
		l.answer(b, "web")
		l.serviceStore.waiting.Store(false)
		l.serviceStore.settleHosts()
		require.Equal(t, b.ID(), l.servedBy("svc:web"))
		require.Equal(t, map[string]ServiceHostState{
			"a": ServiceHostStandby, "b": ServiceHostServing,
		}, l.states())
	})

	t.Run("it does not", func(t *testing.T) {
		l, a, _, _ := restarted(t)
		l.serviceStore.waiting.Store(false)
		l.serviceStore.settleHosts()
		require.Equal(t, a.ID(), l.servedBy("svc:web"))
	})

	t.Run("it returns and leaves", func(t *testing.T) {
		l, a, b, _ := restarted(t)
		l.connect(b)
		l.leave(b)
		require.Equal(t, a.ID(), l.servedBy("svc:web"))
	})

	t.Run("it returns and offers something else", func(t *testing.T) {
		l, a, b, _ := restarted(t)
		l.connect(b)
		l.offer(b, "db")
		require.Equal(t, a.ID(), l.servedBy("svc:web"))
	})

	t.Run("it returns and offers nothing", func(t *testing.T) {
		l, a, b, _ := restarted(t)
		l.report(b)
		require.Equal(t, a.ID(), l.servedBy("svc:web"))

		// It is known now, so a new offer counts once it is told.
		l.report(b, "web", "db")
		require.Equal(t, a.ID(), l.servedBy("svc:web"))
	})

	t.Run("its approval was withdrawn", func(t *testing.T) {
		l, a, b, _ := restarted(t)
		require.NoError(t, l.WithdrawServiceHost("svc:web", b.ID()))
		require.Equal(t, a.ID(), l.servedBy("svc:web"))
	})
}

// TestServiceHostSaved: every change of the host is saved, on both databases,
// and the wait ends by a restart alone.
func TestServiceHostSaved(t *testing.T) {
	run := func(t *testing.T, change ...func(*types.Config)) {
		t.Helper()

		l := newServiceLab(t, change...)
		l.setPolicy(webApprover)
		l.create("svc:web")

		a, b := l.joinTagged("a", "tag:web"), l.joinTagged("b", "tag:web")
		stored := func() types.NodeID {
			services, _, err := l.serviceStore.db.Load()
			require.NoError(t, err)

			return services[0].LastHostID
		}

		l.stopped(func() {
			l.connect(b, a)
			l.offer(b, "web")
			l.offer(a, "web")
			require.Eventually(t, func() bool {
				return stored() == b.ID()
			}, 5*time.Second, time.Millisecond)

			// An edit keeps it.
			_, err := l.UpdateService("svc:web", nil)
			require.NoError(t, err)
			require.Equal(t, b.ID(), stored())

			l.leave(b)
		}, a)
		require.Equal(t, a.ID(), stored(), "stop saves the rest")

		l.restart()
		require.Equal(t, a.ID(), l.servedBy("svc:web"))

		// A node that is gone serves nothing, whatever is stored.
		l.stopped(func() {
			_, err := l.DeleteNode(a)
			require.NoError(t, err)
		})
		require.Zero(t, stored())
	}

	t.Run("sqlite", func(t *testing.T) { run(t) })
	t.Run("postgres", func(t *testing.T) {
		cfg := postgresTestConfig(t)
		run(t, func(c *types.Config) { c.Database = cfg.Database })
	})
}

// TestServiceHostSaveFails: what was not saved is saved with the next change.
func TestServiceHostSaveFails(t *testing.T) {
	l, a, b, _ := newFailoverLab(t)
	l.serviceStore.saveHosts()

	repair := l.failWrites("UPDATE", "services")

	l.leave(a)
	l.serviceStore.saveHosts()
	repair()
	l.serviceStore.saveHosts()

	services, _, err := l.serviceStore.db.Load()
	require.NoError(t, err)
	require.Equal(t, b.ID(), services[0].LastHostID)
}

// failoverModel is what the property test knows of a machine.
type failoverModel struct {
	modelHost

	online, silent bool
	since          int
}

func (m failoverModel) may(label string) bool {
	_, listed := m.listed[label]

	return m.exists && m.tagged && m.approved && !m.expired && m.allowed[label] && listed
}

func (m failoverModel) answers() bool { return m.online && !m.expired && !m.silent }

// rank is the documented order, the best first.
func (m failoverModel) rank(label string) int {
	switch {
	case m.answers() && m.listed[label]:
		return 0
	case m.answers():
		return 1
	case m.online && !m.expired:
		return 2
	default:
		return 3
	}
}

// TestRapidServiceFailover runs random joins, approvals, offers, drains,
// disconnects, silences and expiries against a model of the rule. In every
// snapshot: one machine at most serves an address, and it is approved for it;
// one that is connected and may serve does so if there is any; it is the best
// by the rule, and the one before while that is as good. No node that stays
// connected is moved off a machine that could go on, and each is led to one
// machine.
func TestRapidServiceFailover(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		labels := []string{"web", "db"}
		machines := []types.NodeID{1, 2, 3}
		visitors := []types.NodeID{11, 12}
		everybody := slices.Concat(machines, visitors)

		store := newNodeStore(
			nil,
			func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
				peers := map[types.NodeID][]types.NodeID{}

				for _, a := range nodes {
					for _, b := range nodes {
						if a.ID() != b.ID() {
							peers[a.ID()] = append(peers[a.ID()], b.ID())
						}
					}
				}

				return peers
			},
			1,
			time.Hour,
			nil,
		)
		store.Start()

		defer store.Stop()

		l := &serviceStore{
			cfg:     &types.Config{},
			nodes:   store,
			labels:  set.SetOf(labels),
			byLabel: map[string]*storedService{},
		}
		for i, label := range labels {
			l.byLabel[label] = newStoredService(types.Service{
				ID:   uint64(i + 1), //nolint:gosec
				Name: tailcfg.ServiceName("svc:" + label),
				IPv4: new(netip.AddrFrom4([4]byte{100, 64, 9, byte(i + 1)})),
			})
		}

		lists := &serviceLists{lists: map[types.NodeID]ServiceList{}}
		l.serve(lists)

		model := map[types.NodeID]*failoverModel{}
		keys := map[types.NodeID]key.MachinePublic{}
		clock := time.Now()

		for _, id := range everybody {
			keys[id] = key.NewMachine().Public()
			model[id] = &failoverModel{modelHost: modelHost{
				allowed: map[string]bool{}, listed: map[string]bool{},
			}}
		}

		// write brings the stores to the model.
		write := func(id types.NodeID) {
			m := model[id]

			list := ServiceList{}
			for name, active := range m.listed {
				list.Services = append(list.Services, &tailcfg.VIPService{
					Name: tailcfg.ServiceName("svc:" + name), Active: active,
				})
			}

			lists.mu.Lock()
			lists.lists[id] = list
			lists.mu.Unlock()

			l.mu.Lock()
			for label, svc := range l.byLabel {
				svc.approvals[id] = types.ServiceApproval{
					NodeID: id, MachineKey: keys[id], Withdrawn: !m.allowed[label],
				}
			}

			if l.silent == nil {
				l.silent = map[types.NodeID]uint64{}
			}

			delete(l.silent, id)

			if m.silent {
				l.silent[id] = uint64(m.since) //nolint:gosec
			}
			l.mu.Unlock()

			if !m.exists {
				store.DeleteNode(id)

				return
			}

			node := types.Node{
				ID: id, MachineKey: keys[id], NodeKey: key.NewNode().Public(),
				GivenName: fmt.Sprintf("m%d", id), Approved: m.approved,
				Hostinfo:     &tailcfg.Hostinfo{ServicesHash: "some"},
				SessionStart: clock.Add(time.Duration(m.since) * time.Second),
				SessionEpoch: uint64(m.since), //nolint:gosec
				IsOnline:     new(m.online && !m.expired),
			}
			if m.tagged {
				node.Tags = types.Strings{"tag:web"}
			}

			if m.expired {
				node.Expiry = new(clock.Add(-time.Hour))
			}

			store.PutNode(node)
		}

		hosts := map[string]types.NodeID{}
		seen := map[string]map[types.NodeID]types.NodeID{"web": {}, "db": {}}

		for step := range rapid.IntRange(1, 60).Draw(rt, "steps") {
			id := rapid.SampledFrom(everybody).Draw(rt, "machine")
			label := rapid.SampledFrom(labels).Draw(rt, "service")
			m := model[id]

			// A machine that may serve comes up often enough to be lost again.
			switch rapid.SampledFrom([]string{
				"join", "join", "leave", "tag", "device", "expiry", "approval",
				"offer", "drain", "clear", "silent", "session", "session",
			}).Draw(rt, "change") {
			case "join":
				m.exists, m.tagged, m.approved, m.expired = true, true, true, false
				m.allowed[label], m.listed[label] = true, true

				if !m.online {
					m.online, m.silent, m.since = true, false, step+1
				}
			case "leave":
				m.exists, m.online, m.silent = false, false, false
			case "tag":
				m.tagged = !m.tagged
			case "device":
				m.approved = !m.approved
			case "expiry":
				m.expired = !m.expired
			case "approval":
				m.allowed[label] = !m.allowed[label]
			case "offer":
				m.listed[label] = true
			case "drain":
				m.listed[label] = false
			case "clear":
				delete(m.listed, label)
			case "silent":
				m.silent = m.online && !m.silent
			case "session":
				m.online, m.silent = m.exists && !m.online, false
				if m.online {
					m.since = step + 1
				}
			}

			write(id)
			l.settleHosts()

			snap := store.Snapshot()
			require.NoError(rt, oneHostEach(snap))

			for _, label := range labels {
				var served ServedService

				for _, svc := range snap.services {
					if svc.Name.WithoutPrefix() == label {
						served = svc
					}
				}

				before, now := hosts[label], served.Host
				hosts[label] = now

				var best []types.NodeID

				for _, id := range everybody {
					if !model[id].may(label) {
						continue
					}

					if len(best) > 0 {
						old := model[best[0]].rank(label)
						if model[id].rank(label) > old {
							continue
						}

						if model[id].rank(label) < old {
							best = nil
						}
					}

					best = append(best, id)
				}

				for _, id := range served.holders {
					require.True(rt, model[id].may(label), "%d has %s", id, label)
				}

				switch {
				case len(best) == 0:
					require.Zero(rt, now, "%s is served, and nobody may", label)
				case slices.Contains(best, before):
					require.Equal(rt, before, now, "%s moved", label)
				case model[best[0]].rank(label) < 3:
					slices.SortStableFunc(best, func(a, b types.NodeID) int {
						m, n := model[a], model[b]
						if active := trueFirst(m.listed[label], n.listed[label]); active != 0 {
							return active
						}

						return m.since - n.since
					})
					require.Equal(rt, best[0], now, "the rule for %s", label)
				default:
					require.Contains(rt, best, now)
				}

				// Where each node goes, and that it was not moved for nothing.
				for _, id := range everybody {
					view := served.seenBy(id)
					last := seen[label][id]
					seen[label][id] = view.Host

					if now == 0 || last == 0 {
						continue
					}

					require.Contains(rt, served.holders, view.Host)
					require.NotContains(rt, view.FormerHosts, view.Host)

					if last != view.Host {
						require.Contains(rt, view.FormerHosts, last, "it gets both")
					}

					goesOn := model[last].may(label) && model[last].answers()
					if slices.Contains(visitors, id) && id != now && id != last &&
						!slices.Contains(served.holders, id) &&
						model[id].exists && model[id].online && !model[id].expired &&
						goesOn && last != view.Host {
						rt.Fatalf("%d was moved from %d to %d", id, last, view.Host)
					}
				}
			}
		}
	})
}

// TestServiceFailoverRaces connects, drains, silences and withdraws at once,
// while readers check every snapshot and what each node is led to.
func TestServiceFailoverRaces(t *testing.T) {
	l, a, b, viewer := newFailoverLab(t)
	stop := l.StartServiceLists(
		func(types.NodeID) bool { return false },
		func(cs ...change.Change) { _ = l.DrainSelfRefreshes() },
	)
	done := make(chan struct{})

	var writers, readers sync.WaitGroup

	readers.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}

			err := oneHostEach(l.nodeStore.Snapshot())
			if err != nil {
				t.Error(err)

				return
			}

			_, _ = l.ServicesStatus()
			_ = l.DrainSelfRefreshes()
			_ = l.FormerServiceHosts(viewer.ID(), []types.NodeID{a.ID(), b.ID()})
		}
	})

	for _, node := range []types.NodeView{a, b} {
		writers.Go(func() {
			for range 20 {
				_, epoch := l.Connect(node.ID())
				_, err := l.Disconnect(node.ID(), epoch)
				assert.NoError(t, err)
			}
		})
		writers.Go(func() {
			for i := range 20 {
				l.answer(node, [][]string{{"web"}, {"-web"}}[i%2]...)
			}
		})
		writers.Go(func() {
			for i := range 20 {
				shared := l.serviceStore.sharedHosts()
				l.hostsProbed(shared, map[types.NodeID]HealthVerdict{
					node.ID(): {Healthy: i%2 == 0, Session: 1},
				})
			}
		})
	}

	writers.Wait()
	close(done)
	readers.Wait()
	stop()
}
