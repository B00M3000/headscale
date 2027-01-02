package state

import (
	"context"
	"fmt"
	"maps"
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

// servedBy returns the node that serves the Service, 0 for none, and checks
// that the snapshot agrees with itself on it.
func (l *serviceLab) servedBy(name tailcfg.ServiceName) types.NodeID {
	l.t.Helper()

	snap := l.nodeStore.Snapshot()
	require.NoError(l.t, oneHostEach(snap))

	for _, svc := range snap.services {
		if svc.Name == name {
			return svc.Host
		}
	}

	return 0
}

// oneHostEach checks that exactly the hosts of snap have the addresses of its
// Services, each address for one Service, and that each node is led to one of
// them.
func oneHostEach(snap *Snapshot) error {
	want := map[netip.Addr][]types.NodeID{}

	for _, svc := range snap.services {
		if !slices.Contains(svc.holders, svc.Host) {
			return fmt.Errorf("%d is no holder of %s", svc.Host, svc.Name) //nolint:err113
		}

		for id, to := range svc.kept {
			if id == svc.Host || to == svc.Host || !slices.Contains(svc.holders, to) {
				return fmt.Errorf("%d is kept on %d", id, to) //nolint:err113
			}
		}

		for _, ip := range svc.Addrs {
			if _, twice := want[ip]; twice {
				return fmt.Errorf("two Services have %s", ip) //nolint:err113
			}

			want[ip] = svc.holders
		}
	}

	got := map[netip.Addr][]types.NodeID{}

	for _, id := range slices.Sorted(maps.Keys(snap.nodesByID)) {
		for _, ip := range snap.nodesByID[id].HostedVIPs {
			got[ip] = append(got[ip], id)
		}
	}

	if !maps.EqualFunc(want, got, slices.Equal) {
		return fmt.Errorf("served %v, on nodes %v", want, got) //nolint:err113
	}

	return nil
}

// newHostLab has a Service and machines that are approved for it and offer
// it.
func newHostLab(t *testing.T, hosts ...string) (*serviceLab, []types.NodeView) {
	t.Helper()

	l := newServiceLab(t)
	l.setPolicy(
		webApprover,
		`"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]`,
	)
	l.create("svc:web")

	nodes := make([]types.NodeView, 0, len(hosts))
	for _, name := range hosts {
		node := l.joinTagged(name, "tag:web")
		l.offer(node, "web")

		nodes = append(nodes, node)
	}

	return l, nodes
}

// TestServiceHostLoses: a machine stops serving with the write that takes away
// what it needs, and another one that qualifies takes over in the same step.
func TestServiceHostLoses(t *testing.T) {
	for _, tt := range []struct {
		name string
		lose func(l *serviceLab, id types.NodeID)
		// back gives it back, if that can be done.
		back func(l *serviceLab, id types.NodeID)
	}{
		{
			name: "its approval for the Service",
			lose: func(l *serviceLab, id types.NodeID) {
				require.NoError(l.t, l.WithdrawServiceHost("svc:web", id))
			},
			back: func(l *serviceLab, id types.NodeID) {
				require.NoError(l.t, l.ApproveServiceHost("svc:web", id))
			},
		},
		{
			name: "its last tag",
			lose: func(l *serviceLab, id types.NodeID) {
				l.nodeStore.UpdateNode(id, func(n *types.Node) {
					n.Tags, n.UserID, n.User = nil, &l.user.ID, l.user
				})
			},
			back: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeTags(id, []string{"tag:web"})
				require.NoError(l.t, err)
			},
		},
		{
			name: "its approval as a device",
			lose: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeApproval(id, "", false)
				require.NoError(l.t, err)
			},
			back: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeApproval(id, "", true)
				require.NoError(l.t, err)
			},
		},
		{
			name: "its key, expired by hand",
			lose: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeExpiry(id, new(time.Now().Add(-time.Minute)))
				require.NoError(l.t, err)
			},
			back: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeExpiry(id, new(time.Now().Add(time.Hour)))
				require.NoError(l.t, err)
			},
		},
		{
			name: "its key, as time passes",
			lose: func(l *serviceLab, id types.NodeID) {
				before := time.Now()
				_, _, err := l.SetNodeExpiry(id, new(before.Add(100*time.Millisecond)))
				require.NoError(l.t, err)
				require.Eventually(l.t, func() bool {
					node, _ := l.GetNodeByID(id)

					return node.IsExpired()
				}, time.Second, time.Millisecond)
				// What the server does every few seconds.
				_, _, _ = l.ExpireExpiredNodes(before)
			},
		},
		{
			name: "its life",
			lose: func(l *serviceLab, id types.NodeID) {
				node, _ := l.GetNodeByID(id)
				_, err := l.DeleteNode(node)
				require.NoError(l.t, err)
			},
		},
		{
			name: "the offer, answered",
			lose: func(l *serviceLab, id types.NodeID) {
				node, _ := l.GetNodeByID(id)
				l.offer(node, "db")
			},
		},
		{
			name: "the offer, with every other",
			lose: func(l *serviceLab, id types.NodeID) {
				node, _ := l.GetNodeByID(id)
				l.report(node)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l, nodes := newHostLab(t, "first", "second")
			first, second := nodes[0].ID(), nodes[1].ID()
			require.Equal(t, first, l.servedBy("svc:web"))

			tt.lose(l, first)
			require.Equal(t, second, l.servedBy("svc:web"), "the other takes over")

			if tt.back != nil {
				tt.back(l, first)
				require.Equal(t, second, l.servedBy("svc:web"), "and keeps it")
			}

			tt.lose(l, second)

			if tt.back != nil {
				require.Equal(t, first, l.servedBy("svc:web"))
				tt.lose(l, first)
			}

			require.Zero(t, l.servedBy("svc:web"), "nobody qualifies")
		})
	}
}

// TestServiceHostKeeps: none of this takes the Service from its host.
func TestServiceHostKeeps(t *testing.T) {
	l, nodes := newHostLab(t, "first", "second")
	first, second := nodes[0], nodes[1]
	require.Equal(t, first.ID(), l.servedBy("svc:web"))

	l.offer(first, "-web")
	require.Equal(t, first.ID(), l.servedBy("svc:web"), "it drains")

	l.report(first, "-web", "db")
	require.Equal(t, first.ID(), l.servedBy("svc:web"), "it has not answered yet")

	_, epoch := l.Connect(first.ID())
	require.NotZero(t, epoch)

	_, err := l.Disconnect(first.ID(), epoch)
	require.NoError(t, err)
	require.Equal(t, first.ID(), l.servedBy("svc:web"), "it is offline")

	// Cleared, it is gone. The next is one that does not drain, though its ID
	// is higher than that of one that does.
	third := l.joinTagged("third", "tag:web")
	l.offer(third, "web")
	l.offer(second, "-web")
	l.offer(first)
	require.Equal(t, third.ID(), l.servedBy("svc:web"))

	l.offer(third)
	require.Equal(t, second.ID(), l.servedBy("svc:web"), "a draining one before none")
}

// TestServiceWithoutItsNameOrAddress is not served, and is again afterwards.
func TestServiceWithoutItsNameOrAddress(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)

	// A node got the name while Services were off.
	l.restart(servicesOff)
	holder := l.join("web")
	l.restart(servicesOn)

	l.nodeStore.UpdateNode(holder.ID(), func(n *types.Node) { n.GivenName = "other" })

	svc := l.create("svc:web")
	node := l.joinTagged("host", "tag:web")
	l.offer(node, "web")
	require.Equal(t, node.ID(), l.servedBy("svc:web"))

	l.serviceStore.mu.Lock()
	delete(l.serviceStore.labels, "web")
	l.serviceStore.mu.Unlock()

	_, _, err := l.RenameNode(holder.ID(), "web")
	require.NoError(t, err)
	require.Zero(t, l.servedBy("svc:web"), "a node has its name")

	_, _, err = l.RenameNode(holder.ID(), "other")
	require.NoError(t, err)
	require.Equal(t, node.ID(), l.servedBy("svc:web"))

	l.cfg.StartDNS(nil)
	l.cfg.SetExtraRecords([]tailcfg.DNSRecord{{
		Name:  "web." + l.cfg.DNSConfig.BaseDomain,
		Value: "192.0.2.1",
	}})
	l.WarnNodesHoldingExtraRecords()
	require.Zero(t, l.servedBy("svc:web"), "an extra record has its name")

	l.cfg.SetExtraRecords(nil)
	l.WarnNodesHoldingExtraRecords()
	require.Equal(t, node.ID(), l.servedBy("svc:web"))

	// One address is enough, none is not.
	for _, want := range []types.NodeID{node.ID(), 0} {
		l.serviceStore.mu.Lock()
		stored := l.serviceStore.byLabel["web"]

		if want == 0 {
			stored.IPv6 = nil
		} else {
			stored.IPv4 = nil
		}

		l.serviceStore.mu.Unlock()
		l.serviceStore.settleHosts()
		require.Equal(t, want, l.servedBy("svc:web"))
	}

	require.Len(t, svc.IPs(), 2)
}

// TestServiceHostRaces changes everything about two Services and three
// machines at once, through State, while readers check every snapshot.
func TestServiceHostRaces(t *testing.T) {
	l, nodes := newHostLab(t, "a", "b", "c")
	l.create("svc:db")

	var writers, readers sync.WaitGroup

	done := make(chan struct{})

	for range 2 {
		readers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					err := oneHostEach(l.nodeStore.Snapshot())
					if err != nil {
						t.Error(err)

						return
					}

					// Each pass takes the lock of a drain.
					_ = l.DrainSelfRefreshes()
				}
			}
		})
	}

	const rounds = 15

	for i, node := range nodes {
		id := node.ID()

		writers.Go(func() {
			for r := range rounds {
				name := []tailcfg.ServiceName{"svc:web", "svc:db"}[(r+i)%2]
				assert.NoError(t, l.ApproveServiceHost(name, id))
				assert.NoError(t, l.WithdrawServiceHost(name, id))
				assert.NoError(t, l.ApproveServiceHost(name, id))
			}
		})
		writers.Go(func() {
			for r := range rounds {
				l.answer(node, [][]string{{"web"}, {"web", "db"}, {"-web"}}[r%3]...)
			}
		})
		writers.Go(func() {
			for range rounds {
				for _, in := range []time.Duration{-time.Minute, time.Hour} {
					_, _, err := l.SetNodeExpiry(id, new(time.Now().Add(in)))
					if err != nil {
						t.Error(err)
					}
				}
			}
		})
	}

	writers.Wait()
	close(done)
	readers.Wait()

	for _, node := range nodes {
		l.offer(node, "web", "db")
		require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))
		require.NoError(t, l.ApproveServiceHost("svc:db", node.ID()))
	}

	require.NotZero(t, l.servedBy("svc:web"))
	require.NotZero(t, l.servedBy("svc:db"))
}

// modelHost is what the property test knows of a machine.
type modelHost struct {
	exists, tagged, approved, expired bool
	// allowed and listed are by Service; listed says whether as active.
	allowed map[string]bool
	listed  map[string]bool
}

// TestRapidServiceHosts runs random changes, several to a batch, against a
// model of the rule: in every snapshot each Service has at most one host,
// which qualifies; it has one whenever a machine qualifies; the one before
// keeps it while it qualifies; and a new one drains only if all do, and has
// the lowest ID of its kind.
func TestRapidServiceHosts(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		labels := []string{"web", "db"}
		machines := []types.NodeID{1, 2, 3, 4}
		keys := map[types.NodeID]key.MachinePublic{}

		store := newNodeStore(
			nil,
			func([]types.NodeView) map[types.NodeID][]types.NodeID { return nil },
			10,
			time.Microsecond,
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

		model := map[types.NodeID]*modelHost{}

		for _, id := range machines {
			keys[id] = key.NewMachine().Public()
			model[id] = &modelHost{
				allowed: map[string]bool{},
				listed:  map[string]bool{},
			}
		}

		hosts := map[string]types.NodeID{}

		for range rapid.IntRange(1, 25).Draw(rt, "batches") {
			var (
				batch []work
				stale []types.Node
			)

			for range rapid.IntRange(1, 4).Draw(rt, "changes") {
				id := rapid.SampledFrom(machines).Draw(rt, "machine")
				label := rapid.SampledFrom(labels).Draw(rt, "service")
				m := model[id]
				changed := false

				switch rapid.IntRange(0, 7).Draw(rt, "change") {
				case 0:
					// An old copy, addresses included, as a login writes.
					if n, ok := store.Snapshot().nodesByID[id]; ok {
						stale = append(stale, n)
					}

					*m = modelHost{
						exists: true, tagged: true, approved: true,
						allowed: m.allowed, listed: m.listed,
					}
					changed = true
				case 1:
					m.exists = false

					batch = append(
						batch,
						work{op: del, nodeID: id, result: make(chan struct{})},
					)
				case 2:
					m.tagged, changed = !m.tagged, m.exists
				case 3:
					m.approved, changed = !m.approved, m.exists
				case 4:
					m.expired, changed = !m.expired, m.exists
				case 5:
					m.allowed[label] = !m.allowed[label]
				case 6:
					m.listed[label] = rapid.Bool().Draw(rt, "active")
				case 7:
					delete(m.listed, label)
				}

				l.mu.Lock()
				l.byLabel[label].approvals[id] = types.ServiceApproval{
					NodeID: id, MachineKey: keys[id], Withdrawn: !m.allowed[label],
				}
				l.mu.Unlock()

				list := ServiceList{}
				for name, active := range m.listed {
					list.Services = append(list.Services, &tailcfg.VIPService{
						Name: tailcfg.ServiceName("svc:" + name), Active: active,
					})
				}

				lists.mu.Lock()
				lists.lists[id] = list
				lists.mu.Unlock()

				if !changed {
					continue
				}

				node := types.Node{
					ID: id, MachineKey: keys[id], NodeKey: key.NewNode().Public(),
					GivenName: fmt.Sprintf("m%d", id), Approved: m.approved,
					Hostinfo: &tailcfg.Hostinfo{ServicesHash: "some"},
				}
				if m.tagged {
					node.Tags = types.Strings{"tag:web"}
				}

				if m.expired {
					node.Expiry = new(time.Now().Add(-time.Hour))
				}

				if len(stale) > 0 {
					node.HostedVIPs = stale[len(stale)-1].HostedVIPs
				}

				batch = append(batch, work{
					op: put, nodeID: id, node: node,
					result:     make(chan struct{}),
					nodeResult: make(chan types.NodeView, 1),
				})
			}

			batch = append(batch, work{
				op: runInWriter, run: func(map[types.NodeID]types.Node) {},
				result: make(chan struct{}),
			})

			for _, w := range batch {
				store.writeQueue <- w
			}

			<-batch[len(batch)-1].result

			snap := store.Snapshot()
			require.NoError(rt, oneHostEach(snap))

			for _, label := range labels {
				before := hosts[label]
				now := types.NodeID(0)

				for _, svc := range snap.services {
					if svc.Name.WithoutPrefix() == label {
						now = svc.Host

						require.NotContains(rt, svc.FormerHosts, now)
					}
				}

				hosts[label] = now

				var active, draining []types.NodeID

				for _, id := range machines {
					m := model[id]
					on, listed := m.listed[label]

					switch {
					case !m.exists, !m.tagged, !m.approved, m.expired,
						!m.allowed[label], !listed:
					case on:
						active = append(active, id)
					default:
						draining = append(draining, id)
					}
				}

				qualify := slices.Concat(active, draining)
				if len(qualify) == 0 {
					require.Zero(rt, now, "%s is served, and nobody may", label)

					continue
				}

				require.Contains(rt, qualify, now, "who may serve %s", label)

				// Batches may split, and then the host may have changed twice.
				if len(batch) > 2 {
					continue
				}

				if slices.Contains(qualify, before) {
					require.Equal(rt, before, now, "%s moved", label)
				} else {
					require.Equal(rt, qualify[0], now, "the rule for %s", label)
				}
			}
		}
	})
}

// viewChanges settles what nodes have been told, runs do, and returns what it
// makes the server send, by node, as the flags of each change.
func (l *serviceLab) viewChanges(do func()) map[types.NodeID][]string {
	l.t.Helper()

	var (
		mu   sync.Mutex
		sent []change.Change
	)

	_ = l.DrainSelfRefreshes()

	send := func(cs ...change.Change) {
		// As Headscale.Change does.
		cs = append(cs, l.DrainSelfRefreshes()...)

		mu.Lock()
		defer mu.Unlock()

		sent = append(sent, cs...)
	}

	l.sendServices.Store(&send)
	do()
	send()

	mu.Lock()
	defer mu.Unlock()

	out := map[types.NodeID][]string{}

	for _, c := range sent {
		if c.IsEmpty() {
			continue
		}

		var flags []string

		for name, on := range map[string]bool{
			"self":   c.IncludeSelf,
			"dns":    c.IncludeDNS,
			"policy": c.IncludePolicy,
			"all":    c.RequiresRuntimePeerComputation,
			"FULL":   c.SendAllPeers,
		} {
			if on {
				flags = append(flags, name)
			}
		}

		slices.Sort(flags)

		for _, id := range c.PeersChanged {
			flags = append(flags, fmt.Sprint(id))
		}

		out[c.TargetNode] = append(out[c.TargetNode], strings.Join(flags, " "))
	}

	return out
}

// TestServiceChangesReachWhomTheyConcern: each change about a Service goes to
// its host and the machines with access, and to nobody else.
func TestServiceChangesReachWhomTheyConcern(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(
		webApprover,
		`"grants": [
			{"src": ["tag:other"], "dst": ["svc:web"], "ip": ["tcp:443"]},
			{"src": ["tag:other"], "dst": ["tag:web"], "ip": ["tcp:22"]}
		]`,
	)

	host := l.joinTagged("host", "tag:web")
	second := l.joinTagged("second", "tag:web")
	viewer := l.joinTagged("viewer", "tag:other")
	outsider := l.join("outsider")
	h, s, v := host.ID(), second.ID(), viewer.ID()

	l.offer(host, "web")
	l.offer(second)

	type sent = map[types.NodeID][]string

	hostAndViewer := sent{
		h: {"dns self", "all policy"},
		v: {"dns self 1"},
	}
	require.Equal(t, types.NodeID(1), h)

	steps := []struct {
		name string
		do   func() error
		want sent
	}{
		{
			"created, and the host approved automatically",
			func() error {
				_, err := l.CreateService("svc:web", https)

				return err
			},
			hostAndViewer,
		},
		{
			"other ports: no name moves",
			func() error {
				_, err := l.UpdateService("svc:web", nil)

				return err
			},
			sent{h: {"self"}, v: {"self"}},
		},
		{
			"the same again",
			func() error {
				_, err := l.UpdateService("svc:web", nil)

				return err
			},
			sent{},
		},
		{
			"withdrawn",
			func() error {
				return l.WithdrawServiceHost("svc:web", h)
			},
			hostAndViewer,
		},
		{
			"approved by hand",
			func() error {
				return l.ApproveServiceHost("svc:web", h)
			},
			hostAndViewer,
		},
		{
			"a second machine that does not serve",
			func() error {
				l.offer(second, "web")

				return nil
			},
			sent{},
		},
		{
			"it drains",
			func() error {
				l.offer(host, "-web")

				return nil
			},
			sent{},
		},
		{
			"it stops offering, and the second takes over",
			func() error {
				l.offer(host)

				return nil
			},
			sent{
				h: {"dns self", "all policy"},
				s: {"dns self", "all policy"},
				v: {"dns self 1 2"},
			},
		},
		{
			"deleted",
			func() error {
				return l.DeleteService("svc:web")
			},
			sent{
				s: {"dns self", "all policy"},
				v: {"dns self 2"},
			},
		},
	}

	for _, step := range steps {
		got := l.viewChanges(func() { require.NoError(t, step.do(), step.name) })
		require.Equal(t, step.want, got, step.name)
	}

	node, _ := l.GetNodeByID(outsider.ID())
	require.Empty(t, l.ServicesFor(node))
}

// TestServiceViewFollowsAccess: gaining and losing access by the policy, by a
// tag, by a device approval and by the host's expiry bring the DNS records
// along, which the recompute of a policy change does not.
func TestServiceViewFollowsAccess(t *testing.T) {
	l := newServiceLab(t)
	rule := `"acls": [{"action": "accept", "src": ["tag:other"], "dst": ["svc:web:443"]}]`
	none := `"acls": []`

	l.setPolicy(webApprover, rule)
	l.create("svc:web")

	host := l.joinTagged("host", "tag:web")
	l.offer(host, "web")

	viewer := l.joinTagged("viewer", "tag:web")

	setTags := func(tag string) func() {
		return func() {
			_, _, err := l.SetNodeTags(viewer.ID(), []string{tag})
			require.NoError(t, err)
		}
	}
	approve := func(approved bool) func() {
		return func() {
			_, _, err := l.SetNodeApproval(viewer.ID(), "", approved)
			require.NoError(t, err)
		}
	}
	setExpiry := func(in time.Duration) func() {
		return func() {
			_, _, err := l.SetNodeExpiry(host.ID(), new(time.Now().Add(in)))
			require.NoError(t, err)
		}
	}

	for _, step := range []struct {
		name string
		do   func()
		sees bool
	}{
		{"tagged", setTags("tag:other"), true},
		{"the rule is removed", func() { l.setPolicy(webApprover, none) }, false},
		{"and added", func() { l.setPolicy(webApprover, rule) }, true},
		{"the device waits for approval", approve(false), false},
		{"and is approved", approve(true), true},
		{"the host expires", setExpiry(-time.Minute), false},
		{"and is renewed", setExpiry(time.Hour), true},
		{"another tag", setTags("tag:web"), false},
	} {
		got := l.viewChanges(step.do)[viewer.ID()]
		require.True(
			t,
			slices.ContainsFunc(got, func(s string) bool {
				return strings.HasPrefix(s, "dns self")
			}),
			"%s: %q",
			step.name,
			got,
		)

		node, _ := l.GetNodeByID(viewer.ID())
		require.Equal(t, step.sees, len(l.ServicesFor(node)) == 1, step.name)
	}
}

// TestServiceAccessOfASubnet: a subnet router acts for the machines behind it,
// as it does for peers.
func TestServiceAccessOfASubnet(t *testing.T) {
	// 10.1.0.0/24 of site 7, by 4via6.
	const site = "fd7a:115c:a1e0:b1a:0:7:a01:0/120"

	l := newServiceLab(t)
	l.setPolicy(
		webApprover,
		`"acls": [{
			"action": "accept",
			"src": ["10.1.0.0/24", "100.64.0.200", "`+site+`"],
			"dst": ["svc:web:443"]
		}]`,
	)
	l.create("svc:web")

	host := l.joinTagged("host", "tag:web")
	l.offer(host, "web")

	router := l.join("router")
	lan := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}
	tailnet := netip.MustParsePrefix("100.64.0.0/10")

	l.nodeStore.UpdateNode(router.ID(), func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{
			lan[0], tailnet, netip.MustParsePrefix(site),
		}}
	})

	node, _ := l.GetNodeByID(router.ID())
	require.Empty(t, l.ServicesFor(node))

	for _, tt := range []struct {
		route netip.Prefix
		sees  bool
	}{
		{route: netip.MustParsePrefix(site), sees: true},
		// It covers a source, and stands for none of the nodes.
		{route: tailnet},
		{route: lan[0], sees: true},
	} {
		_, _, err := l.SetApprovedRoutes(router.ID(), []netip.Prefix{tt.route})
		require.NoError(t, err)

		node, _ = l.GetNodeByID(router.ID())
		require.Equal(t, tt.sees, len(l.ServicesFor(node)) == 1, "%s", tt.route)
	}

	require.Equal(
		t,
		[]types.NodeID{host.ID()},
		l.nodeStore.ListPeerIDs(router.ID()),
	)

	// The host needs the way back to that subnet.
	h, _ := l.GetNodeByID(host.ID())
	matchers, err := l.MatchersForNode(h)
	require.NoError(t, err)
	require.Equal(t, lan, l.RoutesForPeer(h, node, matchers))
}

// TestServiceApprovedOnLogin: a machine that logs in again qualifies anew,
// though it reports nothing new and never answers again.
func TestServiceApprovedOnLogin(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)

	pak, err := l.CreatePreAuthKey(nil, true, false, nil, []string{"tag:web"})
	require.NoError(t, err)

	machine := key.NewMachine().Public()
	login := func() types.NodeView {
		node, _, err := l.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey: key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{
					Hostname: "host", ServicesHash: "web",
				},
				Expiry: time.Now().Add(time.Hour),
			},
			machine,
		)
		require.NoError(t, err)

		return node
	}

	node := login()
	l.answer(node, "web")

	_, _, err = l.ExpireNodeAt(node.ID(), time.Now().Add(-time.Minute))
	require.NoError(t, err)
	l.create("svc:web")
	require.Empty(t, l.service("svc:web").Hosts, "it is expired")

	require.Equal(t, node.ID(), login().ID())
	require.Equal(t, []types.NodeID{node.ID()}, l.service("svc:web").AutoHosts)
}

// TestNoApprovalByAPolicyThatIsPutBack: a machine that answers while a policy
// is in force and not stored yet is approved by it only if it is stored.
func TestNoApprovalByAPolicyThatIsPutBack(t *testing.T) {
	for _, stored := range []bool{false, true} {
		t.Run(fmt.Sprintf("stored %v", stored), func(t *testing.T) {
			l := newServiceLab(t)
			l.setPolicy()
			l.create("svc:web")

			node := l.joinTagged("host", "tag:web")
			l.report(node, "web")

			var answered sync.WaitGroup

			store := l.storePolicy
			l.storePolicy = func(
				ctx context.Context,
				pol string,
			) (*types.Policy, error) {
				done := make(chan struct{})

				answered.Go(func() {
					defer close(done)

					l.answer(node, "web")
				})

				// The answer may have to wait for this to return.
				select {
				case <-done:
				case <-time.After(200 * time.Millisecond):
				}

				if stored {
					return store(ctx, pol)
				}

				return nil, errStoreRefused
			}

			_, _, err := l.UpdatePolicy([]byte(l.policy(webApprover)))
			require.Equal(t, stored, err == nil, "%v", err)
			answered.Wait()

			if stored {
				require.Len(t, l.service("svc:web").AutoHosts, 1)
			} else {
				require.Empty(t, l.service("svc:web").Hosts)
			}
		})
	}
}

// TestConnectingWaitsForNoServiceWrite: a policy that takes long to store
// keeps writes to Services waiting, and not a node that connects meanwhile,
// which asks for its first map right after.
func TestConnectingWaitsForNoServiceWrite(t *testing.T) {
	l, nodes := newHostLab(t, "host")
	id := nodes[0].ID()
	stop := l.StartServiceLists(
		func(types.NodeID) bool { return true },
		func(...change.Change) {},
	)
	t.Cleanup(stop)

	l.nodeStore.UpdateNode(id, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{Hostname: "host"}
	})

	unlock := l.serviceStore.lockWrites()
	done := make(chan struct{})

	go func() {
		defer close(done)

		l.RequestNodeServices(id)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the node waits")
	}

	require.Len(t, l.service("svc:web").Hosts, 1)
	unlock()
	require.Eventually(t, func() bool {
		return len(l.service("svc:web").Hosts) == 0
	}, 5*time.Second, time.Millisecond, "it offers nothing")
}
