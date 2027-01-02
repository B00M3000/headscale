package state

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

const (
	webRule     = `"acls": [{"action": "accept", "src": ["lab@"], "dst": ["svc:web:443"]}]`
	webApprover = `"autoApprovers": {"services": {"svc:web": ["tag:web"]}}`
)

// setPolicy saves a policy with the members given.
func (l *serviceLab) setPolicy(members ...string) {
	l.t.Helper()

	_, err := l.SetPolicy([]byte(l.policy(members...)))
	require.NoError(l.t, err)
}

func (l *serviceLab) policy(members ...string) string {
	return `{` + strings.Join(
		append(members, `"tagOwners": {"tag:web": [], "tag:other": []}`),
		", ",
	) + `}`
}

// joinTagged joins a machine with the tag.
func (l *serviceLab) joinTagged(hostname, tag string) types.NodeView {
	l.t.Helper()

	node, _, err := l.SetNodeTags(l.join(hostname).ID(), []string{tag})
	require.NoError(l.t, err)

	return node
}

// report is the node reporting that it has changed what it offers; the answer
// comes with answer.
func (l *serviceLab) report(node types.NodeView, names ...string) {
	l.t.Helper()

	now, ok := l.GetNodeByID(node.ID())
	require.True(l.t, ok)

	_, err := l.UpdateNodeFromMapRequest(node.ID(), tailcfg.MapRequest{
		NodeKey: now.NodeKey(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:     now.Hostname(),
			ServicesHash: strings.Join(names, "+"),
		},
	})
	require.NoError(l.t, err)

	// As a new map stream does: the report may be the same as before.
	l.RequestNodeServices(node.ID())

	// The lab does not ask nodes, and so does not settle either.
	if len(names) == 0 {
		l.services.settled(node.ID())
	}
}

// answer is the node answering what it offers; a name that starts with - is
// one it drains.
func (l *serviceLab) answer(node types.NodeView, names ...string) {
	l.t.Helper()

	list := ServiceList{Hash: strings.Join(names, "+")}
	for _, name := range names {
		label, drained := strings.CutPrefix(name, "-")
		list.Services = append(list.Services, &tailcfg.VIPService{
			Name:   tailcfg.ServiceName("svc:" + label),
			Active: !drained,
		})
	}

	l.services.mu.Lock()
	l.services.lists[node.ID()] = list
	l.services.mu.Unlock()
	l.services.settled(node.ID())
}

func (l *serviceLab) offer(node types.NodeView, names ...string) {
	l.t.Helper()

	l.report(node, names...)

	if len(names) > 0 {
		l.answer(node, names...)
	}
}

func (l *serviceLab) requireHosts(automatic, manual []types.NodeView, msg string) {
	l.t.Helper()

	check := func(msg string) {
		l.t.Helper()

		auto := make([]types.NodeID, 0, len(automatic))
		all := make([]types.NodeID, 0, len(automatic)+len(manual))

		for _, n := range automatic {
			auto = append(auto, n.ID())
			all = append(all, n.ID())
		}

		for _, n := range manual {
			all = append(all, n.ID())
		}

		svc := l.service("svc:web")
		require.ElementsMatch(l.t, auto, svc.AutoHosts, msg)
		require.ElementsMatch(l.t, all, svc.Hosts, msg)
	}

	check(msg)
	l.restart()
	check(msg + ", after a restart")
}

// webDestinations returns every destination of the compiled rules.
func (l *serviceLab) webDestinations() []netip.Addr {
	l.t.Helper()

	var ips []netip.Addr

	rules, _ := l.polMan.Filter()
	for _, r := range rules {
		for _, d := range r.DstPorts {
			require.Equal(l.t, tailcfg.PortRange{First: 443, Last: 443}, d.Ports)

			ips = append(ips, netip.MustParseAddr(d.IP))
		}
	}

	return ips
}

// TestPolicyFollowsServices: the compiled rules have a Service as soon as it
// exists, and no longer.
func TestPolicyFollowsServices(t *testing.T) {
	l := newServiceLab(t)
	l.join("laptop")
	l.setPolicy(webRule)
	require.Empty(t, l.webDestinations())

	l.create("svc:other")
	require.Empty(t, l.webDestinations())

	web := l.create("svc:Web")
	require.ElementsMatch(t, web.IPs(), l.webDestinations())

	l.restart()
	require.ElementsMatch(t, web.IPs(), l.webDestinations())

	// A save knows the Services too.
	l.setPolicy(webRule, `"tests": [{"src": "lab@", "accept": ["svc:web:443"]}]`)
	require.ElementsMatch(t, web.IPs(), l.webDestinations())

	require.NoError(t, l.DeleteService("svc:web"))
	require.Empty(t, l.webDestinations())

	// The test about it cannot hold now: a save says so, a start does not
	// care.
	_, err := l.SetPolicy(
		[]byte(l.policy(
			webRule,
			`"tests": [{"src": "lab@", "accept": ["svc:web:443"]}]`,
		)),
	)
	require.ErrorContains(t, err, "there is no such Service")
	l.restart()
	require.Empty(t, l.webDestinations())

	web = l.create("svc:web")
	require.ElementsMatch(t, web.IPs(), l.webDestinations())

	// Off, the same policy loads, and a node may get the addresses.
	l.restart(servicesOff)
	require.Empty(t, l.webDestinations())
	l.restart(servicesOn)
	require.ElementsMatch(t, web.IPs(), l.webDestinations())
}

// TestPolicyFollowsNewAddresses: a Service that lost its addresses to nodes
// while Services were off is in the rules with the new ones.
func TestPolicyFollowsNewAddresses(t *testing.T) {
	l := newServiceLab(t, prefixes("100.64.7.0/29", "fd7a:115c:a1e0:7::/125"))
	l.setPolicy(webRule)
	before := l.create("svc:web")

	l.restart(servicesOff)

	first := l.join("first")
	require.Equal(t, before.IPs(), first.IPs())
	require.Empty(t, l.webDestinations())

	l.restart(servicesOn)

	after := l.service("svc:web")
	require.NotEqual(t, before.IPs(), after.IPs())
	require.ElementsMatch(t, after.IPs(), l.webDestinations())
}

// TestServiceDeletedKeepsNoRule: while the rules cannot be compiled without a
// deleted Service, no node gets its addresses.
func TestServiceDeletedKeepsNoRule(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webRule)
	web := l.create("svc:web")

	broken := &brokenServices{PolicyManager: l.polMan}
	l.serviceStore.polMan = broken

	require.NoError(t, l.DeleteService("svc:web"))

	for _, ip := range web.IPs() {
		assert.True(t, l.ipAlloc.InUseForTesting(ip), "%s was freed", ip)
	}
}

// TestAutoApproveServiceHost: the approval comes with whatever comes last.
func TestAutoApproveServiceHost(t *testing.T) {
	type step struct {
		name string
		do   func(l *serviceLab, node types.NodeView)
	}

	offer := step{"offer", func(l *serviceLab, n types.NodeView) { l.offer(n, "Web") }}
	service := step{
		"service",
		func(l *serviceLab, _ types.NodeView) { l.create("svc:web") },
	}
	pol := step{
		"policy",
		func(l *serviceLab, _ types.NodeView) { l.setPolicy(webApprover) },
	}

	for _, order := range [][]step{
		{offer, service, pol},
		{offer, pol, service},
		{service, offer, pol},
		{service, pol, offer},
		{pol, offer, service},
		{pol, service, offer},
	} {
		last := order[2].name

		t.Run(order[0].name+", "+order[1].name+", "+last, func(t *testing.T) {
			l := newServiceLab(t)
			l.setPolicy()

			node := l.joinTagged("host", "tag:web")
			other := l.joinTagged("other", "tag:other")
			laptop := l.join("laptop")

			for i, s := range order {
				if i == 2 {
					if svc, ok := l.GetService("svc:web"); ok {
						require.Empty(t, svc.Hosts)
					}
				}

				s.do(l, node)

				if s.name == offer.name {
					l.offer(other, "web")
					l.offer(laptop, "web")
				}
			}

			l.requireHosts([]types.NodeView{node}, nil, "the last was the "+last)
		})
	}

	t.Run("the Service says so as it is created", func(t *testing.T) {
		l := newServiceLab(t)
		l.setPolicy(webApprover)

		node := l.joinTagged("host", "tag:web")
		l.offer(node, "web")
		assert.Equal(t, []types.NodeID{node.ID()}, l.create("svc:web").AutoHosts)
	})
}

// TestAutoApproveServiceHostNever covers each machine that may not host a
// Service on its own, and that it may once the reason is gone.
func TestAutoApproveServiceHostNever(t *testing.T) {
	for _, tt := range []struct {
		name       string
		join       func(l *serviceLab) types.NodeView
		before     func(l *serviceLab, id types.NodeID)
		then       func(l *serviceLab, id types.NodeID)
		offered    []string
		thenOffers []string
	}{
		{
			name: "without a tag",
			join: func(l *serviceLab) types.NodeView { return l.join("host") },
			then: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeTags(id, []string{"tag:web"})
				require.NoError(l.t, err)
			},
		},
		{
			name: "with another tag",
			join: func(l *serviceLab) types.NodeView { return l.joinTagged("host", "tag:other") },
			then: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeTags(id, []string{"tag:web"})
				require.NoError(l.t, err)
			},
		},
		{
			name: "expired",
			before: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeExpiry(id, new(time.Now().Add(-time.Hour)))
				require.NoError(l.t, err)
			},
			then: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeExpiry(id, new(time.Now().Add(time.Hour)))
				require.NoError(l.t, err)
			},
		},
		{
			name: "not approved",
			before: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeApproval(id, "", false)
				require.NoError(l.t, err)
			},
			then: func(l *serviceLab, id types.NodeID) {
				_, _, err := l.SetNodeApproval(id, "", true)
				require.NoError(l.t, err)
			},
		},
		{
			name:       "that drains it",
			offered:    []string{"-web"},
			thenOffers: []string{"web"},
		},
		{
			name:       "that offers another",
			offered:    []string{"db"},
			thenOffers: []string{"db", "web"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newServiceLab(t)
			l.setPolicy(webApprover)

			var node types.NodeView
			if tt.join != nil {
				node = tt.join(l)
			} else {
				node = l.joinTagged("host", "tag:web")
			}

			if tt.before != nil {
				tt.before(l, node.ID())
			}

			if tt.offered == nil {
				tt.offered = []string{"web"}
			}

			l.offer(node, tt.offered...)
			l.create("svc:web")
			l.setPolicy(webApprover, webRule)
			require.Empty(t, l.service("svc:web").Hosts)

			if tt.then != nil {
				tt.then(l, node.ID())
			} else {
				l.offer(node, tt.thenOffers...)
			}

			require.Equal(t, []types.NodeID{node.ID()}, l.service("svc:web").AutoHosts)
		})
	}
}

// TestServiceHostStopsOffering is the first of the three cases that routes
// have too.
func TestServiceHostStopsOffering(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)
	l.create("svc:web")

	auto := l.joinTagged("auto", "tag:web")
	manual := l.joinTagged("manual", "tag:web")
	views := func(n ...types.NodeView) []types.NodeView { return n }

	require.NoError(t, l.ApproveServiceHost("svc:web", manual.ID()))
	l.offer(auto, "web", "db")
	l.offer(manual, "web", "db")
	l.requireHosts(views(auto), views(manual), "both offer it")

	// A restart forgot the offers. Nobody has answered: nobody stopped.
	l.setPolicy(webApprover, webRule)
	l.requireHosts(views(auto), views(manual), "nobody has answered")

	// A new report is not an answer.
	l.report(auto, "db")
	l.report(manual, "db")
	l.requireHosts(views(auto), views(manual), "reported, not answered")

	l.offer(auto, "-web")
	l.requireHosts(views(auto), views(manual), "a drained Service is still listed")

	l.answer(auto, "web")
	l.requireHosts(views(auto), views(manual), "an answer to an older report")

	l.offer(auto, "db")
	l.offer(manual, "db")
	l.requireHosts(nil, views(manual), "both stopped offering it")

	l.offer(auto, "web")
	l.requireHosts(views(auto), views(manual), "offered anew")

	l.offer(auto)
	l.offer(manual)
	l.requireHosts(nil, views(manual), "both offer nothing")
}

// TestServiceApproverLeavesPolicy is the second: approvals stay, as those of
// routes do.
func TestServiceApproverLeavesPolicy(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)
	l.create("svc:web")

	node := l.joinTagged("host", "tag:web")
	l.offer(node, "web")
	l.setPolicy()
	l.requireHosts([]types.NodeView{node}, nil, "the approver is gone")

	// Until the machine stops offering it; then nothing approves it again.
	l.offer(node)
	l.offer(node, "web")
	l.requireHosts(nil, nil, "offered anew without an approver")
}

// TestServiceApprovalWithdrawn is the third: nothing automatic undoes what
// the admin took back.
func TestServiceApprovalWithdrawn(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)
	l.create("svc:web")

	node := l.joinTagged("host", "tag:web")
	hosts := []types.NodeView{node}
	l.offer(node, "web")
	l.requireHosts(hosts, nil, "offered")

	// Of an automatic approval and of one by hand, while it is known what the
	// node offers and while it is not.
	l.offer(node, "web")
	require.NoError(t, l.WithdrawServiceHost("svc:web", node.ID()))
	l.requireHosts(nil, nil, "withdrawn")

	l.offer(node, "web")
	l.requireHosts(nil, nil, "the node came back")

	l.offer(node, "web", "db")
	l.requireHosts(nil, nil, "the node offers another too")

	l.setPolicy(webApprover, webRule)
	l.setPolicy()
	l.setPolicy(webApprover)
	l.requireHosts(nil, nil, "the policy was saved")

	l.offer(node, "-web")
	l.offer(node, "web")
	l.requireHosts(nil, nil, "drained and active again")

	require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))
	l.requireHosts(nil, hosts, "approved by hand")
	require.NoError(t, l.WithdrawServiceHost("svc:web", node.ID()))
	l.offer(node, "web")
	l.requireHosts(nil, nil, "withdrawn again")

	l.offer(node, "db")
	l.offer(node, "web", "db")
	l.requireHosts(hosts, nil, "the node stopped offering it, and offers it anew")

	// A node that does not offer it has stopped already.
	l.offer(node, "db")
	require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))
	require.NoError(t, l.WithdrawServiceHost("svc:web", node.ID()))
	l.offer(node, "web", "db")
	l.requireHosts(hosts, nil, "withdrawn before it was offered")

	// The Service is another one after it was deleted.
	l.offer(node, "web", "db")
	require.NoError(t, l.WithdrawServiceHost("svc:web", node.ID()))
	require.NoError(t, l.DeleteService("svc:web"))
	l.create("svc:web")
	l.requireHosts(hosts, nil, "a new Service of the same name")

	require.NoError(t, l.WithdrawServiceHost("svc:web", node.ID()))
	_, err := l.DeleteNode(node)
	require.NoError(t, err)
	assert.Empty(t, l.storedApprovals(), "the withdrawal of a deleted node stays")
}

// TestServiceWithdrawnBeforeApproval: the admin's word counts for a node that
// is no host yet, too.
func TestServiceWithdrawnBeforeApproval(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy()
	l.create("svc:web")

	node := l.joinTagged("host", "tag:web")
	l.offer(node, "web")
	require.NoError(t, l.WithdrawServiceHost("svc:web", node.ID()))

	l.setPolicy(webApprover)
	l.requireHosts(nil, nil, "the approver came after the withdrawal")

	l.offer(node, "web")
	l.requireHosts(nil, nil, "the node came back")

	l.offer(node)
	l.offer(node, "web")
	l.requireHosts([]types.NodeView{node}, nil, "offered anew")

	require.NoError(t, l.WithdrawServiceHost("svc:web", 999), "no such node")
}

// TestServiceApprovedByHand: an admin's decision is the admin's, also when
// the policy made the same one before.
func TestServiceApprovedByHand(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)
	l.create("svc:web")

	node := l.joinTagged("host", "tag:web")
	hosts := []types.NodeView{node}
	l.offer(node, "web")
	l.requireHosts(hosts, nil, "automatic")

	require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))
	l.requireHosts(nil, hosts, "by hand")

	l.offer(node, "web")
	l.setPolicy(webApprover, webRule)
	l.requireHosts(nil, hosts, "not automatic again")

	l.offer(node)
	l.requireHosts(nil, hosts, "no longer offered")
}

// TestAutoApproveServiceHostSaveFails: an approval that was not stored is not
// in force, and comes with the next report.
func TestAutoApproveServiceHostSaveFails(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)
	l.create("svc:web")

	node := l.joinTagged("host", "tag:web")
	fix := l.failWrites("INSERT", "service_approvals")
	l.offer(node, "web")
	assert.Empty(t, l.service("svc:web").Hosts)
	fix()

	l.offer(node, "web")
	l.requireHosts([]types.NodeView{node}, nil, "the next report")

	l.offer(node, "web")

	fix = l.failWrites("DELETE", "service_approvals")
	l.offer(node)
	assert.Len(t, l.service("svc:web").AutoHosts, 1)
	fix()

	l.offer(node)
	l.requireHosts(nil, nil, "the next report after it stopped")
}

// brokenServices is a policy manager that cannot compile other Services.
type brokenServices struct{ policy.PolicyManager }

func (*brokenServices) SetServices(policyv2.Services) (bool, error) {
	return false, errStoreRefused
}
