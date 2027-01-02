package v2

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// hostedTailnet is serviceTailnet with a second laptop of another user, and
// with the machine host serving svc:grafana, 0 for none.
func hostedTailnet(
	t *testing.T,
	pol string,
	host types.NodeID,
) (*PolicyManager, types.Nodes) {
	t.Helper()

	users, nodes := serviceTailnet()
	users = append(users, types.User{Name: "bob", Email: "bob@example.com"})
	users[1].ID = 2
	nodes = append(nodes, &types.Node{
		ID:       3,
		Hostname: "other",
		Approved: true,
		IPv4:     ap("100.64.0.3"),
		IPv6:     ap("fd7a:115c:a1e0::3"),
		User:     &users[1],
		UserID:   &users[1].ID,
	})
	nodes[0].User, nodes[0].UserID = &users[0], &users[0].ID

	for _, n := range nodes {
		if n.ID == host {
			n.HostedVIPs = grafanaIPs
		}
	}

	pm, err := NewPolicyManager(
		[]byte(`{"tagOwners": {"tag:web": ["alice@"]}, `+pol+`}`),
		users,
		nodes.ViewSlice(),
		WithServices(testServices),
	)
	require.NoError(t, err)

	return pm, nodes
}

// filterOf lists what the packet filter of node accepts, as "source >
// address ports", with one source per rule for short. It leaves out port 2222,
// which the tests use for autogroup:self: a user's nodes have that rule, and a
// router those its routes cover, with or without Services.
func filterOf(t *testing.T, pm *PolicyManager, node types.NodeView) []string {
	t.Helper()

	rules, err := pm.FilterForNode(node)
	require.NoError(t, err)

	var out []string

	for _, r := range rules {
		for _, d := range r.DstPorts {
			if d.Ports.First == 2222 {
				continue
			}

			out = append(out, fmt.Sprintf(
				"%s > %s %d-%d",
				r.SrcIPs[0],
				d.IP,
				d.Ports.First,
				d.Ports.Last,
			))
		}

		for _, c := range r.CapGrant {
			for _, d := range c.Dsts {
				out = append(out, fmt.Sprintf("%s > %s app", r.SrcIPs[0], d))
			}
		}
	}

	return out
}

// TestHostedServiceIsADestination: a rule to a Service makes its host a peer
// and is in the filter of the host, whatever else is in the policy, and opens
// nothing but the Service.
func TestHostedServiceIsADestination(t *testing.T) {
	const grafana = `{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:443"]}`

	web := []string{
		"100.64.0.1 > 100.64.0.50 443-443",
		"100.64.0.1 > fd7a:115c:a1e0::50 443-443",
	}

	for _, tt := range []struct {
		name, pol string
		// peers of the host, and its filter.
		peers []types.NodeID
		want  []string
	}{
		{
			name:  "acl",
			pol:   `"acls": [{"action": "accept", "proto": "tcp", "src": ["alice@"], "dst": ["svc:grafana:443"]}]`,
			peers: []types.NodeID{1},
			want:  web,
		},
		{
			name:  "grant",
			pol:   `"grants": [` + grafana + `]`,
			peers: []types.NodeID{1},
			want:  web,
		},
		{
			// The node with its own addresses, not those of the Service.
			name: "beside autogroup:self",
			pol: `"grants": [` + grafana + `,
				{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:2222"]}]`,
			peers: []types.NodeID{1},
			want:  web,
		},
		{
			name: "beside via",
			pol: `"grants": [` + grafana + `,
				{"src": ["bob@"], "dst": ["10.0.0.0/8"], "via": ["tag:web"], "ip": ["tcp:22"]}]`,
			peers: []types.NodeID{1, 3},
			want:  append(slices.Clone(web), "100.64.0.3 > 10.0.0.0/8 22-22"),
		},
		{
			name: "capability only",
			pol: `"grants": [
				{"src": ["alice@"], "dst": ["svc:grafana"], "app": {"example.com/cap/x": [{}]}}]`,
			peers: []types.NodeID{1},
			want: []string{
				"100.64.0.1 > 100.64.0.50/32 app",
				"100.64.0.1 > fd7a:115c:a1e0::50/128 app",
			},
		},
		{
			name: "capability beside autogroup:self",
			pol: `"grants": [
				{"src": ["alice@"], "dst": ["svc:grafana"], "app": {"example.com/cap/x": [{}]}},
				{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:2222"]}]`,
			peers: []types.NodeID{1},
			want: []string{
				"100.64.0.1 > 100.64.0.50/32 app",
				"100.64.0.1 > fd7a:115c:a1e0::50/128 app",
			},
		},
		{
			name:  "a Service somebody else serves",
			pol:   `"grants": [{"src": ["alice@"], "dst": ["svc:wiki"], "ip": ["tcp:443"]}]`,
			peers: nil,
			want:  nil,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pm, nodes := hostedTailnet(t, tt.pol, 2)

			peers := pm.BuildPeerMap(nodes.ViewSlice())
			assert.ElementsMatch(t, tt.peers, peers[2])
			assert.ElementsMatch(t, tt.want, filterOf(t, pm, nodes[1].View()))
			assert.Empty(t, filterOf(t, pm, nodes[0].View()), "the viewer")

			// Both ask the other way round too: the route of the host's side.
			laptop, host := nodes[0].View(), nodes[1].View()
			matchers, err := pm.MatchersForNode(laptop)
			require.NoError(t, err)
			assert.Equal(
				t,
				slices.Contains(tt.peers, 1),
				laptop.CanAccess(matchers, host) || host.CanAccess(matchers, laptop),
			)

			// Not hosted, the same rule reaches nobody, and tells nobody.
			pm, nodes = hostedTailnet(t, tt.pol, 0)
			assert.NotContains(t, pm.BuildPeerMap(nodes.ViewSlice())[1], types.NodeID(2))

			for _, line := range filterOf(t, pm, nodes[1].View()) {
				assert.NotContains(t, line, grafanaIPs[0].String())
				assert.NotContains(t, line, grafanaIPs[1].String())
			}
		})
	}
}

// TestHostedServiceIsNoSource: serving a Service gives a host nothing, even
// where a rule has a range as source that holds the addresses of the Service.
func TestHostedServiceIsNoSource(t *testing.T) {
	for _, tt := range []struct {
		name, src, hosts string
	}{
		{name: "the address", src: "100.64.0.50"},
		{name: "a range", src: "100.64.0.48/28"},
		{name: "a range, IPv6", src: "fd7a:115c:a1e0::50/124"},
		{name: "a host", src: "range", hosts: `"hosts": {"range": "100.64.0.48/28"}, `},
	} {
		for _, self := range []string{
			"",
			`, {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:2222"]}`,
		} {
			t.Run(tt.name+self, func(t *testing.T) {
				pm, nodes := hostedTailnet(
					t,
					tt.hosts+`"grants": [
					{"src": ["`+tt.src+`"], "dst": ["bob@"], "ip": ["*"]}`+self+`]`,
					2,
				)

				assert.Empty(t, pm.BuildPeerMap(nodes.ViewSlice())[2])

				rules, err := pm.FilterForNode(nodes[2].View())
				require.NoError(t, err)

				for _, r := range rules {
					for _, src := range r.SrcIPs {
						assert.NotContains(t, []string{"100.64.0.50", tt.src}, src)
					}
				}

				matchers, err := pm.MatchersForNode(nodes[1].View())
				require.NoError(t, err)

				for _, m := range matchers {
					assert.False(t, m.SrcsContainsIPs(grafanaIPs...))
				}

				// It is a change for the others when such a Service comes or
				// goes, and none when another does.
				assert.True(t, pm.SourcesCover(grafanaIPs...))
				assert.False(t, pm.SourcesCover(netip.MustParseAddr("100.64.0.99")))

				changed, err := pm.SetServices(nil)
				require.NoError(t, err)
				assert.True(t, changed)

				matchers, err = pm.MatchersForNode(nodes[1].View())
				require.NoError(t, err)
				assert.True(t, slices.ContainsFunc(
					matchers,
					func(m matcher.Match) bool { return m.SrcsContainsIPs(grafanaIPs...) },
				))
			})
		}
	}
}

// TestRouterIsNotToldOfForeignServices: a route or an exit node covers every
// address of a Service, yet its filter names none it does not serve.
func TestRouterIsNotToldOfForeignServices(t *testing.T) {
	for _, routes := range [][]netip.Prefix{
		{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")},
		{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	} {
		for _, self := range []string{
			"",
			`, {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:2222"]}`,
		} {
			t.Run(routes[0].String()+self, func(t *testing.T) {
				pol := `"grants": [
					{"src": ["alice@"], "dst": ["svc:grafana", "svc:wiki"], "ip": ["tcp:443"]},
					{"src": ["alice@"], "dst": ["100.64.0.99", "svc:wiki"], "ip": ["tcp:80"]}` +
					self + `]`

				for _, host := range []types.NodeID{1, 2} {
					pm, nodes := hostedTailnet(t, pol, host)
					router := nodes[1]
					router.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: routes}
					router.ApprovedRoutes = routes
					_, err := pm.SetNodes(nodes.ViewSlice())
					require.NoError(t, err)

					want := []string{"100.64.0.1 > 100.64.0.99 80-80"}
					if host == router.ID {
						want = append(
							want,
							"100.64.0.1 > 100.64.0.50 443-443",
							"100.64.0.1 > fd7a:115c:a1e0::50 443-443",
						)
					}

					assert.ElementsMatch(t, want, filterOf(t, pm, router.View()))
				}
			})
		}
	}
}

// TestFilterFollowsTheHost: a node that starts or stops serving has another
// filter at once, without a change of the policy or of any other node's.
func TestFilterFollowsTheHost(t *testing.T) {
	for _, self := range []string{
		"",
		`, {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:2222"]}`,
	} {
		pm, nodes := hostedTailnet(
			t,
			`"grants": [
			{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:443"]}`+self+`]`,
			0,
		)
		require.Empty(t, filterOf(t, pm, nodes[1].View()))

		for _, serves := range []bool{true, false, true} {
			_, nodes = hostedTailnet(t, `"grants": []`, 0)
			if serves {
				nodes[1].HostedVIPs = grafanaIPs
			}

			// Asked before the manager has the node: that must not be kept.
			_ = filterOf(t, pm, nodes[1].View())

			changed, err := pm.SetNodes(nodes.ViewSlice())
			require.NoError(t, err)
			require.False(t, changed, "serving is no change of the policy")
			require.Equal(t, serves, len(filterOf(t, pm, nodes[1].View())) == 2)
		}
	}
}

// TestHostedServiceIsNoRoute: what a node may route is asked of the
// admin's routes alone, hosted addresses are none.
func TestHostedServiceIsNoRoute(t *testing.T) {
	_, nodes := hostedTailnet(t, `"grants": []`, 2)
	host := nodes[1].View()

	assert.NotContains(t, host.IPs(), grafanaIPs[0])
	assert.Equal(
		t,
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		host.SubnetRoutes(),
	)
	assert.Equal(
		t,
		append(host.IPs(), grafanaIPs...),
		host.DestinationIPs(),
	)
	assert.Empty(t, types.NodeView{}.DestinationIPs())
}
