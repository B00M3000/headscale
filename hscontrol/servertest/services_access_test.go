package servertest_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/netmap"
)

var errNoMapYet = errors.New("no map yet")

// serveNet is a server with two machines that may serve svc:grafana, alice,
// who has access by the policy, and bob, who by most has none.
type serveNet struct {
	*testing.T

	srv                      *servertest.TestServer
	st                       *state.State
	users                    map[string]*types.User
	svc                      state.Service
	host, second, alice, bob *serveClient
}

type serveClient struct {
	*servertest.TestClient

	id  types.NodeID
	c2n *serviceHost
}

func newServeNet(t *testing.T, rules string, routes ...netip.Prefix) *serveNet {
	t.Helper()

	n := &serveNet{
		T: t,
		srv: servertest.NewServer(
			t,
			servertest.WithServices(),
			servertest.WithMagicDNS(realDomain),
			servertest.WithNodeStoreBatchTimeout(time.Millisecond),
		),
		users: map[string]*types.User{},
	}
	n.st = n.srv.State()
	n.setRules(rules)

	for _, name := range []string{"alice", "bob"} {
		n.users[name] = n.srv.CreateUser(t, name)
	}

	n.svc = n.create()

	n.host = n.join("host", "alice", routes, "tag:web")
	if len(routes) > 0 {
		_, c, err := n.st.SetApprovedRoutes(n.host.id, routes)
		require.NoError(t, err)
		n.srv.App.Change(c)
	}

	n.second = n.join("second", "alice", nil, "tag:web")
	n.alice = n.join("alice", "alice", nil)
	n.bob = n.join("bob", "bob", nil)

	n.offer(n.host, "grafana")

	return n
}

func (n *serveNet) create() state.Service {
	n.Helper()

	svc, err := n.st.CreateService("svc:grafana", []tailcfg.ProtoPortRange{
		{Proto: 6, Ports: tailcfg.PortRange{First: 80, Last: 80}},
	})
	require.NoError(n, err)

	return svc
}

func (n *serveNet) join(
	name, user string,
	routes []netip.Prefix,
	tags ...string,
) *serveClient {
	n.Helper()

	c2n := &serviceHost{}
	c2n.offer()

	hi := serviceHostinfo(name, "")
	hi.RoutableIPs = routes
	c := servertest.NewClient(
		n.T,
		n.srv,
		name,
		servertest.WithUser(n.users[user]),
		servertest.WithTags(tags...),
		servertest.WithHostinfo(hi),
		servertest.WithC2NHandler(c2n),
	)

	return &serveClient{
		TestClient: c,
		id:         types.NodeID(c.Netmap().SelfNode.ID()), //nolint:gosec
		c2n:        c2n,
	}
}

// offer is `tailscale serve --service` on the machine.
func (n *serveNet) offer(c *serveClient, names ...string) {
	n.Helper()

	hash := c.c2n.offer(names...)
	hi := serviceHostinfo(c.Name, hash)

	node, _ := n.st.GetNodeByID(c.id)
	hi.RoutableIPs = node.Hostinfo().RoutableIPs().AsSlice()
	c.Direct().SetHostinfo(hi)
	require.NoError(n, c.Direct().SendUpdate(n.Context()))
}

func (n *serveNet) setRules(rules string) {
	n.Helper()

	_, changes, err := n.st.UpdatePolicy([]byte(`{` + realMembers + rules + `}`))
	require.NoError(n, err)
	n.srv.App.Change(changes...)
}

// change sends what a write of State returns, as the APIs do.
func (n *serveNet) change(_ types.NodeView, c change.Change, err error) {
	n.Helper()
	require.NoError(n, err)
	n.srv.App.Change(c)
}

// vips are the addresses of the Service as the routes of its host.
func (n *serveNet) vips() []netip.Prefix {
	return []netip.Prefix{
		netip.PrefixFrom(*n.svc.IPv4, 32),
		netip.PrefixFrom(*n.svc.IPv6, 128),
	}
}

// sees returns what is wrong with nm for a machine that may use the Service
// while host serves it, and, with host nil, for one that may not know of it.
func (n *serveNet) sees(nm *netmap.NetworkMap, host *serveClient) error {
	if nm == nil {
		return errNoMapYet
	}

	raw, err := json.Marshal(struct {
		Self    tailcfg.NodeView
		Peers   []tailcfg.NodeView
		DNS     tailcfg.DNSConfig
		Filter  any
		Domains any
	}{nm.SelfNode, nm.Peers, nm.DNS, nm.PacketFilterRules, nm.UserProfiles})
	if err != nil {
		return err
	}

	text := string(raw)

	if host == nil {
		for _, secret := range []string{
			"grafana", n.svc.IPv4.String(), n.svc.IPv6.String(),
		} {
			if i := strings.Index(text, secret); i >= 0 {
				//nolint:err113
				return fmt.Errorf("%s in …%s", secret, text[max(0, i-80):i+20])
			}
		}

		return nil
	}

	var holders []tailcfg.NodeID

	for _, p := range append(slices.Clone(nm.Peers), nm.SelfNode) {
		allowed, primary := p.AllowedIPs().AsSlice(), p.PrimaryRoutes().AsSlice()
		for _, vip := range n.vips() {
			if slices.Contains(allowed, vip) != slices.Contains(primary, vip) {
				//nolint:err113
				return fmt.Errorf(
					"AllowedIPs %v, PrimaryRoutes %v",
					allowed,
					primary,
				)
			}

			if slices.Contains(allowed, vip) {
				holders = append(holders, p.ID())
			}
		}
	}

	id := host.id.NodeID()
	if !slices.Equal(holders, []tailcfg.NodeID{id, id}) {
		return fmt.Errorf("%v have the addresses, not %d", holders, id) //nolint:err113
	}

	want := []tailcfg.DNSRecord{
		{Name: "grafana." + realDomain + ".", Value: n.svc.IPv4.String()},
		{Name: "grafana." + realDomain + ".", Value: n.svc.IPv6.String()},
	}
	if !slices.Equal(nm.DNS.ExtraRecords, want) {
		return fmt.Errorf("records %v", nm.DNS.ExtraRecords) //nolint:err113
	}

	if !strings.Contains(text, `"services/grafana":[{`) {
		return fmt.Errorf("no services/grafana: %v", nm.SelfNode.CapMap()) //nolint:err113
	}

	if nm.SelfNode.ID() == id != nm.SelfNode.HasCap(nodecap.ServiceHost) {
		return fmt.Errorf("service-host: %v", nm.SelfNode.CapMap()) //nolint:err113
	}

	return nil
}

// requireSees waits until every client given sees host serve.
func (n *serveNet) requireSees(msg string, host *serveClient, by ...*serveClient) {
	n.Helper()

	for _, c := range by {
		require.EventuallyWithT(n, func(ct *assert.CollectT) {
			assert.NoError(ct, n.sees(c.Netmap(), host))
		}, 15*time.Second, 5*time.Millisecond, "%s: %s", msg, c.Name)
	}
}

// serviceRules are policies under which alice, but not bob, reaches
// svc:grafana.
var serviceRules = map[string]string{
	"grant": `"grants": [
		{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:80"]}]`,
	"acl": `"acls": [
		{"action": "accept", "src": ["alice@"], "dst": ["svc:grafana:80"]}]`,
	"beside autogroup:self": `"grants": [
		{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:80"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]}]`,
	"beside via": `"grants": [
		{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:80"]},
		{"src": ["bob@"], "dst": ["10.0.0.0/8"], "via": ["tag:web"], "ip": ["*"]}]`,
	"capability": `"grants": [
		{"src": ["alice@"], "dst": ["svc:grafana"], "app": {"example.com/cap/x": [{}]}}]`,
}

// TestServiceMaps: under every kind of policy, with and without routes of the
// host's own, alice and the host are told of the Service, and bob, and the
// other machine that could serve it, of nothing.
func TestServiceMaps(t *testing.T) {
	t.Parallel()

	for name, rules := range serviceRules {
		for _, routes := range [][]netip.Prefix{
			nil,
			{netip.MustParsePrefix("10.0.0.0/8")},
		} {
			t.Run(fmt.Sprintf("%s, routes %v", name, routes), func(t *testing.T) {
				t.Parallel()

				n := newServeNet(t, rules, routes...)
				n.requireSees("served", n.host, n.alice, n.host)
				n.requireSees("no access", nil, n.bob, n.second)

				// The host may not go anywhere for serving.
				for _, p := range n.host.Peers() {
					assert.NotContains(t, p.PrimaryRoutes().AsSlice(), n.vips()[0])
				}

				// A full map says the same as the changes did.
				for _, c := range []*serveClient{n.alice, n.host, n.bob, n.second} {
					c.Disconnect(t)
					c.Reconnect(t)
				}

				n.requireSees("reconnected", n.host, n.alice, n.host)
				n.requireSees("reconnected", nil, n.bob, n.second)

				if routes != nil {
					host, ok := n.alice.PeerByName("host")
					require.True(t, ok)
					assert.NotContains(t, host.AllowedIPs().AsSlice(), routes[0])
				}
			})
		}
	}
}

// TestServiceIsNotTheRouters: a subnet router approved for the addresses of a
// Service, every address of the tailnet and the Internet gets no address of
// the Service, whether somebody serves it or not, and is not told of it.
func TestServiceIsNotTheRouters(t *testing.T) {
	t.Parallel()

	n := newServeNet(t, `"grants": [
		{"src": ["alice@"], "dst": ["svc:grafana", "10.0.0.0/8"], "ip": ["tcp:80"]},
		{"src": ["alice@"], "dst": ["autogroup:internet"], "ip": ["*"]}]`)
	all := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		n.vips()[0],
		n.vips()[1],
	}

	router := n.join("router", "bob", all)
	_, c, err := n.st.SetApprovedRoutes(router.id, all)
	require.NoError(t, err)
	n.srv.App.Change(c)

	check := func(msg string, host *serveClient) {
		n.requireSees(msg, host, n.alice)
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			p, ok := n.alice.PeerByName("router")
			if assert.True(c, ok) {
				assert.Contains(c, p.AllowedIPs().AsSlice(), all[0], "its exit routes")

				// The range it may have: an address of its own is more exact,
				// and only the host has those.
				for _, vip := range n.vips() {
					assert.NotContains(c, p.AllowedIPs().AsSlice(), vip)
				}
			}
		}, 10*time.Second, 5*time.Millisecond)
	}
	check("served", n.host)

	// It announced the addresses itself, so those appear in its own entry,
	// without a name and with no right to them.
	assert.Empty(t, router.Netmap().DNS.ExtraRecords)
	assert.False(t, router.Netmap().SelfNode.HasCap("services/grafana"))

	for _, rule := range router.Netmap().PacketFilterRules.All() {
		for _, dst := range rule.DstPorts {
			assert.NotContains(
				t,
				[]string{
					n.svc.IPv4.String(), n.svc.IPv6.String(),
				},
				dst.IP,
			)
		}
	}

	require.NoError(t, n.st.WithdrawServiceHost("svc:grafana", n.host.id))
	check("nobody serves", nil)
}

// TestServiceLiveUpdates: every change reaches the machines it concerns while
// they stay connected, with the DNS records, and no others. In no map that
// alice ever got do two machines have an address.
func TestServiceLiveUpdates(t *testing.T) {
	t.Parallel()

	for name, rules := range map[string]string{
		"only the Service": serviceRules["grant"],
		"autogroup:self":   serviceRules["beside autogroup:self"],
		"allow all": `"acls": [
			{"action": "accept", "src": ["alice@", "tag:web"], "dst": ["*:*"]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			n := newServeNet(t, rules)
			n.requireSees("served", n.host, n.alice, n.host)

			// A tag or a user of its own, and every other rule, change bob's
			// map too. These do not.
			quiet := func(msg string, do func(), host *serveClient, by ...*serveClient) {
				t.Helper()

				before := n.bob.Frames()

				do()
				n.requireSees(msg, host, by...)
				// What is late would be late for alice too; one delay of the
				// batcher is 50 ms.
				require.Never(t, func() bool {
					return n.bob.Frames() != before
				}, 200*time.Millisecond, 10*time.Millisecond, "bob got a map: %s", msg)
			}
			loud := func(msg string, do func(), host *serveClient, by ...*serveClient) {
				t.Helper()
				do()
				n.requireSees(msg, host, by...)
				n.requireSees(msg, nil, n.bob)
			}

			quiet("the second is a spare", func() {
				n.offer(n.second, "grafana")
				require.Eventually(t, func() bool {
					list, _ := n.st.NodeServices(n.second.id)

					return len(list.Services) == 1
				}, 10*time.Second, 5*time.Millisecond)
			}, n.host, n.alice, n.host)
			quiet("withdrawn, the second takes over", func() {
				require.NoError(t, n.st.WithdrawServiceHost("svc:grafana", n.host.id))
			}, n.second, n.alice, n.second)
			quiet("approved by hand, the second keeps it", func() {
				require.NoError(t, n.st.ApproveServiceHost("svc:grafana", n.host.id))
			}, n.second, n.alice, n.second)
			quiet("the second stops offering", func() {
				n.offer(n.second)
			}, n.host, n.alice, n.host)
			quiet("deleted", func() {
				require.NoError(t, n.st.DeleteService("svc:grafana"))
			}, nil, n.alice, n.host, n.second)
			quiet("created, and approved automatically", func() {
				n.svc = n.create()
			}, n.host, n.alice, n.host)
			quiet("other ports", func() {
				_, err := n.st.UpdateService("svc:grafana", []tailcfg.ProtoPortRange{
					{Proto: 6, Ports: tailcfg.PortRange{First: 9, Last: 9}},
				})
				require.NoError(t, err)
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					svcs := n.alice.Netmap().Services()
					if assert.Len(c, svcs, 1) {
						ports := svcs["svc:grafana"].Ports
						assert.Equal(c, uint16(9), ports[0].Ports.First)
					}
				}, 10*time.Second, 5*time.Millisecond)
			}, n.host, n.alice, n.host)

			past, next := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)

			loud("the host expires", func() {
				n.change(n.st.ExpireNodeAt(n.host.id, past))
			}, nil, n.alice)
			loud("and is renewed", func() {
				n.change(n.st.SetNodeExpiry(n.host.id, &next))
			}, n.host, n.alice, n.host)
			loud("the host is no device any more", func() {
				n.change(n.st.SetNodeApproval(n.host.id, "", false))
			}, nil, n.alice)
			loud("and is again", func() {
				n.change(n.st.SetNodeApproval(n.host.id, "", true))
			}, n.host, n.alice, n.host)
			loud("alice is tagged", func() {
				n.change(n.st.SetNodeTags(n.alice.id, []string{"tag:other"}))
			}, nil, n.alice)
			loud("the rule takes in the tag", func() {
				n.setRules(`"grants": [
					{"src": ["tag:other"], "dst": ["svc:grafana"], "ip": ["tcp:80"]}]`)
			}, n.host, n.alice, n.host)
			loud("the rule is gone", func() {
				n.setRules(`"grants": [
					{"src": ["tag:other"], "dst": ["tag:web"], "ip": ["tcp:80"]}]`)
			}, nil, n.alice)
			loud("the host serves on, and is told so", func() {}, n.host, n.host)
			loud("the rule is back", func() {
				n.setRules(`"grants": [
					{"src": ["tag:other"], "dst": ["svc:grafana"], "ip": ["tcp:80"]}]`)
			}, n.host, n.alice, n.host)
			loud("the host is gone", func() {
				node, _ := n.st.GetNodeByID(n.host.id)
				c, err := n.st.DeleteNode(node)
				require.NoError(t, err)
				n.srv.App.Change(c...)
			}, nil, n.alice)

			for _, c := range []*serveClient{n.alice, n.host, n.second} {
				requireOneHolder(t, c)
			}
		})
	}
}

// requireOneHolder checks every map c ever had: no address is a route to two
// peers, whether of a machine or a Service.
func requireOneHolder(t *testing.T, c *serveClient) {
	t.Helper()

	for i, nm := range c.History() {
		holders := map[netip.Prefix]tailcfg.NodeID{}

		for _, p := range nm.Peers {
			for _, prefix := range p.AllowedIPs().All() {
				other, twice := holders[prefix]
				require.False(
					t,
					twice,
					"%s, map %d: %d and %d have %s",
					c.Name,
					i,
					other,
					p.ID(),
					prefix,
				)

				holders[prefix] = p.ID()
			}
		}
	}
}

// TestServiceNameHeldByAnotherHasNoRecord: an admin's extra record keeps its
// name; the Service comes back once it is free.
func TestServiceNameHeldByAnotherHasNoRecord(t *testing.T) {
	t.Parallel()

	n := newServeNet(t, serviceRules["grant"])
	n.requireSees("served", n.host, n.alice, n.host)

	record := tailcfg.DNSRecord{Name: "grafana." + realDomain, Value: "192.0.2.1"}
	n.srv.SetExtraRecords([]tailcfg.DNSRecord{record})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		for _, client := range []*serveClient{n.alice, n.bob, n.host} {
			nm := client.Netmap()
			assert.Equal(c, []tailcfg.DNSRecord{record}, nm.DNS.ExtraRecords)
			assert.Empty(c, nm.Services())
		}
	}, 10*time.Second, 5*time.Millisecond)

	n.srv.SetExtraRecords(nil)
	n.requireSees("free again", n.host, n.alice, n.host)
	n.requireSees("free again", nil, n.bob)
}

// TestServiceWithoutIPv4: the node attribute disable-ipv4 takes the IPv4
// address of a Service away from a machine that has it, and from everyone if
// the host has it.
func TestServiceWithoutIPv4(t *testing.T) {
	t.Parallel()

	n := newServeNet(t, serviceRules["grant"])
	n.requireSees("served", n.host, n.alice)

	for _, tt := range []struct {
		target string
		host   bool
	}{{target: "alice@"}, {target: "tag:web", host: true}} {
		n.setRules(serviceRules["grant"] + `,
			"nodeAttrs": [{"target": ["` + tt.target + `"], "attr": ["disable-ipv4"]}]`)

		for _, c := range []*serveClient{n.alice, n.host} {
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				nm := c.Netmap()
				want := n.vips()

				if tt.host || c == n.alice {
					want = want[1:]
				}

				if !assert.Len(ct, nm.DNS.ExtraRecords, len(want), c.Name) {
					return
				}

				for i, vip := range want {
					assert.Equal(ct, vip.Addr().String(), nm.DNS.ExtraRecords[i].Value)
				}

				entry := nm.SelfNode
				if c == n.alice {
					entry, _ = c.PeerByName("host")
				}

				for _, vip := range n.vips() {
					assert.Equal(
						ct,
						slices.Contains(want, vip),
						entry.Valid() &&
							slices.Contains(entry.AllowedIPs().AsSlice(), vip),
						"%s %s",
						c.Name,
						vip,
					)
				}

				if c == n.host {
					assert.Len(ct, nm.GetVIPServiceIPMap()["svc:grafana"], len(want))
				}
			}, 10*time.Second, 5*time.Millisecond, tt.target)
		}
	}
}

// TestNoServiceNoTrace: with services.enabled on and no Service served, maps
// are the same as with it off.
func TestNoServiceNoTrace(t *testing.T) {
	t.Parallel()

	maps := make([]string, 2)

	for i, opts := range [][]servertest.ServerOption{nil, {servertest.WithServices()}} {
		srv := servertest.NewServer(
			t,
			append(opts, servertest.WithMagicDNS(realDomain))...)
		alice := srv.CreateUser(t, "alice")
		c := servertest.NewClient(
			t,
			srv,
			"one",
			servertest.WithUser(alice),
			servertest.WithHostinfo(serviceHostinfo("one", "offers")),
			servertest.WithC2NHandler(&serviceHost{}),
		)
		servertest.NewClient(
			t,
			srv,
			"two",
			servertest.WithUser(alice),
		)
		c.WaitForPeers(t, 1, 10*time.Second)

		nm := c.Netmap()
		raw, err := json.Marshal([]any{
			nm.SelfNode.CapMap(), nm.SelfNode.AllowedIPs(), nm.SelfNode.PrimaryRoutes(),
			nm.Peers[0].CapMap(), nm.Peers[0].AllowedIPs(), nm.Peers[0].PrimaryRoutes(),
			nm.DNS, nm.PacketFilterRules,
		})
		require.NoError(t, err)

		maps[i] = string(raw)
	}

	require.Equal(t, maps[0], maps[1])
}
