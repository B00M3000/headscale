package servertest_test

// A Tailscale Service between real Tailscale machines: tsnet hosts it, and
// tsnet reaches it, each with its own network stack and packet filter.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
)

const (
	realDomain = "ts.example.com"
	realCap    = "example.com/cap/x"

	// realMembers is what every policy here has beside its rules.
	realMembers = `
		"tagOwners": {"tag:web": [], "tag:other": []},
		"autoApprovers": {"services": {"svc:grafana": ["tag:web"]}},`
	realAllowAll = `{` + realMembers + `
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`
	realOneRule = `{` + realMembers + `
		"grants": [{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:80", "tcp:5432"]}]
	}`
)

var errNotInTailnet = errors.New("no machine of this tailnet has the address")

// realNet is one server with a host of svc:grafana, and alice and bob.
type realNet struct {
	*testing.T

	srv              *servertest.TestServer
	svc              state.Service
	host, alice, bob *tsnet.Server
}

func newRealNet(t *testing.T, policy string) *realNet {
	t.Helper()

	n := &realNet{T: t, srv: servertest.NewServer(
		t,
		servertest.WithServices(),
		servertest.WithMagicDNS(realDomain),
	)}
	n.setPolicy(policy)

	alice := n.srv.CreateUser(t, "alice")
	bob := n.srv.CreateUser(t, "bob")

	var err error

	n.svc, err = n.srv.State().CreateService("svc:grafana", []tailcfg.ProtoPortRange{
		{Proto: 6, Ports: tailcfg.PortRange{First: 80, Last: 80}},
		{Proto: 6, Ports: tailcfg.PortRange{First: 5432, Last: 5432}},
	})
	require.NoError(t, err)

	n.host = n.start("host", n.srv.CreateTaggedPreAuthKey(
		t,
		types.UserID(alice.ID),
		[]string{"tag:web"},
	))
	n.alice = n.start("alice", n.srv.CreatePreAuthKey(t, types.UserID(alice.ID)))
	n.bob = n.start("bob", n.srv.CreatePreAuthKey(t, types.UserID(bob.ID)))

	var wg sync.WaitGroup
	for _, ts := range []*tsnet.Server{n.host, n.alice, n.bob} {
		wg.Go(func() { n.up(ts) })
	}

	wg.Wait()
	require.False(t, t.Failed(), "a machine did not join")

	n.serve()

	return n
}

// start returns a machine that has not joined yet.
func (n *realNet) start(name, key string) *tsnet.Server {
	n.Helper()

	control := strings.TrimPrefix(n.srv.URL, "http://")
	ts := &tsnet.Server{
		Dir:        n.TempDir(),
		Hostname:   name,
		ControlURL: n.srv.URL,
		AuthKey:    key,
		Logf:       logger.Discard,
		SystemDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == control {
				return n.srv.MemNet().Dial(ctx, network, addr)
			}

			// An address without a peer falls back to this dialer. It must
			// never reach a tailnet the machine running the test is on.
			ap, err := netip.ParseAddrPort(addr)
			if err != nil || tsaddr.IsTailscaleIP(ap.Addr()) {
				return nil, errNotInTailnet
			}

			return new(net.Dialer).DialContext(ctx, network, addr)
		},
	}
	n.Cleanup(func() { ts.Close() })

	return ts
}

func (n *realNet) up(ts *tsnet.Server) {
	ctx, cancel := context.WithTimeout(n.Context(), 30*time.Second)
	defer cancel()

	_, err := ts.Up(ctx)
	if !assert.NoError(n, err) {
		return
	}

	// --accept-routes=false, said out loud.
	n.prefs(ts, &ipn.MaskedPrefs{RouteAllSet: true})
}

func (n *realNet) prefs(ts *tsnet.Server, prefs *ipn.MaskedPrefs) {
	lc, err := ts.LocalClient()
	if assert.NoError(n, err) {
		_, err = lc.EditPrefs(n.Context(), prefs)
		assert.NoError(n, err)
	}
}

// serve makes the host serve HTTP and TCP as svc:grafana, and listen where no
// rule but allow-all lets anyone in.
func (n *realNet) serve() {
	n.Helper()

	web, err := n.host.ListenService("svc:grafana", tsnet.ServiceModeHTTP{Port: 80})
	require.NoError(n, err)
	require.Equal(n, "grafana."+realDomain, web.FQDN)
	n.Cleanup(func() { web.Close() })

	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "grafana over http")
		}),
	}

	go func() { _ = srv.Serve(web) }()

	n.Cleanup(func() { srv.Close() })

	for port, banner := range map[uint16]string{5432: "service tcp", 8443: "service 8443"} {
		ln, err := n.host.ListenService("svc:grafana", tsnet.ServiceModeTCP{Port: port})
		require.NoError(n, err)
		n.Cleanup(func() { ln.Close() })

		go sendBanner(ln, banner)
	}

	own, err := n.host.Listen("tcp", ":80")
	require.NoError(n, err)
	n.Cleanup(func() { own.Close() })

	go sendBanner(own, "the host itself")
}

func sendBanner(ln net.Listener, text string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}

		_, _ = io.WriteString(c, text)
		c.Close()
	}
}

func (n *realNet) setPolicy(policy string) {
	n.Helper()

	_, err := n.srv.State().SetPolicy([]byte(policy))
	require.NoError(n, err)

	changes, err := n.srv.State().ReloadPolicy()
	require.NoError(n, err)
	n.srv.App.Change(changes...)
}

// get is an HTTP request for http://host/ from a machine.
func (n *realNet) get(from *tsnet.Server, host string) (string, error) {
	ctx, cancel := context.WithTimeout(n.Context(), 5*time.Second)
	defer cancel()

	tr := &http.Transport{DisableKeepAlives: true, DialContext: from.Dial}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	if err != nil {
		return "", err
	}

	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)

	return string(body), err
}

// read connects over TCP and returns what the other side sends.
func (n *realNet) read(from *tsnet.Server, addr string) (string, error) {
	ctx, cancel := context.WithTimeout(n.Context(), 5*time.Second)
	defer cancel()

	c, err := from.Dial(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()

	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))

	b, err := io.ReadAll(c)

	return string(b), err
}

// route makes the machine a router for the prefixes, approved for all.
func (n *realNet) route(ts *tsnet.Server, prefixes ...netip.Prefix) {
	n.Helper()
	n.prefs(ts, &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{AdvertiseRoutes: prefixes}, AdvertiseRoutesSet: true,
	})

	_, c, err := n.srv.State().SetApprovedRoutes(n.id(ts), prefixes)
	require.NoError(n, err)
	n.srv.App.Change(c)
	n.eventually(func(c *assert.CollectT) {
		node, _ := n.srv.State().GetNodeByID(n.id(ts))
		assert.NotEmpty(c, node.SubnetRoutes())
	}, "it announces its routes")
}

func (n *realNet) eventually(check func(c *assert.CollectT), msg string) {
	n.Helper()
	require.EventuallyWithT(n, check, 45*time.Second, 50*time.Millisecond, msg)
}

func (n *realNet) requireReaches(from *tsnet.Server) {
	n.Helper()

	for _, host := range []string{
		"grafana",
		"grafana." + realDomain,
		n.svc.IPv4.String(),
		"[" + n.svc.IPv6.String() + "]",
	} {
		n.eventually(func(c *assert.CollectT) {
			body, err := n.get(from, host)
			assert.NoError(c, err)
			assert.Equal(c, "grafana over http", body)
		}, "http://"+host)
		n.eventually(func(c *assert.CollectT) {
			text, err := n.read(from, host+":5432")
			assert.NoError(c, err)
			assert.Equal(c, "service tcp", text)
		}, "tcp "+host+":5432")
	}
}

// resolve asks the machine's own MagicDNS resolver.
func (n *realNet) resolve(ts *tsnet.Server, name string) []netip.Addr {
	n.Helper()

	lc, err := ts.LocalClient()
	require.NoError(n, err)

	var ips []netip.Addr

	for _, qtype := range []string{"A", "AAAA"} {
		raw, _, err := lc.QueryDNS(n.Context(), name+".", qtype)
		require.NoError(n, err)

		msg := new(dns.Msg)
		require.NoError(n, msg.Unpack(raw))

		for _, rr := range msg.Answer {
			switch rr := rr.(type) {
			case *dns.A:
				ip, _ := netip.AddrFromSlice(rr.A.To4())
				ips = append(ips, ip)
			case *dns.AAAA:
				ip, _ := netip.AddrFromSlice(rr.AAAA)
				ips = append(ips, ip)
			}
		}
	}

	return ips
}

// requireNothing checks that a machine is told nothing of the Service: not its
// name, not its addresses, by any field it gets.
func (n *realNet) requireNothing(ts *tsnet.Server) {
	n.Helper()

	n.eventually(func(c *assert.CollectT) {
		assert.Empty(c, n.resolve(ts, "grafana."+realDomain))
	}, "the name is gone")

	nm := n.netmapOf(ts)
	assert.Empty(n, nm.Services())
	assert.Empty(n, nm.DNS.ExtraRecords)

	for _, p := range nm.Peers {
		for _, vip := range n.svc.IPs() {
			assert.NotContains(
				n,
				p.AllowedIPs().AsSlice(),
				netip.PrefixFrom(vip, vip.BitLen()),
			)
		}
	}
}

// netmapOf is what the machine holds now, as it applied it.
func (n *realNet) netmapOf(ts *tsnet.Server) *netmap.NetworkMap {
	n.Helper()

	lc, err := ts.LocalClient()
	require.NoError(n, err)

	nm, err := local.GetDebugResultJSON[*netmap.NetworkMap](
		n.Context(),
		lc,
		"current-netmap",
	)
	require.NoError(n, err)

	return nm
}

func (n *realNet) id(ts *tsnet.Server) types.NodeID {
	n.Helper()

	nodes := n.srv.State().ListNodes()
	for _, node := range nodes.All() {
		if node.Hostname() == ts.Hostname {
			return node.ID()
		}
	}

	require.Fail(n, "no node "+ts.Hostname)

	return 0
}

// TestServiceRealClients: machines with access reach a Service by its names
// and addresses, over HTTP and TCP, without accepting routes.
func TestServiceRealClients(t *testing.T) {
	t.Parallel()

	t.Run("allow all", func(t *testing.T) {
		t.Parallel()

		n := newRealNet(t, realAllowAll)
		n.requireReaches(n.alice)
		n.requireReaches(n.bob)
		assert.ElementsMatch(t, n.svc.IPs(), n.resolve(n.alice, "grafana."+realDomain))

		text, err := n.read(n.alice, n.svc.IPv4.String()+":8443")
		require.NoError(t, err)
		require.Equal(t, "service 8443", text)
	})

	t.Run("only a rule to the Service", func(t *testing.T) {
		t.Parallel()

		n := newRealNet(t, realOneRule)
		n.requireReaches(n.alice)
		assert.ElementsMatch(t, n.svc.IPs(), n.resolve(n.alice, "grafana."+realDomain))

		// It opens nothing else. All of these listen.
		v4, v6 := n.host.TailscaleIPs()

		var wg sync.WaitGroup

		for _, addr := range []string{
			netip.AddrPortFrom(*n.svc.IPv4, 8443).String(),
			netip.AddrPortFrom(*n.svc.IPv6, 8443).String(),
			netip.AddrPortFrom(v4, 80).String(),
			netip.AddrPortFrom(v6, 80).String(),
		} {
			wg.Go(func() {
				_, err := n.read(n.alice, addr)
				assert.Error(t, err, "alice reaches %s", addr)
			})
		}

		for _, vip := range n.svc.IPs() {
			wg.Go(func() {
				_, err := n.read(n.bob, netip.AddrPortFrom(vip, 5432).String())
				assert.Error(t, err, "bob reaches %s", vip)
			})
		}

		wg.Wait()
		n.requireNothing(n.bob)
	})
}

// TestServiceRealPolicies: a Service works beside autogroup:self, via and an
// app capability, and on a host with routes of its own; those stay closed to
// a machine with access to the Service only.
func TestServiceRealPolicies(t *testing.T) {
	t.Parallel()

	const grafana = `
		{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:80", "tcp:5432"]}`

	lan := netip.MustParsePrefix("10.77.0.0/24")

	for name, tt := range map[string]struct {
		grants string
		routes bool
		caps   string
	}{
		"routes": {caps: `null`, grants: grafana, routes: true},
		"autogroup:self": {caps: `null`, grants: grafana + `,
			{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]}`},
		"via": {caps: `null`, routes: true, grants: grafana + `,
			{"src": ["bob@"], "dst": ["` + lan.String() + `"], "via": ["tag:web"], "ip": ["*"]}`},
		"capability": {caps: `[{"role": "admin"}]`, grants: grafana + `,
			{"src": ["alice@"], "dst": ["svc:grafana"], "app": {"` + realCap + `": [{"role": "admin"}]}}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			n := newRealNet(t, `{`+realMembers+`"grants": [`+tt.grants+`]}`)
			if tt.routes {
				n.route(n.host, lan)
			}

			n.requireReaches(n.alice)
			n.requireNothing(n.bob)

			// What an app behind the Service asks its tailscaled. The header
			// Tailscale-App-Capabilities that serve adds has only what alice
			// may do on the machine itself.
			lc, err := n.host.LocalClient()
			require.NoError(t, err)

			v4, _ := n.alice.TailscaleIPs()
			who, err := lc.WhoIsForService(t.Context(), v4.String(), "svc:grafana")
			require.NoError(t, err)

			values, err := json.Marshal(who.CapMap[realCap])
			require.NoError(t, err)
			assert.JSONEq(t, tt.caps, string(values))

			if !tt.routes {
				return
			}

			for _, p := range n.netmapOf(n.alice).Peers {
				assert.NotContains(t, p.AllowedIPs().AsSlice(), lan)
			}

			_, err = n.read(n.alice, "10.77.0.1:80")
			require.Error(t, err)
		})
	}
}

// TestServiceRealRouterCannotTakeIt: a router approved for every address of
// the tailnet and for those of the Service gets none of its traffic, also
// from a machine that accepts routes.
func TestServiceRealRouterCannotTakeIt(t *testing.T) {
	t.Parallel()

	n := newRealNet(t, realAllowAll)
	n.route(
		n.bob,
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		netip.PrefixFrom(*n.svc.IPv4, 32),
		netip.PrefixFrom(*n.svc.IPv6, 128),
	)
	n.prefs(n.alice, &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true,
	})
	n.eventually(func(c *assert.CollectT) {
		var routes []netip.Prefix
		for _, p := range n.netmapOf(n.alice).Peers {
			routes = append(routes, p.AllowedIPs().AsSlice()...)
		}

		assert.Contains(c, routes, netip.MustParsePrefix("100.64.0.0/10"))
	}, "the range goes to the router")
	n.requireReaches(n.alice)
}

// TestServiceRealClientLosesHost: what a machine with access sees as its host
// stops being allowed to serve, drains the Service, goes offline and comes
// back.
func TestServiceRealClientLosesHost(t *testing.T) {
	t.Parallel()

	n := newRealNet(t, realOneRule)
	n.requireReaches(n.alice)

	id := n.id(n.host)

	require.NoError(t, n.srv.State().WithdrawServiceHost("svc:grafana", id))
	n.requireNothing(n.alice)

	_, err := n.read(n.alice, netip.AddrPortFrom(*n.svc.IPv4, 5432).String())
	require.Error(t, err)

	require.NoError(t, n.srv.State().ApproveServiceHost("svc:grafana", id))
	n.requireReaches(n.alice)

	// `tailscale serve drain svc:grafana`.
	n.prefs(n.host, &ipn.MaskedPrefs{AdvertiseServicesSet: true})
	n.eventually(func(c *assert.CollectT) {
		list, _ := n.srv.State().NodeServices(id)
		assert.True(c, len(list.Services) == 1 && !list.Services[0].Active)
	}, "it drains")
	n.requireReaches(n.alice)

	// Offline, the host keeps the Service: the name resolves, and nothing
	// answers.
	n.prefs(n.host, &ipn.MaskedPrefs{WantRunningSet: true})
	n.eventually(func(c *assert.CollectT) {
		node, _ := n.srv.State().GetNodeByID(id)
		assert.False(c, node.Online())
	}, "offline")
	assert.ElementsMatch(t, n.svc.IPs(), n.resolve(n.alice, "grafana."+realDomain))

	_, err = n.read(n.alice, "grafana:5432")
	require.Error(t, err)

	n.prefs(
		n.host,
		&ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: true}, WantRunningSet: true},
	)
	n.requireReaches(n.alice)

	// `tailscale serve clear svc:grafana`.
	lc, err := n.host.LocalClient()
	require.NoError(t, err)
	require.NoError(t, lc.SetServeConfig(t.Context(), &ipn.ServeConfig{}))
	n.requireNothing(n.alice)

	require.True(t, slices.Contains(
		n.srv.State().ListServices()[0].Hosts, id,
	), "the approval of an admin stays")
}
