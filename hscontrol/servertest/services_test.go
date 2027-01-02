package servertest_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// servicesAnswerTimeout is well below the 10 seconds a request waits for its
// answer, so a node that waited for another one's fails the test.
const servicesAnswerTimeout = 8 * time.Second

// serviceHost answers c2n "GET /vip-services" the way tailscaled does, with
// the Services it was last set to, and counts the requests.
type serviceHost struct {
	mu    sync.Mutex
	res   tailcfg.C2NVIPServicesResponse
	calls int
	other []string

	// answer, if set, replaces the answer.
	answer http.HandlerFunc
}

func (h *serviceHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()

	if r.Method != http.MethodGet || r.URL.Path != "/vip-services" {
		h.other = append(h.other, r.Method+" "+r.URL.Path)
		h.mu.Unlock()
		http.NotFound(w, r)

		return
	}

	h.calls++
	res, answer := h.res, h.answer
	h.mu.Unlock()

	if answer != nil {
		answer(w, r)

		return
	}

	w.Header().Set("Content-Type", "application/json")

	err := json.NewEncoder(w).Encode(res)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (h *serviceHost) seenCalls() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.calls
}

func (h *serviceHost) setAnswer(answer http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.answer = answer
}

// offer sets the Services the host answers with; the hash names them.
func (h *serviceHost) offer(names ...string) string {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.res = tailcfg.C2NVIPServicesResponse{ServicesHash: strings.Join(names, "+")}
	for _, name := range names {
		h.res.VIPServices = append(h.res.VIPServices, &tailcfg.VIPService{
			Name: tailcfg.ServiceName("svc:" + name),
			Ports: []tailcfg.ProtoPortRange{
				{Proto: 6, Ports: tailcfg.PortRange{First: 443, Last: 443}},
			},
			Active: true,
		})
	}

	return h.res.ServicesHash
}

func serviceHostinfo(name, hash string) *tailcfg.Hostinfo {
	return &tailcfg.Hostinfo{
		BackendLogID: "servertest-" + name,
		Hostname:     name,
		ServicesHash: hash,
	}
}

func newServiceHost(
	t *testing.T,
	srv *servertest.TestServer,
	user *types.User,
	services ...string,
) (*serviceHost, *servertest.TestClient, types.NodeID) {
	t.Helper()

	const name = "host"

	h := &serviceHost{}
	hash := h.offer(services...)
	c := servertest.NewClient(
		t,
		srv,
		name,
		servertest.WithUser(user),
		servertest.WithHostinfo(serviceHostinfo(name, hash)),
		servertest.WithC2NHandler(h),
	)

	return h, c, types.NodeID(c.Netmap().SelfNode.ID()) //nolint:gosec
}

// reportServices sends hash the way tailscaled reports changed Services.
func reportServices(t *testing.T, c *servertest.TestClient, hash string) {
	t.Helper()

	c.Direct().SetHostinfo(serviceHostinfo(c.Name, hash))
	require.NoError(t, c.Direct().SendUpdate(t.Context()))
}

func requireServices(
	t *testing.T,
	srv *servertest.TestServer,
	id types.NodeID,
	names ...string,
) {
	t.Helper()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		list, ok := srv.State().NodeServices(id)
		assert.True(c, ok)

		got := make([]string, 0, len(list.Services))
		for _, svc := range list.Services {
			got = append(got, svc.Name.WithoutPrefix())
		}

		assert.Equal(c, names, got)
		assert.Equal(c, strings.Join(names, "+"), list.Hash)
	}, servicesAnswerTimeout, 10*time.Millisecond, "services of node %d", id)
}

// quietFor fails the test if the host is asked more than want times while it
// watches, long enough for a stray request to get through the batcher.
func quietFor(t *testing.T, h *serviceHost, want int) {
	t.Helper()

	require.Never(
		t,
		func() bool { return h.seenCalls() != want },
		time.Second,
		10*time.Millisecond,
		"want %d requests",
		want,
	)
}

func TestServicesAskedOnConnectAndChange(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t, servertest.WithServices())
	user := srv.CreateUser(t, "services")
	h, c, id := newServiceHost(t, srv, user, "web")

	requireServices(t, srv, id, "web")
	quietFor(t, h, 1)

	// An update that leaves the Services alone asks nothing.
	reportServices(t, c, "web")
	quietFor(t, h, 1)

	reportServices(t, c, h.offer("web", "db"))
	requireServices(t, srv, id, "web", "db")
	quietFor(t, h, 2)

	// A new stream asks again, also for Services that changed offline.
	c.Disconnect(t)
	c.Direct().SetHostinfo(serviceHostinfo(c.Name, h.offer("db")))
	c.Reconnect(t)
	requireServices(t, srv, id, "db")
	quietFor(t, h, 3)

	reportServices(t, c, h.offer())

	_, ok := srv.State().NodeServices(id)
	require.False(t, ok, "an empty hash clears the list")
	quietFor(t, h, 3)
	require.Empty(t, h.other)
}

func TestServicesOffByDefault(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "services")
	h, c, id := newServiceHost(t, srv, user, "web")

	reportServices(t, c, h.offer("web", "db"))
	c.Reconnect(t)
	quietFor(t, h, 0)
	require.Empty(t, h.other)

	_, ok := srv.State().NodeServices(id)
	require.False(t, ok)
}

func TestServicesOfDeletedNode(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t, servertest.WithServices())
	user := srv.CreateUser(t, "services")
	_, _, id := newServiceHost(t, srv, user, "web")
	requireServices(t, srv, id, "web")

	node, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)

	changes, err := srv.State().DeleteNode(node)
	require.NoError(t, err)
	srv.App.Change(changes...)

	_, ok = srv.State().NodeServices(id)
	require.False(t, ok)
}

// TestServicesBadAnswers sends each bad answer through the real client and
// the real handler, and then a good one that must still be taken.
func TestServicesBadAnswers(t *testing.T) {
	t.Parallel()

	write := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}
	}

	for name, answer := range map[string]http.HandlerFunc{
		"error status": http.NotFound,
		"broken JSON": write(
			`{"VIPServices":[`,
		),
		"wrong hash": write(
			`{"ServicesHash":"other"}`,
		),
		"invalid name": write(
			`{"VIPServices":[{"Name":"web"}],"ServicesHash":"web+db"}`,
		),
		"too large": write(
			`{"ServicesHash":"web+db"}` + strings.Repeat(" ", 64<<10),
		),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv := servertest.NewServer(t, servertest.WithServices())
			user := srv.CreateUser(t, "services")
			h, c, id := newServiceHost(t, srv, user, "web")
			requireServices(t, srv, id, "web")

			h.setAnswer(answer)
			reportServices(t, c, h.offer("web", "db"))
			require.Eventually(
				t,
				func() bool { return h.seenCalls() > 1 },
				servicesAnswerTimeout,
				10*time.Millisecond,
			)
			requireServices(t, srv, id, "web")

			h.setAnswer(nil)
			reportServices(t, c, h.offer("web", "db", "new"))
			require.Eventually(t, func() bool {
				list, _ := srv.State().NodeServices(id)

				return list.Hash == "web+db+new"
			}, 15*time.Second, 10*time.Millisecond, "a good answer after a bad one")
		})
	}
}

// TestServicesManyNodes changes the Services of more nodes than are asked at
// once. None of them answers until as many as may be asked are.
func TestServicesManyNodes(t *testing.T) {
	t.Parallel()

	const (
		limit = 16 // state.maxServiceAsks
		nodes = limit + 8
	)

	srv := servertest.NewServer(
		t,
		servertest.WithServices(),
		servertest.WithNodeStoreBatchTimeout(time.Millisecond),
	)
	user := srv.CreateUser(t, "services")
	release := make(chan struct{})
	asked := make(chan struct{}, 2*nodes)
	ids := make([]types.NodeID, nodes)
	clients := make([]*servertest.TestClient, nodes)

	for i := range nodes {
		name := fmt.Sprintf("host%d", i)
		host := &serviceHost{}
		host.offer(name)

		clients[i] = servertest.NewClient(
			t,
			srv,
			name,
			servertest.WithUser(user),
			servertest.WithHostinfo(serviceHostinfo(name, "")),
			servertest.WithC2NHandler(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					asked <- struct{}{}

					<-release
					host.ServeHTTP(w, r)
				}),
			),
		)
		ids[i] = types.NodeID(clients[i].Netmap().SelfNode.ID()) //nolint:gosec
	}

	for _, c := range clients {
		reportServices(t, c, c.Name)
	}

	require.Eventually(
		t,
		func() bool { return len(asked) >= limit },
		servicesAnswerTimeout,
		time.Millisecond,
	)
	assert.Len(t, asked, limit, "nodes asked at once")
	close(release)

	for i, id := range ids {
		requireServices(t, srv, id, clients[i].Name)
	}
}

// TestServicesSilentNode: a node that never answers does not hold up its own
// stream, other nodes, or the shutdown.
//
//nolint:tparallel // the subtest has to end before the test goes on
func TestServicesSilentNode(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	defer close(release)

	var done time.Time

	// The server and its clients stop as the subtest ends.
	t.Run("running", func(t *testing.T) {
		srv := servertest.NewServer(t, servertest.WithServices())
		user := srv.CreateUser(t, "services")

		silent := &serviceHost{
			answer: func(http.ResponseWriter, *http.Request) {
				<-release
				// The client would log to a test that has ended.
				runtime.Goexit()
			},
		}
		c := servertest.NewClient(
			t,
			srv,
			"silent",
			servertest.WithUser(user),
			servertest.WithHostinfo(serviceHostinfo("silent", "web")),
			servertest.WithC2NHandler(silent),
		)

		require.Eventually(
			t,
			func() bool { return silent.seenCalls() == 1 },
			servicesAnswerTimeout,
			10*time.Millisecond,
		)

		_, _, id := newServiceHost(t, srv, user, "db")
		requireServices(t, srv, id, "db")
		c.WaitForPeers(t, 1, servicesAnswerTimeout)
		require.Equal(t, 1, silent.seenCalls(), "the request is still in flight")

		done = time.Now()
	})

	require.Less(t, time.Since(done), 5*time.Second, "shutdown waited for the answer")
}

// TestServicesRealClient reads the list from tailscaled's own code: the hash
// it reports, and the answer it gives to the request.
func TestServicesRealClient(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t, servertest.WithServices())
	user := srv.CreateUser(t, "services")
	ts := &tsnet.Server{
		Dir:        t.TempDir(),
		Hostname:   "real",
		ControlURL: srv.URL,
		AuthKey:    srv.CreatePreAuthKey(t, types.UserID(user.ID)),
		SystemDial: srv.MemNet().Dial,
		Logf:       logger.Discard,
	}
	t.Cleanup(func() { ts.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	status, err := ts.Up(ctx)
	require.NoError(t, err)

	lc, err := ts.LocalClient()
	require.NoError(t, err)

	node, ok := srv.State().GetNodeByNodeKey(status.Self.PublicKey)
	require.True(t, ok)

	id := node.ID()

	requireList := func(want ...*tailcfg.VIPService) {
		t.Helper()

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			list, _ := srv.State().NodeServices(id)
			assert.ElementsMatch(c, want, list.Services)
		}, servicesAnswerTimeout, 10*time.Millisecond)
	}

	// `tailscale serve --service=svc:web 8080` makes these two changes.
	require.NoError(t, lc.SetServeConfig(ctx, &ipn.ServeConfig{
		Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			"svc:web": {
				TCP: map[uint16]*ipn.TCPPortHandler{80: {TCPForward: "127.0.0.1:8080"}},
			},
		},
	}))

	advertise := func(services ...string) {
		t.Helper()

		_, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			AdvertiseServices:    services,
			AdvertiseServicesSet: true,
		})
		require.NoError(t, err)
	}
	web := &tailcfg.VIPService{
		Name: "svc:web",
		Ports: []tailcfg.ProtoPortRange{
			{Proto: 6, Ports: tailcfg.PortRange{First: 80, Last: 80}},
		},
		Active: true,
	}

	advertise("svc:web")
	requireList(web)

	// `tailscale serve drain svc:web` keeps it, inactive.
	advertise()

	web.Active = false
	requireList(web)

	// `tailscale serve clear svc:web` removes it.
	require.NoError(t, lc.SetServeConfig(ctx, &ipn.ServeConfig{}))
	requireList()

	_, ok = srv.State().NodeServices(id)
	require.False(t, ok)
}

// TestServiceKeepsItsNameAndAddresses lets real clients join while a Service
// has the name one of them asks for and the addresses next in line.
func TestServiceKeepsItsNameAndAddresses(t *testing.T) {
	srv := servertest.NewServer(
		t,
		servertest.WithServices(),
		servertest.WithMagicDNS("ts.example.com"),
	)
	user := srv.CreateUser(t, "user")

	svc, err := srv.State().CreateService("svc:web", nil)
	require.NoError(t, err)
	require.Len(t, svc.IPs(), 2)

	for _, tt := range []struct{ hostname, want string }{
		{"web", "web-1.ts.example.com."},
		{"Web", "web-2.ts.example.com."},
		{"laptop", "laptop.ts.example.com."},
	} {
		c := servertest.NewClient(t, srv, tt.hostname, servertest.WithUser(user))
		self := c.Netmap().SelfNode

		assert.Equal(t, tt.want, self.Name())

		for _, p := range self.Addresses().All() {
			assert.NotContains(t, svc.IPs(), p.Addr())
		}
	}
}

// TestServiceHostApprovedRealClient: a machine whose tailscaled offers a
// Service is approved by the policy, keeps the approval while it is offline,
// and loses it when it stops offering.
func TestServiceHostApprovedRealClient(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t, servertest.WithServices())
	user := srv.CreateUser(t, "services")

	_, err := srv.State().SetPolicy([]byte(`{
		"tagOwners": {"tag:web": []},
		"autoApprovers": {"services": {"svc:web": ["tag:web"], "svc:db": ["tag:web"]}}
	}`))
	require.NoError(t, err)

	for _, name := range []tailcfg.ServiceName{"svc:web", "svc:db"} {
		_, err = srv.State().CreateService(name, nil)
		require.NoError(t, err)
	}

	ts := &tsnet.Server{
		Dir:        t.TempDir(),
		Hostname:   "host",
		ControlURL: srv.URL,
		AuthKey:    srv.CreatePreAuthKey(t, types.UserID(user.ID)),
		SystemDial: srv.MemNet().Dial,
		Logf:       logger.Discard,
	}
	t.Cleanup(func() { ts.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	status, err := ts.Up(ctx)
	require.NoError(t, err)

	node, ok := srv.State().GetNodeByNodeKey(status.Self.PublicKey)
	require.True(t, ok)

	id := node.ID()

	lc, err := ts.LocalClient()
	require.NoError(t, err)

	edit := func(prefs *ipn.MaskedPrefs) {
		t.Helper()

		_, err := lc.EditPrefs(ctx, prefs)
		require.NoError(t, err)
	}
	advertise := func(services ...string) {
		t.Helper()
		edit(&ipn.MaskedPrefs{
			AdvertiseServices:    services,
			AdvertiseServicesSet: true,
		})
	}

	eventually := func(what string, cond func() bool) {
		t.Helper()
		require.Eventually(t, cond, servicesAnswerTimeout, 10*time.Millisecond, what)
	}
	offers := func() bool {
		_, ok := srv.State().NodeServices(id)

		return ok
	}
	hosts := func(name tailcfg.ServiceName) bool {
		svc, _ := srv.State().GetService(name)

		return len(svc.AutoHosts) == 1 && svc.AutoHosts[0] == id
	}

	// connect is `tailscale down` or `tailscale up`.
	connect := func(up bool) {
		t.Helper()
		edit(&ipn.MaskedPrefs{
			WantRunning:    up,
			WantRunningSet: true,
		})
		// A node that leaves has 10 seconds to come back before it is offline.
		require.Eventually(t, func() bool {
			n, ok := srv.State().GetNodeByID(id)

			return ok && n.Online() == up
		}, 30*time.Second, 10*time.Millisecond, "online: %v", up)
	}
	unchanged := func(what string) {
		t.Helper()
		require.Never(
			t,
			func() bool { return !hosts("svc:web") || hosts("svc:db") },
			time.Second,
			20*time.Millisecond,
			what,
		)
	}

	advertise("svc:web", "svc:db")
	eventually("it answered", offers)
	require.False(t, hosts("svc:web"), "it has no tag")

	_, _, err = srv.State().SetNodeTags(id, []string{"tag:web"})
	require.NoError(t, err)
	require.True(t, hosts("svc:web"), "tagged")
	require.True(t, hosts("svc:db"), "tagged")

	// One approval is withdrawn, until the machine stops offering the Service.
	require.NoError(t, srv.State().WithdrawServiceHost("svc:db", id))

	advertise()
	eventually("it stopped offering both", func() bool {
		return !offers() && !hosts("svc:web")
	})

	advertise("svc:web", "svc:db")
	eventually("it offers both anew", func() bool {
		return hosts("svc:web") && hosts("svc:db")
	})

	// Nothing changes while it is away, nor when it is back with the same
	// offers.
	require.NoError(t, srv.State().WithdrawServiceHost("svc:db", id))
	connect(false)
	unchanged("it is only offline")
	connect(true)
	unchanged("it is back")
}
