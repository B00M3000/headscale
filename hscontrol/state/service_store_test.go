package state

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/set"
)

// serviceLab is a State with Services that can restart with other settings.
type serviceLab struct {
	*State

	t    *testing.T
	cfg  *types.Config
	user *types.User
	key  string
}

func newServiceLab(t *testing.T, change ...func(*types.Config)) *serviceLab {
	t.Helper()

	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Services.Enabled = true
	// Short, so writes that race meet in one batch and in two.
	cfg.Tuning.NodeStoreBatchTimeout = time.Millisecond

	l := &serviceLab{t: t, cfg: cfg}
	l.restart(change...)
	l.user = l.CreateUserForTest("lab")

	pak, err := l.CreatePreAuthKey(l.user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	l.key = pak.Key

	return l
}

// restart closes the State, if there is one, and starts another on the same
// databases.
func (l *serviceLab) restart(change ...func(*types.Config)) {
	l.t.Helper()

	if l.State != nil {
		require.NoError(l.t, l.Close())
	}

	// A copy, as another process has: the old State may still read its own.
	cfg := *l.cfg
	for _, c := range change {
		c(&cfg)
	}

	l.cfg = &cfg

	s, err := NewState(l.t.Context(), l.cfg)
	require.NoError(l.t, err)
	l.t.Cleanup(func() { _ = s.Close() })

	l.State = s
}

func (l *serviceLab) tryJoin(hostname string) (types.NodeView, error) {
	node, _, err := l.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: l.key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
		},
		key.NewMachine().Public(),
	)

	return node, err
}

func (l *serviceLab) join(hostname string) types.NodeView {
	l.t.Helper()

	node, err := l.tryJoin(hostname)
	require.NoError(l.t, err)

	return node
}

func (l *serviceLab) create(name tailcfg.ServiceName) Service {
	l.t.Helper()

	svc, err := l.CreateService(name, https)
	require.NoError(l.t, err)

	return svc
}

func (l *serviceLab) service(name tailcfg.ServiceName) Service {
	l.t.Helper()

	svc, ok := l.GetService(name)
	require.True(l.t, ok, "%s is gone", name)

	return svc
}

// requireOneOwner checks that no address and no name has two owners.
func (l *serviceLab) requireOneOwner() {
	l.t.Helper()

	ips := map[netip.Addr]string{}
	names := map[string]string{}

	own := func(owner, name string, addrs []netip.Addr) {
		for _, ip := range addrs {
			require.NotContains(l.t, ips, ip, "%s has the address of %s", owner, ips[ip])
			ips[ip] = owner
		}

		if name != "" {
			name = strings.ToLower(name)
			require.NotContains(
				l.t,
				names,
				name,
				"%s has the name of %s",
				owner,
				names[name],
			)
			names[name] = owner
		}
	}

	for _, n := range l.ListNodes().All() {
		own(fmt.Sprintf("node %d", n.ID()), n.GivenName(), n.IPs())
	}

	for _, svc := range l.ListServices() {
		name := svc.Name.WithoutPrefix()
		if svc.NameHolder != "" {
			name = ""
		}

		own(svc.Name.String(), name, svc.IPs())
	}
}

// failWrites makes every write of kind, such as INSERT, to table in the
// database of Services fail until the returned undo.
func (l *serviceLab) failWrites(kind, table string) func() {
	l.t.Helper()

	conn, err := sql.Open("sqlite", l.cfg.ServicesSQLitePath())
	require.NoError(l.t, err)
	l.t.Cleanup(func() { _ = conn.Close() })

	_, err = conn.ExecContext(
		l.t.Context(),
		"CREATE TRIGGER broken BEFORE "+kind+" ON "+table+
			" BEGIN SELECT RAISE(ABORT, 'disk is broken'); END",
	)
	require.NoError(l.t, err)

	return func() {
		_, err := conn.ExecContext(l.t.Context(), "DROP TRIGGER broken")
		require.NoError(l.t, err)
	}
}

// addressesInUse counts the addresses of the ranges, which must be small, that
// the allocator does not hand out.
func (l *serviceLab) addressesInUse() int {
	n := 0

	for _, p := range []*netip.Prefix{l.cfg.Prefixes.V4, l.cfg.Prefixes.V6} {
		for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
			if l.ipAlloc.InUseForTesting(ip) {
				n++
			}
		}
	}

	return n
}

func servicesOn(cfg *types.Config)  { cfg.Services.Enabled = true }
func servicesOff(cfg *types.Config) { cfg.Services.Enabled = false }

func prefixes(v4, v6 string) func(*types.Config) {
	return func(cfg *types.Config) {
		cfg.Prefixes.V4, cfg.Prefixes.V6 = nil, nil
		if v4 != "" {
			cfg.Prefixes.V4 = new(netip.MustParsePrefix(v4))
		}

		if v6 != "" {
			cfg.Prefixes.V6 = new(netip.MustParsePrefix(v6))
		}
	}
}

func allocation(strategy types.IPAllocationStrategy) func(*types.Config) {
	return func(cfg *types.Config) { cfg.Prefixes.Allocation = strategy }
}

var https = []tailcfg.ProtoPortRange{
	{Proto: 6, Ports: tailcfg.PortRange{First: 443, Last: 443}},
}

var strategies = []types.IPAllocationStrategy{
	types.IPAllocationStrategySequential,
	types.IPAllocationStrategyRandom,
}

func TestServiceKeepsItsAddresses(t *testing.T) {
	const v4, v6 = "100.64.7.0/24", "fd7a:115c:a1e0:7::/64"

	for name, tt := range map[string]struct{ v4, v6 string }{
		"both":      {v4, v6},
		"IPv4 only": {v4, ""},
		"IPv6 only": {"", v6},
	} {
		t.Run(name, func(t *testing.T) {
			l := newServiceLab(t, prefixes(tt.v4, tt.v6))

			svc := l.create("svc:web")
			require.Equal(t, tt.v4 != "", svc.IPv4 != nil)
			require.Equal(t, tt.v6 != "", svc.IPv6 != nil)

			if svc.IPv4 != nil {
				assert.True(t, l.cfg.Prefixes.V4.Contains(*svc.IPv4))
			}

			if svc.IPv6 != nil {
				assert.True(t, l.cfg.Prefixes.V6.Contains(*svc.IPv6))
			}

			ports := []tailcfg.ProtoPortRange{
				{Proto: 6, Ports: tailcfg.PortRange{First: 80, Last: 80}},
				{Proto: 6, Ports: tailcfg.PortRange{First: 8000, Last: 8010}},
			}
			updated, err := l.UpdateService("svc:web", ports)
			require.NoError(t, err)
			assert.Equal(t, svc.IPs(), updated.IPs())
			assert.Equal(t, ports, updated.Ports)

			l.restart()

			loaded := l.service("svc:web")
			assert.Equal(t, svc.ID, loaded.ID)
			assert.Equal(t, svc.IPs(), loaded.IPs())
			assert.Equal(t, ports, loaded.Ports)
			assert.Empty(t, loaded.NameHolder)
		})
	}
}

// TestServicesAndNodesShareTheRange uses up a small range with both, across
// restarts, so any address given out twice shows.
func TestServicesAndNodesShareTheRange(t *testing.T) {
	for _, strategy := range strategies {
		t.Run(string(strategy), func(t *testing.T) {
			// 14 addresses without the network and the broadcast address.
			l := newServiceLab(
				t,
				prefixes("100.64.7.0/28", "fd7a:115c:a1e0:7::/124"),
				allocation(strategy),
			)

			for i := range 7 {
				l.create(tailcfg.ServiceName(fmt.Sprintf("svc:service-%d", i)))

				if i%3 == 0 {
					l.restart()
				}

				l.join(fmt.Sprintf("machine-%d", i))
			}

			l.requireOneOwner()

			_, err := l.CreateService("svc:late", https)
			require.ErrorIs(t, err, db.ErrCouldNotAllocateIP)

			_, err = l.tryJoin("late")
			require.ErrorIs(t, err, db.ErrCouldNotAllocateIP)

			// Deleting a Service frees exactly its addresses, and its name.
			gone := l.service("svc:service-3")
			require.NoError(t, l.DeleteService("svc:service-3"))

			_, ok := l.GetService("svc:service-3")
			require.False(t, ok)

			node := l.join("service-3")
			assert.Equal(t, gone.IPs(), node.IPs())
			assert.Equal(t, "service-3", node.GivenName())

			l.restart()
			l.requireOneOwner()
			assert.Len(t, l.ListServices(), 6)
		})
	}
}

func TestServiceNames(t *testing.T) {
	l := newServiceLab(t, func(cfg *types.Config) {
		cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
			{Name: "Grafana.headscale.test.", Type: "A", Value: "100.64.0.100"},
		}
	})

	laptop := l.join("laptop")

	svc := l.create("svc:Web")
	assert.Equal(t, tailcfg.ServiceName("svc:web"), svc.Name)

	for name, want := range map[tailcfg.ServiceName]error{
		"svc:web":      ErrServiceExists,
		"svc:WEB":      ErrServiceExists,
		"svc:laptop":   ErrServiceNameTaken,
		"svc:Laptop":   ErrServiceNameTaken,
		"svc:grafana":  ErrServiceNameTaken,
		"web":          ErrServiceInvalid,
		"svc:":         ErrServiceInvalid,
		"svc:-web":     ErrServiceInvalid,
		"svc:a.b":      ErrServiceInvalid,
		"svc:under_db": ErrServiceInvalid,
		tailcfg.ServiceName("svc:" + strings.Repeat("a", 64)): ErrServiceInvalid,
	} {
		_, err := l.CreateService(name, https)
		require.ErrorIs(t, err, want, "%s", name)
	}

	check := func() {
		t.Helper()

		assert.Equal(t, svc.ID, l.service("svc:WEB").ID)

		_, _, err := l.RenameNode(laptop.ID(), "web")
		require.ErrorIs(t, err, ErrNodeNameNotUnique)

		_, _, err = l.RenameNode(laptop.ID(), "WEB")
		require.ErrorIs(t, err, ErrNodeNameNotUnique)
	}

	check()
	assert.Equal(t, "web-1", l.join("web").GivenName())

	l.restart()
	check()
	assert.Equal(t, "web-2", l.join("Web").GivenName())
	l.requireOneOwner()

	// The name is free once the Service is gone.
	require.NoError(t, l.DeleteService("svc:Web"))
	require.ErrorIs(t, l.DeleteService("svc:web"), ErrServiceNotFound)

	node, _, err := l.RenameNode(laptop.ID(), "web")
	require.NoError(t, err)
	assert.Equal(t, "web", node.GivenName())

	_, err = l.CreateService("svc:web", https)
	require.ErrorIs(t, err, ErrServiceNameTaken)
}

func TestServicePorts(t *testing.T) {
	l := newServiceLab(t)
	l.create("svc:web")

	for name, ports := range map[string][]tailcfg.ProtoPortRange{
		"too many": make([]tailcfg.ProtoPortRange, maxServicePorts+1),
		"empty":    {{Proto: 6}},
		"reversed": {{Proto: 6, Ports: tailcfg.PortRange{First: 2, Last: 1}}},
	} {
		_, err := l.CreateService("svc:db", ports)
		require.ErrorIs(t, err, ErrServiceInvalid, name)

		_, err = l.UpdateService("svc:web", ports)
		require.ErrorIs(t, err, ErrServiceInvalid, name)
	}

	_, err := l.UpdateService("svc:no", https)
	require.ErrorIs(t, err, ErrServiceNotFound)

	// No ports is a valid state, which a host can be set up before.
	_, err = l.CreateService("svc:bare", nil)
	require.NoError(t, err)
	_, err = l.UpdateService("svc:bare", nil)
	require.NoError(t, err)

	// What a caller does with a Service it got stays with the caller.
	got := l.service("svc:web")
	got.Ports[0].Proto = 17
	*got.IPv4 = netip.Addr{}

	assert.Equal(t, https, l.service("svc:web").Ports)
	assert.True(t, l.service("svc:web").IPv4.IsValid())
}

// TestServiceRaces lets Services and nodes reach for the same names and the
// same few addresses at the same time.
func TestServiceRaces(t *testing.T) {
	for _, strategy := range strategies {
		t.Run(string(strategy), func(t *testing.T) {
			l := newServiceLab(
				t,
				prefixes("100.64.7.0/25", "fd7a:115c:a1e0:7::/121"),
				allocation(strategy),
			)
			renamed := l.join("renamed")

			const rounds = 12

			for i := range rounds {
				label := fmt.Sprintf("web-x%d", i)
				name := tailcfg.ServiceName("svc:" + label)

				var (
					wg      sync.WaitGroup
					start   = make(chan struct{})
					mu      sync.Mutex
					created int
				)

				for n := range 3 {
					wg.Go(func() {
						<-start

						asked := name
						if n == 1 {
							asked = tailcfg.ServiceName("svc:" + strings.ToUpper(label))
						}

						_, err := l.CreateService(asked, https)
						if err == nil {
							mu.Lock()
							created++
							mu.Unlock()

							return
						}

						if !errors.Is(err, ErrServiceExists) {
							assert.ErrorIs(t, err, ErrServiceNameTaken)
						}
					})
				}

				if i%2 == 0 {
					wg.Go(func() {
						<-start

						_, err := l.tryJoin(label)
						assert.NoError(t, err)
					})
				} else {
					wg.Go(func() {
						<-start

						_, _, _ = l.RenameNode(renamed.ID(), label)
					})
				}

				close(start)
				wg.Wait()

				require.LessOrEqual(t, created, 1)
				l.requireOneOwner()

				for _, svc := range l.ListServices() {
					require.Empty(t, svc.NameHolder, "%s lost its name", svc.Name)
				}
			}

			l.restart()
			l.requireOneOwner()
		})
	}
}

func TestServiceSaveFails(t *testing.T) {
	l := newServiceLab(t, prefixes("100.64.7.0/28", "fd7a:115c:a1e0:7::/124"))
	node := l.join("host")
	web := l.create("svc:web")
	require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))

	fix := l.failWrites("INSERT", "services")

	_, err := l.CreateService("svc:db", https)
	require.ErrorContains(t, err, "disk is broken")
	fix()

	_, ok := l.GetService("svc:db")
	require.False(t, ok)
	require.Len(t, l.ListServices(), 1)
	assert.Equal(t, "db", l.join("db").GivenName(), "the name stayed reserved")

	// Of both ranges: two nodes, svc:web, and the first and last address.
	assert.Equal(t, 2*(3+2), l.addressesInUse(), "an address stayed reserved")

	fix = l.failWrites("UPDATE", "services")

	_, err = l.UpdateService("svc:web", nil)
	require.ErrorContains(t, err, "disk is broken")
	assert.Equal(t, https, l.service("svc:web").Ports)
	fix()

	fix = l.failWrites("DELETE", "services")

	require.ErrorContains(t, l.DeleteService("svc:web"), "disk is broken")
	assert.Equal(t, web.IPs(), l.service("svc:web").IPs())
	assert.Equal(t, "web-1", l.join("web").GivenName(), "the name was freed")
	l.requireOneOwner()
	fix()

	fix = l.failWrites("INSERT", "service_approvals")

	require.ErrorContains(
		t,
		l.ApproveServiceHost("svc:web", l.join("other").ID()),
		"disk is broken",
	)
	fix()

	fix = l.failWrites("INSERT", "service_approvals")

	require.ErrorContains(
		t,
		l.WithdrawServiceHost("svc:web", node.ID()),
		"disk is broken",
	)
	assert.Equal(t, []types.NodeID{node.ID()}, l.service("svc:web").Hosts)
	fix()
}

// TestServiceSavedDespiteAnError: a connection lost during the commit can leave
// a row of a Service whose creation failed. Memory knows nothing of it, so the
// row must not be in the way of its name or its addresses.
func TestServiceSavedDespiteAnError(t *testing.T) {
	run := func(t *testing.T, change ...func(*types.Config)) {
		t.Helper()

		l := newServiceLab(t, change...)
		kept := l.create("svc:kept")

		// The allocator hands out the next addresses in order.
		next4, next6 := kept.IPv4.Next(), kept.IPv6.Next()
		leftover := func(name tailcfg.ServiceName, ip4, ip6 netip.Addr) {
			t.Helper()

			require.NoError(t, l.serviceStore.db.Create(&types.Service{
				Name:  name,
				IPv4:  &ip4,
				IPv6:  &ip6,
				Ports: https,
			}))
		}

		leftover("svc:web", netip.MustParseAddr("100.64.0.200"), next6)

		_, ok := l.GetService("svc:web")
		require.False(t, ok)

		web := l.create("svc:web")
		assert.Equal(t, []netip.Addr{next4, next6}, web.IPs())

		// Another Service can get the addresses of the leftover row.
		leftover("svc:gone", next4.Next(), next6.Next())

		db := l.create("svc:db")
		assert.Equal(t, []netip.Addr{next4.Next(), next6.Next()}, db.IPs())

		l.restart()
		require.Len(t, l.ListServices(), 3)

		for _, svc := range []Service{kept, web, db} {
			assert.Equal(t, svc.ID, l.service(svc.Name).ID)
			assert.Equal(t, svc.IPs(), l.service(svc.Name).IPs())
		}

		require.NoError(t, l.DeleteService("svc:web"))
	}

	t.Run("sqlite", func(t *testing.T) { run(t) })
	t.Run("postgres", func(t *testing.T) {
		cfg := postgresTestConfig(t)
		run(t, func(c *types.Config) { c.Database = cfg.Database })
	})
}

// TestStoredDuplicateNameSkipsReservedNames: a crash can leave a node stored
// under the name of another, which the next start bumps. The bumped name must
// not be that of a Service or an extra DNS record.
func TestStoredDuplicateNameSkipsReservedNames(t *testing.T) {
	l := newServiceLab(t)
	first, second := l.join("web"), l.join("other")
	l.create("svc:web-1")

	require.NoError(
		t,
		l.DB().DB.Model(&types.Node{}).
			Where("id = ?", second.ID()).
			Update("given_name", "web").Error,
	)

	requireNames := func(want string) {
		t.Helper()

		for id, name := range map[types.NodeID]string{
			first.ID():  "web",
			second.ID(): want,
		} {
			node, ok := l.GetNodeByID(id)
			require.True(t, ok)
			require.Equal(t, name, node.GivenName())
		}

		require.Empty(t, l.service("svc:web-1").NameHolder)
		l.requireOneOwner()
	}

	l.restart()
	requireNames("web-2")

	l.restart(func(cfg *types.Config) {
		cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
			{Name: "web-2.headscale.test", Type: "A", Value: "100.64.0.100"},
		}
	})
	requireNames("web-3")
}

func TestServiceApprovals(t *testing.T) {
	l := newServiceLab(t)
	a, b, c, d := l.join("a"), l.join("b"), l.join("c"), l.join("d")
	all := []types.NodeView{a, b, c, d}

	for _, name := range []tailcfg.ServiceName{"svc:web", "svc:db"} {
		l.create(name)

		for _, n := range all {
			require.NoError(t, l.ApproveServiceHost(name, n.ID()))
			require.NoError(t, l.ApproveServiceHost(name, n.ID()), "approving twice")
		}
	}

	require.ErrorIs(t, l.ApproveServiceHost("svc:web", 999), ErrNodeNotInNodeStore)
	require.ErrorIs(t, l.ApproveServiceHost("svc:no", a.ID()), ErrServiceNotFound)
	require.NoError(t, l.WithdrawServiceHost("svc:web", a.ID()))
	require.NoError(t, l.WithdrawServiceHost("svc:web", a.ID()), "withdrawing twice")

	want := func(name tailcfg.ServiceName, nodes ...types.NodeView) {
		t.Helper()

		ids := make([]types.NodeID, 0, len(nodes))
		for _, n := range nodes {
			ids = append(ids, n.ID())
		}

		assert.ElementsMatch(t, ids, l.service(name).Hosts)
	}

	want("svc:web", b, c, d)
	want("svc:db", a, b, c, d)

	// Every way a node is deleted.
	_, err := l.DeleteNode(b)
	require.NoError(t, err)

	_, err = l.DeleteNodeIf(c.ID(), "")
	require.NoError(t, err)

	want("svc:web", d)
	want("svc:db", a, d)
	l.restart()
	want("svc:web", d)
	want("svc:db", a, d)
	assert.ElementsMatch(t, []types.NodeID{a.ID(), d.ID(), d.ID()}, l.storedApprovals())

	// Deleting a Service removes its approvals, and a new one of the same name
	// does not get them back.
	require.NoError(t, l.DeleteService("svc:db"))
	l.create("svc:db")
	want("svc:db")
	assert.Equal(t, []types.NodeID{d.ID()}, l.storedApprovals())

	_, _, err = l.DeleteUserIf(types.UserID(l.user.ID), true, false, "")
	require.NoError(t, err)
	want("svc:web")
	assert.Empty(t, l.storedApprovals())
}

// storedApprovals returns the node of every stored approval.
func (l *serviceLab) storedApprovals() []types.NodeID {
	l.t.Helper()

	_, approvals, err := l.serviceStore.db.Load()
	require.NoError(l.t, err)

	ids := make([]types.NodeID, 0, len(approvals))
	for _, a := range approvals {
		ids = append(ids, a.NodeID)
	}

	return ids
}

// TestServiceApprovalOfAnotherMachine: node IDs come from the main database,
// so after a restored backup one can name another machine.
func TestServiceApprovalOfAnotherMachine(t *testing.T) {
	l := newServiceLab(t)
	node, kept := l.join("host"), l.join("kept")
	l.create("svc:web")
	require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))
	require.NoError(t, l.ApproveServiceHost("svc:web", kept.ID()))

	// While the server runs, the machine behind the ID is what counts.
	l.nodeStore.UpdateNode(
		node.ID(),
		func(n *types.Node) { n.MachineKey = key.NewMachine().Public() },
	)
	assert.Equal(t, []types.NodeID{kept.ID()}, l.service("svc:web").Hosts)

	svc := l.service("svc:web")

	for _, a := range []types.ServiceApproval{
		{NodeID: node.ID(), MachineKey: key.NewMachine().Public()},
		{NodeID: 999, MachineKey: key.NewMachine().Public()},
	} {
		a.ServiceID = svc.ID
		require.NoError(t, l.serviceStore.db.SaveApproval(&a))
	}

	require.Len(t, l.storedApprovals(), 3)

	l.restart()

	assert.Equal(t, []types.NodeID{kept.ID()}, l.service("svc:web").Hosts)
	assert.Equal(t, []types.NodeID{kept.ID()}, l.storedApprovals())
}

// TestServiceApprovalRacesNodeDelete: whichever comes first, no approval of a
// deleted node stays.
func TestServiceApprovalRacesNodeDelete(t *testing.T) {
	l := newServiceLab(t)
	l.create("svc:web")

	for i := range 10 {
		node := l.join(fmt.Sprintf("host-%d", i))

		var wg sync.WaitGroup

		wg.Go(func() {
			err := l.ApproveServiceHost("svc:web", node.ID())
			if err != nil {
				assert.ErrorIs(t, err, ErrNodeNotInNodeStore)
			}
		})
		wg.Go(func() {
			_, err := l.DeleteNode(node)
			assert.NoError(t, err)
		})
		wg.Wait()

		require.Empty(t, l.service("svc:web").Hosts)
		require.Empty(t, l.storedApprovals())
	}
}

// captureLog returns what is logged from here to the end of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()

	var buf bytes.Buffer

	old, level := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(zerolog.SyncWriter(&buf))

	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	t.Cleanup(func() {
		log.Logger = old

		zerolog.SetGlobalLevel(level)
	})

	return &buf
}

// TestServicesOffAndOn: nodes that join while Services are off know nothing of
// them and keep what they got. The Service gets other addresses, and has its
// name back when the node gives it up.
func TestServicesOffAndOn(t *testing.T) {
	for _, strategy := range strategies {
		t.Run(string(strategy), func(t *testing.T) {
			// Small, so the random strategy has to take the same addresses.
			l := newServiceLab(
				t,
				prefixes("100.64.7.0/29", "fd7a:115c:a1e0:7::/125"),
				allocation(strategy),
			)
			web, other := l.create("svc:web"), l.create("svc:other")

			l.restart(servicesOff)

			_, ok := l.GetService("svc:web")
			require.False(t, ok)

			// Three nodes and two Services for six addresses.
			nodes := []types.NodeView{l.join("web"), l.join("laptop"), l.join("phone")}
			require.Equal(t, "web", nodes[0].GivenName())

			logged := captureLog(t)

			l.restart(servicesOn)
			l.requireOneOwner()
			l.WarnNodesHoldingExtraRecords()

			for _, n := range nodes {
				now, ok := l.GetNodeByID(n.ID())
				require.True(t, ok)
				assert.Equal(t, n.IPs(), now.IPs(), "a node lost its address")
				assert.Equal(t, n.GivenName(), now.GivenName(), "a node lost its name")
			}

			taken := set.Set[netip.Addr]{}
			for _, n := range nodes {
				taken.AddSlice(n.IPs())
			}

			for _, before := range []Service{web, other} {
				now := l.service(before.Name)
				require.Len(t, now.IPs(), 2)

				for i, ip := range before.IPs() {
					if taken.Contains(ip) {
						assert.Contains(t, logged.String(), ip.String())
						assert.NotEqual(t, ip, now.IPs()[i])
					} else {
						assert.Equal(t, ip, now.IPs()[i])
					}
				}
			}

			holder := fmt.Sprintf("node %d", nodes[0].ID())
			assert.Equal(t, holder, l.service("svc:web").NameHolder)
			assert.Empty(t, l.service("svc:other").NameHolder)
			assert.Contains(t, logged.String(), `"holder":"`+holder+`"`)

			// The new addresses are the Service's from now on.
			web = l.service("svc:web")
			l.restart()
			assert.Equal(t, web.IPs(), l.service("svc:web").IPs())

			_, _, err := l.RenameNode(nodes[0].ID(), "www")
			require.NoError(t, err)
			assert.Empty(t, l.service("svc:web").NameHolder)

			_, _, err = l.RenameNode(nodes[0].ID(), "web")
			require.ErrorIs(t, err, ErrNodeNameNotUnique)
			l.requireOneOwner()
		})
	}
}

// TestServicesComeBackToAFullRange: a Service without an address does not stop
// the server, and gets one at the first start that has one.
func TestServicesComeBackToAFullRange(t *testing.T) {
	l := newServiceLab(t, prefixes("100.64.7.0/30", ""))
	web := l.create("svc:web")

	l.restart(servicesOff)

	first, second := l.join("first"), l.join("second")
	assert.Contains(t, append(first.IPs(), second.IPs()...), *web.IPv4)

	logged := captureLog(t)

	l.restart(servicesOn)
	assert.Empty(t, l.service("svc:web").IPs())
	assert.Contains(t, logged.String(), "service stays without an address")
	l.requireOneOwner()

	_, err := l.DeleteNode(first)
	require.NoError(t, err)
	l.restart()
	assert.Equal(t, first.IPs(), l.service("svc:web").IPs())
	l.requireOneOwner()
}

// TestExtraRecordTakesServiceName: an admin can add a record with the name of
// a Service, as with that of a node.
func TestExtraRecordTakesServiceName(t *testing.T) {
	l := newServiceLab(t)
	l.create("svc:web")

	l.restart(func(cfg *types.Config) { cfg.StartDNS(nil) })
	assert.Empty(t, l.service("svc:web").NameHolder)

	logged := captureLog(t)

	l.cfg.SetExtraRecords(
		[]tailcfg.DNSRecord{{Name: "web.headscale.test", Value: "100.64.0.9"}},
	)
	l.WarnNodesHoldingExtraRecords()
	assert.Equal(t, "an extra DNS record", l.service("svc:web").NameHolder)
	assert.Contains(t, logged.String(), "service is without its name")

	l.cfg.SetExtraRecords(nil)
	assert.Empty(t, l.service("svc:web").NameHolder)
}

// TestNodeWithServiceNameGetsNoCertificate: a node names itself, so a name the
// admin gave to a Service must not get it a certificate.
func TestNodeWithServiceNameGetsNoCertificate(t *testing.T) {
	l := newServiceLab(t, func(cfg *types.Config) {
		cfg.DNSConfig.Certificates.Enabled = true
	})
	l.create("svc:web")
	l.restart(servicesOff)

	node := l.join("web")
	domain, ok := node.CertDomain(l.cfg)
	require.True(t, ok)
	assert.Equal(t, "web.headscale.test", domain)

	l.restart(servicesOn)

	_, ok = node.CertDomain(l.cfg)
	assert.False(t, ok)

	require.NoError(t, l.DeleteService("svc:web"))

	_, ok = node.CertDomain(l.cfg)
	assert.True(t, ok)
}

func TestServicesOffLeavesTheDatabaseAlone(t *testing.T) {
	l := newServiceLab(t, servicesOff)
	path := l.cfg.ServicesSQLitePath()
	node := l.join("web")

	_, err := l.CreateService("svc:web", https)
	require.ErrorIs(t, err, ErrServicesDisabled)
	_, err = l.UpdateService("svc:web", https)
	require.ErrorIs(
		t,
		err,
		ErrServicesDisabled,
	)
	require.ErrorIs(
		t,
		l.DeleteService("svc:web"),
		ErrServicesDisabled,
	)
	require.ErrorIs(
		t,
		l.ApproveServiceHost("svc:web", node.ID()),
		ErrServicesDisabled,
	)
	require.ErrorIs(
		t,
		l.WithdrawServiceHost("svc:web", node.ID()),
		ErrServicesDisabled,
	)
	assert.Empty(t, l.ListServices())

	_, err = l.DeleteNode(node)
	require.NoError(t, err)
	require.NoError(t, l.Close())

	files, err := filepath.Glob(filepath.Dir(path) + "/services*")
	require.NoError(t, err)
	assert.Empty(t, files)

	// A file that cannot be a database stops the server only when it is used.
	require.NoError(t, os.WriteFile(path, []byte("not a database, and long"), 0o600))

	l.State = nil
	l.restart()
	require.NoError(t, l.Close())

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "not a database, and long", string(content))

	l.cfg.Services.Enabled = true
	_, err = NewState(t.Context(), l.cfg)
	require.Error(t, err)
}

// TestServicesLeaveTheMainDatabaseAlone compares the whole schema, as
// upstream's check at its start does. That upstream opens the file was tried
// with its own binary.
func TestServicesLeaveTheMainDatabaseAlone(t *testing.T) {
	schema := func(path string) []string {
		conn, err := sql.Open("sqlite", path)
		require.NoError(t, err)

		defer conn.Close()

		rows, err := conn.QueryContext(
			t.Context(),
			"SELECT type || ' ' || name || ' ' || coalesce(sql, '') FROM sqlite_master UNION ALL SELECT 'migration ' || id FROM migrations ORDER BY 1",
		)
		require.NoError(t, err)

		defer rows.Close()

		var out []string

		for rows.Next() {
			var s string
			require.NoError(t, rows.Scan(&s))
			out = append(out, s)
		}

		require.NoError(t, rows.Err())

		return out
	}

	l := newServiceLab(t, servicesOff)
	node := l.join("host")
	before := schema(l.cfg.SQLitePath())
	require.NotEmpty(t, before)

	l.restart(servicesOn)
	l.create("svc:web")
	require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))
	l.restart()
	assert.Equal(t, before, schema(l.cfg.SQLitePath()))

	l.restart(servicesOff)
	assert.Equal(t, before, schema(l.cfg.SQLitePath()))

	_, ok := l.GetNodeByID(node.ID())
	assert.True(t, ok)
}

// TestServicesAndConfiguredRanges: a Service keeps its addresses when the
// ranges change, as a node does, and gets one of a family that is added. The
// backfill of node addresses never touches a Service.
func TestServicesAndConfiguredRanges(t *testing.T) {
	const v4, v6 = "100.64.7.0/29", "fd7a:115c:a1e0:7::/125"

	l := newServiceLab(t, prefixes(v4, ""))
	web, node := l.create("svc:web"), l.join("laptop")
	require.Nil(t, web.IPv6)

	backfill := func() {
		t.Helper()

		before := l.ListServices()

		_, _, err := l.BackfillNodeIPs()
		require.NoError(t, err)
		assert.Equal(t, before, l.ListServices())
		l.requireOneOwner()
	}

	// A family is added: the Service has an address of it before the backfill
	// hands them to nodes.
	l.restart(prefixes(v4, v6))

	both := l.service("svc:web")
	require.Equal(t, web.IPv4, both.IPv4)
	require.NotNil(t, both.IPv6)
	backfill()

	laptop, ok := l.GetNodeByID(node.ID())
	require.True(t, ok)
	require.Len(t, laptop.IPs(), 2)

	// The ranges move: nothing changes, and new ones are from the new range.
	l.restart(prefixes("100.64.8.0/29", "fd7a:115c:a1e0:8::/125"))
	assert.Equal(t, both.IPs(), l.service("svc:web").IPs())
	backfill()

	db := l.create("svc:db")
	assert.True(t, l.cfg.Prefixes.V4.Contains(*db.IPv4))

	// A family is removed: the Service keeps its address, so nobody else gets
	// it when the family is back.
	l.restart(prefixes("", v6))
	backfill()
	assert.Equal(t, both.IPs(), l.service("svc:web").IPs())

	// The first range is back, and full of nodes.
	l.restart(prefixes(v4, v6))

	for i := range 4 {
		_, _ = l.tryJoin(fmt.Sprintf("machine-%d", i))
	}

	backfill()
	assert.Equal(t, both.IPs(), l.service("svc:web").IPs())
}

func TestServicesOnPostgres(t *testing.T) {
	cfg := postgresTestConfig(t)
	l := newServiceLab(t, func(c *types.Config) { c.Database = cfg.Database })

	a, b := l.join("a"), l.join("b")
	web := l.create("svc:web")
	l.create("svc:db")
	require.NoError(t, l.ApproveServiceHost("svc:web", a.ID()))
	require.NoError(t, l.ApproveServiceHost("svc:web", b.ID()))
	require.NoError(t, l.WithdrawServiceHost("svc:web", a.ID()))

	_, err := l.UpdateService("svc:web", nil)
	require.NoError(t, err)
	require.NoError(t, l.DeleteService("svc:db"))

	l.restart()

	got := l.service("svc:web")
	assert.Equal(t, web.IPs(), got.IPs())
	assert.Empty(t, got.Ports)
	assert.Equal(t, []types.NodeID{b.ID()}, got.Hosts)
	assert.Len(t, l.ListServices(), 1)
	assert.Equal(t, "web-1", l.join("web").GivenName())
	l.requireOneOwner()

	// Automatic approvals and withdrawals.
	l.setPolicy(webApprover)

	auto, withdrawn := l.joinTagged("auto", "tag:web"), l.joinTagged("no", "tag:web")
	l.offer(auto, "web")
	l.offer(withdrawn, "web")
	require.NoError(t, l.WithdrawServiceHost("svc:web", withdrawn.ID()))
	l.requireHosts([]types.NodeView{auto}, []types.NodeView{b}, "on PostgreSQL")
	l.offer(withdrawn, "web")
	l.requireHosts([]types.NodeView{auto}, []types.NodeView{b}, "on PostgreSQL")

	for _, n := range []types.NodeView{b, auto, withdrawn} {
		_, err = l.DeleteNode(n)
		require.NoError(t, err)
	}

	assert.Empty(t, l.storedApprovals())

	var tables []string

	require.NoError(
		t,
		l.DB().
			DB.Raw("SELECT schemaname || '.' || tablename FROM pg_catalog.pg_tables WHERE tablename LIKE 'service%' OR tablename = 'migrations' ORDER BY 1").
			Scan(&tables).
			Error,
	)
	assert.Equal(
		t,
		[]string{
			"headscale_services.migrations",
			"headscale_services.service_approvals",
			"headscale_services.services",
			"public.migrations",
		},
		tables,
	)
}
