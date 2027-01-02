package servertest_test

// Who may have the certificate of a Service, through real control clients that
// stay connected: what each is sent, and which challenges it may publish.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/dns/dnstest"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/netmap"
)

// certNet is a server with certificates and the Services grafana, for which
// the policy approves tag:web, web and db. Machines join it by hand.
type certNet struct {
	*serveNet

	provider *dnstest.Provider
}

func newCertNet(t *testing.T, options ...servertest.ServerOption) *certNet {
	t.Helper()

	provider := &dnstest.Provider{}
	n := &certNet{
		serveNet: &serveNet{
			T: t,
			srv: servertest.NewServer(t, append(
				[]servertest.ServerOption{
					servertest.WithServices(),
					servertest.WithMagicDNS(realDomain),
					servertest.WithCertificates(provider),
					servertest.WithNodeStoreBatchTimeout(time.Millisecond),
				},
				options...,
			)...),
			users: map[string]*types.User{},
		},
		provider: provider,
	}
	n.st = n.srv.State()
	n.setRules(`"acls": []`)
	n.users["alice"] = n.srv.CreateUser(t, "alice")

	return n
}

func (n *certNet) define(names ...string) {
	n.Helper()

	for _, name := range names {
		_, err := n.st.CreateService(tailcfg.ServiceName("svc:"+name), nil)
		require.NoError(n, err)
	}
}

// write changes the machine as no API does.
func (n *certNet) write(c *serveClient, edit func(*types.Node)) {
	n.Helper()

	view, ok := n.st.GetNodeByID(c.id)
	require.True(n, ok)

	node := view.AsStruct()
	edit(node)
	n.st.PutNodeInStoreForTest(*node)
	n.srv.App.Change(change.NodeAdded(c.id))
}

// ask publishes the record as the machine, and returns what the server says.
func (n *certNet) ask(c *serveClient, recordType, name string) error {
	sum := sha256.Sum256([]byte(name))

	return c.Direct().SetDNS(n.Context(), &tailcfg.SetDNSRequest{
		NodeKey: c.Direct().GetPersist().PrivateNodeKey().Public(),
		Name:    name,
		Type:    recordType,
		// The same for a name each time: a resend fills no slot and does
		// not wait for the cache of another value.
		Value: base64.RawURLEncoding.EncodeToString(sum[:]),
	})
}

// challenge asks for the challenge of a name in the tailnet.
func (n *certNet) challenge(c *serveClient, name string) error {
	return n.ask(c, "TXT", types.ACMEChallengePrefix+name+"."+realDomain)
}

// requireNames waits until the machine, which stays connected, is sent exactly
// these names, and the https capability if there are any.
func (n *certNet) requireNames(msg string, c *serveClient, names ...string) {
	n.Helper()

	want := make([]string, 0, len(names))
	for _, name := range names {
		want = append(want, name+"."+realDomain)
	}

	require.EventuallyWithT(n, func(ct *assert.CollectT) {
		nm := c.Netmap()
		if assert.NotNil(ct, nm) {
			assert.Equal(ct, want, append([]string{}, nm.DNS.CertDomains...))
			assert.Equal(ct, len(want) > 0, hasCap(nm, nodecap.HTTPS))
		}
	}, 15*time.Second, 5*time.Millisecond, "%s: %s", msg, c.Name)
}

// requireAgrees checks that the names sent, the capability and the challenges
// accepted are the same set, out of every name there is.
func (n *certNet) requireAgrees(msg string, c *serveClient, names ...string) {
	n.Helper()
	n.requireAccepts(msg, c, names...)
	n.requireNames(msg, c, names...)
	n.requireAccepts(msg, c, names...)
}

func (n *certNet) requireAccepts(msg string, c *serveClient, names ...string) {
	n.Helper()

	all := []string{"host", "other", "grafana", "web", "db", "gone"}
	for _, name := range append(slices.Clone(names), all...) {
		err := n.challenge(c, name)
		if slices.Contains(names, name) {
			require.NoError(n, err, "%s: %s asks for %s", msg, c.Name, name)
		} else {
			require.ErrorContains(n, err, "403", "%s: %s asks for %s", msg, c.Name, name)
		}
	}
}

// TestServiceCertConditions goes through everything a machine needs for the
// certificate of a Service, takes each away alone, and gives it back. Each
// time the next request is refused, and the connected machine loses the name.
func TestServiceCertConditions(t *testing.T) {
	t.Parallel()

	n := newCertNet(t)
	n.define("grafana", "web", "db")
	host := n.join("host", "alice", nil, "tag:web")
	other := n.join("other", "alice", nil, "tag:web")

	n.requireAgrees("nothing approved", host, "host")

	// An offer alone gives nothing. The policy approves grafana for the tag.
	n.offer(host, "grafana", "web")
	// The server asks the machine for its list first.
	n.requireNames("approved by the policy", host, "host", "grafana")
	n.requireAgrees("approved by the policy", host, "host", "grafana")
	require.NoError(t, n.st.ApproveServiceHost("svc:web", host.id))
	n.requireAgrees("and by hand", host, "host", "grafana", "web")

	// Approved for another Service, and before it offers it.
	require.NoError(t, n.st.ApproveServiceHost("svc:db", other.id))
	n.requireAgrees("approved for another", other, "other", "db")

	record := func(names ...string) {
		records := make([]tailcfg.DNSRecord, 0, len(names))
		for _, name := range names {
			records = append(
				records,
				tailcfg.DNSRecord{Name: name + "." + realDomain, Value: "100.64.0.9"},
			)
		}

		n.srv.SetExtraRecords(records)
	}

	for _, tt := range []struct {
		name       string
		lose, back func()
		// left are the names while it is missing.
		left []string
		// refused is set where the server refuses the machine's own name too,
		// which it is still sent.
		refused bool
	}{
		{
			name: "the approval by hand",
			lose: func() { require.NoError(t, n.st.WithdrawServiceHost("svc:web", host.id)) },
			back: func() { require.NoError(t, n.st.ApproveServiceHost("svc:web", host.id)) },
			left: []string{"host", "grafana"},
		},
		{
			name: "the approval by the policy",
			lose: func() {
				require.NoError(t, n.st.WithdrawServiceHost("svc:grafana", host.id))
			},
			back: func() {
				require.NoError(t, n.st.ApproveServiceHost("svc:grafana", host.id))
			},
			left: []string{"host", "web"},
		},
		{
			name: "the tag",
			lose: func() {
				n.write(host, func(node *types.Node) {
					user := n.users["alice"]
					node.Tags, node.UserID, node.User = nil, &user.ID, user
				})
			},
			back: func() { n.change(n.st.SetNodeTags(host.id, []string{"tag:web"})) },
			left: []string{"host"},
		},
		{
			name: "the approval as a device",
			lose: func() { n.change(n.st.SetNodeApproval(host.id, "", false)) },
			back: func() { n.change(n.st.SetNodeApproval(host.id, "", true)) },
		},
		{
			name: "a valid key",
			lose: func() {
				n.change(n.st.ExpireNodeAt(host.id, time.Now().Add(-time.Minute)))
			},
			back: func() {
				n.change(n.st.SetNodeExpiry(host.id, new(time.Now().Add(time.Hour))))
			},
			left:    []string{"host"},
			refused: true,
		},
		{
			name: "the name, which is a record now",
			lose: func() { record("web") },
			back: func() { record() },
			left: []string{"host", "grafana"},
		},
		{
			// As for its own name: a wildcard would cover the record.
			name: "nothing below the name",
			lose: func() { record("nas.web") },
			back: func() { record() },
			left: []string{"host", "grafana"},
		},
		{
			name: "a name of its own, which is a record now",
			lose: func() { record("host") },
			back: func() { record() },
		},
		{
			name: "the Service",
			lose: func() { require.NoError(t, n.st.DeleteService("svc:web")) },
			back: func() {
				n.define("web")
				n.requireAgrees("the approval went with it", host, "host", "grafana")
				require.NoError(t, n.st.ApproveServiceHost("svc:web", host.id))
			},
			left: []string{"host", "grafana"},
		},
	} {
		tt.lose()

		if tt.refused {
			n.requireAccepts("without "+tt.name, host)
			n.requireNames("without "+tt.name, host, tt.left...)
		} else {
			n.requireAgrees("without "+tt.name, host, tt.left...)
		}

		tt.back()
		n.requireAgrees("again with "+tt.name, host, "host", "grafana", "web")
		n.requireAgrees("no concern of this one: "+tt.name, other, "other", "db")
	}

	// An expiry nobody writes: the time passes, and the server notices.
	soon := time.Now().Add(2 * time.Second)
	n.change(n.st.ExpireNodeAt(host.id, soon))
	n.requireAgrees("expires soon", host, "host", "grafana", "web")
	time.Sleep(time.Until(soon)) //nolint:forbidigo // the key has to expire
	n.requireAccepts("expired on its own", host)

	_, changes, found := n.st.ExpireExpiredNodes(soon.Add(-time.Second))
	require.True(t, found)
	n.srv.App.Change(changes...)
	n.requireNames("expired on its own", host, "host")
}

// TestServiceCertExactName: only the exact record of the Service's challenge is
// accepted, and nothing else reaches the DNS provider.
func TestServiceCertExactName(t *testing.T) {
	t.Parallel()

	n := newCertNet(t)
	n.define("desk")
	host := n.join("host", "alice", nil, "tag:web")
	require.NoError(t, n.st.ApproveServiceHost("svc:desk", host.id))

	const exact = types.ACMEChallengePrefix + "desk." + realDomain

	for _, tt := range []struct{ kind, name, code string }{
		{"TXT", types.ACMEChallengePrefix + "Desk." + realDomain, "403"},
		{"TXT", strings.ToUpper(exact), "403"},
		// These two fold to s and k.
		{"TXT", types.ACMEChallengePrefix + "de\u017fk." + realDomain, "403"},
		{"TXT", types.ACMEChallengePrefix + "des\u212a." + realDomain, "403"},
		// Cyrillic е.
		{"TXT", types.ACMEChallengePrefix + "d\u0435sk." + realDomain, "403"},
		{"TXT", types.ACMEChallengePrefix + "www.desk." + realDomain, "403"},
		{"TXT", types.ACMEChallengePrefix + "*.desk." + realDomain, "403"},
		{"TXT", types.ACMEChallengePrefix + realDomain, "403"},
		{"TXT", types.ACMEChallengePrefix + exact, "403"},
		{"TXT", types.ACMEChallengePrefix + "svc:desk." + realDomain, "403"},
		{"TXT", exact + ".", "403"},
		{"TXT", " " + exact, "403"},
		{"TXT", exact + ".example.net", "403"},
		{"TXT", "desk." + realDomain, "403"},
		{"TXT", "", "403"},
		{"CNAME", exact, "400"},
		{"A", exact, "400"},
		{"txt", exact, "400"},
		{"", exact, "400"},
	} {
		require.ErrorContains(t, n.ask(host, tt.kind, tt.name), tt.code, "%+v", tt)
	}

	assert.Empty(t, n.provider.Calls())
	require.NoError(t, n.ask(host, "TXT", exact))
	assert.Len(t, n.provider.Values(exact+"."), 1)
	assert.Len(t, n.provider.Calls(), 1)
}

// TestServiceCertSlots: a host of six Services publishes the challenges of all
// at once. Names it gives itself bring none, and a withdrawal takes one back.
func TestServiceCertSlots(t *testing.T) {
	t.Parallel()

	const services = 6

	n := newCertNet(t)
	host := n.join("host", "alice", nil, "tag:web")
	names := make([]string, 0, services)

	for i := range services {
		names = append(names, fmt.Sprintf("app-%d", i))
	}

	n.define(names...)

	for _, name := range names {
		require.NoError(
			t,
			n.st.ApproveServiceHost(tailcfg.ServiceName("svc:"+name), host.id),
		)
	}

	n.requireNames("six", host, append([]string{"host"}, names...)...)

	for _, name := range names {
		require.NoError(t, n.challenge(host, name))
	}

	// Four of its own, each under another name, as without Services.
	for i := range 4 {
		name := fmt.Sprintf("own-%d", i)
		_, c, err := n.st.RenameNode(host.id, name)
		require.NoError(t, err)
		n.srv.App.Change(c)
		require.NoError(t, n.challenge(host, name))
	}

	n.change(n.st.RenameNode(host.id, "own-more"))
	require.ErrorContains(t, n.challenge(host, "own-more"), "429")

	// A retry of an order is none too many.
	require.NoError(t, n.challenge(host, names[0]))

	// A new Service is one more, and only while it is approved.
	n.define("extra")
	require.NoError(t, n.st.ApproveServiceHost("svc:extra", host.id))
	require.NoError(t, n.st.WithdrawServiceHost("svc:extra", host.id))
	require.ErrorContains(t, n.challenge(host, "own-more"), "429")
	require.NoError(t, n.st.ApproveServiceHost("svc:extra", host.id))
	require.NoError(t, n.challenge(host, "own-more"))
	require.ErrorContains(t, n.challenge(host, "extra"), "429")
}

func hasNames(count int) func(*netmap.NetworkMap) bool {
	return func(nm *netmap.NetworkMap) bool {
		return nm != nil && len(nm.DNS.CertDomains) == count
	}
}

// TestServiceCertHostsNothing: a machine without a Service to host is sent the
// same bytes whether Services are on, and others host some, or off.
func TestServiceCertHostsNothing(t *testing.T) {
	t.Parallel()

	sent := func(options ...servertest.ServerOption) (string, string) {
		provider := &dnstest.Provider{}
		srv := servertest.NewServer(t, append(
			[]servertest.ServerOption{
				servertest.WithMagicDNS(realDomain),
				servertest.WithCertificates(provider),
			},
			options...,
		)...)
		_, _, err := srv.State().UpdatePolicy([]byte(`{` + realMembers + `"acls": []}`))
		require.NoError(t, err)

		user := srv.CreateUser(t, "alice")
		first := servertest.NewClient(
			t,
			srv,
			"host",
			servertest.WithUser(user),
			servertest.WithTags("tag:web"),
		)

		if srv.State().ServicesEnabled() {
			_, err = srv.State().CreateService("svc:web", nil)
			require.NoError(t, err)

			err = srv.State().ApproveServiceHost("svc:web", findNodeID(t, srv, "host"))
			require.NoError(t, err)
			first.WaitForCondition(t, "the host has both", 10*time.Second, hasNames(2))
		}

		c := servertest.NewClient(
			t,
			srv,
			"idle",
			servertest.WithUser(user),
			servertest.WithTags("tag:web"),
		)
		c.WaitForCondition(t, "a name", 10*time.Second, hasNames(1))

		nm := c.Netmap()
		dns, err := json.Marshal(nm.DNS)
		require.NoError(t, err)

		caps, err := json.Marshal(nm.SelfNode.CapMap())
		require.NoError(t, err)

		return string(dns), string(caps)
	}

	offDNS, offCaps := sent()
	onDNS, onCaps := sent(servertest.WithServices())

	assert.Equal(t, offDNS, onDNS)
	assert.JSONEq(t, offCaps, onCaps)
	assert.Contains(t, offDNS, `"CertDomains":["idle.`+realDomain+`"]`)
	assert.Contains(t, offCaps, `"https":`)
}
