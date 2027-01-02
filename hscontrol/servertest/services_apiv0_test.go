package servertest_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// drain is the machine keeping svc:grafana for the connections it has.
func (n *serveNet) drain(c *serveClient) {
	n.Helper()

	c.c2n.offer("grafana")

	c.c2n.mu.Lock()
	c.c2n.res.ServicesHash = "drained"
	c.c2n.res.VIPServices[0].Active = false
	c.c2n.mu.Unlock()

	reportServices(n.T, c.TestClient, "drained")
}

// TestServicesV0States is the answer of API v0 in each state of a Service and
// its hosts, with machines that report over the wire.
func TestServicesV0States(t *testing.T) {
	t.Parallel()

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
	n.users["alice"] = n.srv.CreateUser(t, "alice")
	n.setRules(`"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]`)

	api, ctx := v0Client(t, n.srv), t.Context()

	svc, err := clientv0.Got(api.CreateServiceWithResponse(
		ctx,
		clientv0.CreateServiceBody{Name: "svc:grafana", Ports: []string{"tcp:80"}},
	))
	require.NoError(t, err)
	assert.Equal(t, "grafana."+realDomain, svc.DnsName)
	assert.Len(t, svc.Addresses, 2)
	assert.Empty(t, svc.Hosts)

	// state waits until the hosts are as want says, each as "name approval
	// offer" and what else is so. The list and the single read agree.
	state := func(what string, want ...string) {
		t.Helper()

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			one, err := clientv0.Got(api.GetServiceWithResponse(ctx, "svc:grafana"))
			if !assert.NoError(c, err) {
				return
			}

			list, err := clientv0.Got(api.ListServicesWithResponse(ctx, nil))
			if !assert.NoError(c, err) {
				return
			}

			assert.Equal(c, []clientv0.Service{one}, list.Services)
			assert.Equal(c, want, hostLines(one))
		}, 30*time.Second, 10*time.Millisecond, what)
	}

	approve := func(c *serveClient, approved bool) {
		t.Helper()

		_, err := clientv0.Got(api.SetServiceApprovalWithResponse(
			ctx,
			"svc:grafana",
			c.id.String(),
			clientv0.SetServiceApprovalBody{Approved: approved},
		))
		require.NoError(t, err)
	}

	waiting := n.join("waiting", "alice", nil, "tag:other")
	n.offer(waiting, "grafana")
	state("one that waits", "waiting not-approved active tcp:443")

	approve(waiting, true)
	state("approved by hand", "waiting approved:manual active tcp:443 serving")

	auto := n.join("auto", "alice", nil, "tag:web")
	n.offer(auto, "grafana")
	state(
		"two that qualify",
		"waiting approved:manual active tcp:443 serving",
		"auto approved:auto active tcp:443",
	)

	n.drain(waiting)
	state(
		"draining",
		"waiting approved:manual draining tcp:443 serving",
		"auto approved:auto active tcp:443",
	)

	approve(waiting, false)
	state(
		"withdrawn",
		"waiting not-approved draining tcp:443 withdrawn",
		"auto approved:auto active tcp:443 serving",
	)

	n.offer(waiting)
	state("it stopped offering", "auto approved:auto active tcp:443 serving")

	untagged := n.join("untagged", "alice", nil)
	n.offer(untagged, "grafana", "loki")
	approve(untagged, true)
	auto.Disconnect(t)
	state(
		"offline, which keeps the Service, and untagged",
		"auto approved:auto active tcp:443 serving offline",
		"untagged approved:manual active tcp:443 untagged",
	)

	// What nobody created is apart.
	undefined, err := clientv0.Got(api.ListServicesWithResponse(
		ctx,
		&clientv0.ListServicesParams{Undefined: new(true)},
	))
	require.NoError(t, err)
	require.Len(t, undefined.Services, 1)
	assert.Equal(t, "svc:loki", undefined.Services[0].Name)
	assert.False(t, undefined.Services[0].Defined)
	assert.True(t, undefined.Services[0].Created.IsNull())
	assert.Equal(
		t,
		[]string{"untagged not-approved active tcp:443 untagged"},
		hostLines(undefined.Services[0]),
	)

	// A DNS record takes the name, and the next write of anything shows it.
	n.srv.SetExtraRecords([]tailcfg.DNSRecord{
		{Name: "grafana." + realDomain, Value: "192.0.2.1"},
	})

	one, err := clientv0.Got(api.GetServiceWithResponse(ctx, "svc:grafana"))
	require.NoError(t, err)
	assert.Equal(
		t,
		clientv0.ServiceNameHolder{Kind: "dnsRecord", Name: "grafana." + realDomain},
		one.NameHolder.MustGet(),
	)
	state(
		"without its name",
		"auto approved:auto active tcp:443 offline",
		"untagged approved:manual active tcp:443 untagged",
	)

	// A machine has the name of a Service that is to be created.
	n.join("laptop", "alice", nil)

	resp, err := api.CreateServiceWithResponse(
		ctx,
		clientv0.CreateServiceBody{Name: "svc:laptop", Ports: []string{}},
	)
	require.NoError(t, err)
	assert.Equal(t, http.StatusConflict, resp.StatusCode())
}

func hostLines(svc clientv0.Service) []string {
	lines := make([]string, 0, len(svc.Hosts))

	for _, h := range svc.Hosts {
		line := []string{h.Name, string(h.Approval), string(h.Offer)}

		line = append(line, h.Ports...)
		for _, o := range h.Obstacles {
			line = append(line, string(o))
		}

		for word, is := range map[string]bool{
			"withdrawn": h.Withdrawn,
			"serving":   h.Serving,
		} {
			if is {
				line = append(line, word)
			}
		}

		if !h.ConnectedToControl {
			line = append(line, "offline")
		}

		lines = append(lines, strings.Join(line, " "))
	}

	return lines
}
