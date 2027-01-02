package servertest_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tsclient "tailscale.com/client/tailscale/v2"
)

// newAPINet is a server on a real port without a Service, whose policy
// approves hosts of svc:grafana with tag:web.
func newAPINet(t *testing.T, options ...servertest.ServerOption) (*serveNet, string) {
	t.Helper()

	srv := servertest.NewServer(t, append(
		[]servertest.ServerOption{
			servertest.WithMagicDNS(realDomain),
			servertest.WithNodeStoreBatchTimeout(time.Millisecond),
			servertest.WithRealListener(),
		},
		options...,
	)...)
	n := &serveNet{T: t, srv: srv, st: srv.State(), users: map[string]*types.User{}}
	n.users["alice"] = srv.CreateUser(t, "alice")
	n.setRules(`"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]`)

	return n, srv.CreateAPIKey(t, n.users["alice"])
}

// apiCall sends one request with key as a bearer token.
func apiCall(t *testing.T, method, url, key, body string) (int, []byte) {
	t.Helper()

	req, err := http.NewRequestWithContext(
		t.Context(),
		method,
		url,
		strings.NewReader(body),
	)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, out
}

// requireAPIError checks an error of Tailscale's client.
func requireAPIError(t *testing.T, err error, status int, message string) {
	t.Helper()

	var apiErr tsclient.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, status, apiErr.Status, "%s", err)
	assert.Contains(t, apiErr.Message, message)
}

// TestServicesGoClient is Tailscale's own client managing Services.
func TestServicesGoClient(t *testing.T) {
	t.Parallel()

	n, key := newAPINet(t, servertest.WithServices())
	ctx := t.Context()
	services := goClient(t, n.srv.URL, key).Services()

	list, err := services.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list)

	want := tsclient.Service{
		Name:        "svc:grafana",
		DisplayName: "Grafana",
		Comment:     "dashboards\nof all",
		Annotations: map[string]string{"example.com/owner": `{"a":1}`},
		Ports:       []string{"tcp:80", "tcp:8000-8010", "do-not-validate"},
	}
	require.NoError(t, services.CreateOrUpdate(ctx, want))

	got, err := services.Get(ctx, "svc:grafana")
	require.NoError(t, err)
	require.Len(t, got.Addrs, 2)
	assert.True(t, netip.MustParseAddr(got.Addrs[0]).Is4())
	assert.True(t, netip.MustParseAddr(got.Addrs[1]).Is6())

	want.Addrs = got.Addrs
	assert.Equal(t, want, *got)

	// A change replaces every field, and the addresses stay.
	changed := tsclient.Service{Name: "svc:grafana", Ports: []string{"tcp:443"}}
	require.NoError(t, services.CreateOrUpdate(ctx, changed))

	list, err = services.List(ctx)
	require.NoError(t, err)

	changed.Addrs = want.Addrs
	require.Equal(t, []tsclient.Service{changed}, list)

	// As the Kubernetes operator does, which sends back what it read.
	require.NoError(t, services.CreateOrUpdate(ctx, changed))

	for name, tt := range map[string]struct {
		svc     tsclient.Service
		status  int
		message string
	}{
		"address of a Service that exists": {
			tsclient.Service{
				Name:  "svc:grafana",
				Addrs: []string{"100.64.0.99", want.Addrs[1]},
			},
			http.StatusBadRequest,
			"addrs: the addresses of a Service cannot be changed",
		},
		"address of a new Service": {
			tsclient.Service{Name: "svc:new", Addrs: []string{"100.64.0.99"}},
			http.StatusBadRequest,
			"addrs: Headscale assigns",
		},
		"no address": {
			tsclient.Service{Name: "svc:new", Addrs: []string{"x"}},
			http.StatusBadRequest,
			`addrs: "x" is not an IP address`,
		},
		"tags": {
			tsclient.Service{Name: "svc:new", Tags: []string{"tag:web"}},
			http.StatusBadRequest,
			"tags: Headscale does not approve",
		},
		"type": {
			tsclient.Service{Name: "svc:new", ServiceType: "http"},
			http.StatusBadRequest,
			"serviceType: ",
		},
		"config": {
			tsclient.Service{Name: "svc:new", Config: json.RawMessage(`{}`)},
			http.StatusBadRequest,
			"config: ",
		},
		"long display name": {
			tsclient.Service{Name: "svc:new", DisplayName: strings.Repeat("x", 65)},
			http.StatusBadRequest,
			"display name longer than 64",
		},
		"UDP": {
			tsclient.Service{Name: "svc:new", Ports: []string{"tcp:80", "udp:53"}},
			http.StatusBadRequest,
			`ports: "udp:53" is not TCP`,
		},
		"every protocol": {
			tsclient.Service{Name: "svc:new", Ports: []string{"443"}},
			http.StatusBadRequest,
			`ports: "443" is not TCP`,
		},
		"no port": {
			tsclient.Service{Name: "svc:new", Ports: []string{"tcp:0"}},
			http.StatusBadRequest,
			`ports: "tcp:0" is not a port`,
		},
		"name": {
			tsclient.Service{Name: "grafana"},
			http.StatusBadRequest,
			"must start with 'svc:'",
		},
	} {
		requireAPIError(
			t,
			services.CreateOrUpdate(ctx, tt.svc),
			tt.status,
			tt.message,
		)
		t.Log("refused:", name)
	}

	// A name that a machine has.
	n.join("laptop", "alice", nil)

	err = services.CreateOrUpdate(ctx, tsclient.Service{Name: "svc:laptop"})
	requireAPIError(
		t,
		err,
		http.StatusConflict,
		"name is in use but is not a service",
	)

	// Nothing of the refused ones was stored.
	list, err = services.List(ctx)
	require.NoError(t, err)
	require.Equal(t, []tsclient.Service{changed}, list)

	require.NoError(t, services.Delete(ctx, "svc:grafana"))

	_, err = services.Get(ctx, "svc:grafana")
	require.True(t, tsclient.IsNotFound(err), "%v", err)
	err = services.Delete(ctx, "svc:grafana")
	require.True(t, tsclient.IsNotFound(err), "%v", err)
}

// TestServicesGoClientApproval reads and sets the approval of a device.
func TestServicesGoClientApproval(t *testing.T) {
	t.Parallel()

	n, key := newAPINet(t, servertest.WithServices())
	ctx := t.Context()
	services := goClient(t, n.srv.URL, key).Services()

	require.NoError(t, services.CreateOrUpdate(ctx, tsclient.Service{
		Name: "svc:grafana", Ports: []string{"tcp:443"},
	}))

	auto := n.join("auto", "alice", nil, "tag:web")
	manual := n.join("manual", "alice", nil, "tag:other")
	n.offer(auto, "grafana")
	n.offer(manual, "grafana")

	approval := func(c *serveClient) tsclient.ServiceDeviceApproval {
		t.Helper()

		got, err := services.GetDeviceApproval(ctx, "svc:grafana", c.id.String())
		require.NoError(t, err)

		return *got
	}

	require.Eventually(t, func() bool {
		return approval(auto) == tsclient.ServiceDeviceApproval{
			Approved:     true,
			AutoApproved: true,
		}
	}, servicesAnswerTimeout, 10*time.Millisecond)
	require.Equal(t, tsclient.ServiceDeviceApproval{}, approval(manual))

	devices := func() map[string]string {
		t.Helper()

		var out struct {
			Hosts []struct {
				StableNodeID  string `json:"stableNodeID"`
				ApprovalLevel string `json:"approvalLevel"`
				Configured    string `json:"configured"`
			} `json:"hosts"`
		}

		status, body := apiCall(
			t,
			http.MethodGet,
			n.srv.URL+"/api/v2/tailnet/-/services/svc:grafana/devices",
			key,
			"",
		)
		require.Equal(t, http.StatusOK, status, "%s", body)
		require.NoError(t, json.Unmarshal(body, &out))

		got := map[string]string{}
		for _, h := range out.Hosts {
			got[h.StableNodeID] = h.ApprovalLevel + " " + h.Configured
		}

		return got
	}

	require.Eventually(t, func() bool {
		return len(devices()) == 2
	}, servicesAnswerTimeout, 10*time.Millisecond)
	assert.Equal(
		t,
		map[string]string{
			auto.id.String():   "approved:auto ready",
			manual.id.String(): "not-approved ready",
		},
		devices(),
	)

	for _, approved := range []bool{true, false} {
		got, err := services.SetDeviceApproval(
			ctx,
			"svc:grafana",
			manual.id.String(),
			approved,
		)
		require.NoError(t, err)
		assert.Equal(t, tsclient.ServiceDeviceApproval{Approved: approved}, *got)
		assert.Equal(t, *got, approval(manual))
	}

	// An admin's word stands over the policy's.
	_, err := services.SetDeviceApproval(ctx, "svc:grafana", auto.id.String(), false)
	require.NoError(t, err)
	assert.Equal(t, tsclient.ServiceDeviceApproval{}, approval(auto))

	_, err = services.SetDeviceApproval(ctx, "svc:no", auto.id.String(), true)
	assert.True(t, tsclient.IsNotFound(err), "%v", err)
	_, err = services.SetDeviceApproval(ctx, "svc:grafana", "999", true)
	assert.True(t, tsclient.IsNotFound(err), "%v", err)
	_, err = services.GetDeviceApproval(ctx, "svc:no", auto.id.String())
	assert.True(t, tsclient.IsNotFound(err), "%v", err)
}

// TestServicesGoClientOff: with Services off there are none, and every write
// says how to turn them on.
func TestServicesGoClientOff(t *testing.T) {
	t.Parallel()

	n, key := newAPINet(t)
	ctx := t.Context()
	services := goClient(t, n.srv.URL, key).Services()

	list, err := services.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list)

	_, err = services.Get(ctx, "svc:web")
	assert.True(t, tsclient.IsNotFound(err), "%v", err)

	_, approveErr := services.SetDeviceApproval(ctx, "svc:web", "1", true)
	_, withdrawErr := services.SetDeviceApproval(ctx, "svc:web", "1", false)

	for _, err := range []error{
		services.CreateOrUpdate(
			ctx,
			tsclient.Service{Name: "svc:web", Tags: []string{"tag:web"}},
		),
		services.Delete(ctx, "svc:web"),
		approveErr,
		withdrawErr,
	} {
		requireAPIError(
			t,
			err,
			http.StatusNotImplemented,
			"set services.enabled to true",
		)
	}
}

// TestServicesGoClientNoFreeAddress: a full prefix is a conflict that says so,
// not a fault of the server, and ends when a Service is deleted.
func TestServicesGoClientNoFreeAddress(t *testing.T) {
	t.Parallel()

	n, key := newAPINet(
		t,
		servertest.WithServices(),
		servertest.WithPrefixV4(netip.MustParsePrefix("100.64.0.0/30")),
	)
	ctx := t.Context()
	services := goClient(t, n.srv.URL, key).Services()

	var (
		created []tsclient.Service
		err     error
	)

	for _, name := range []string{"svc:a", "svc:b", "svc:c", "svc:d", "svc:e"} {
		svc := tsclient.Service{Name: name}

		err = services.CreateOrUpdate(ctx, svc)
		if err != nil {
			break
		}

		created = append(created, svc)
	}

	require.NotEmpty(t, created)
	requireAPIError(t, err, http.StatusConflict, "no address is free")

	// The refused Service is not there, and one that has its address can change.
	list, err := services.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, len(created))

	changed := created[0]
	changed.Comment = "changed"
	require.NoError(t, services.CreateOrUpdate(ctx, changed))

	require.NoError(t, services.Delete(ctx, changed.Name))
	require.NoError(t, services.CreateOrUpdate(ctx, tsclient.Service{Name: "svc:new"}))
}

// TestServicesAPIRawBodies: what Tailscale's client cannot send.
func TestServicesAPIRawBodies(t *testing.T) {
	t.Parallel()

	n, key := newAPINet(t, servertest.WithServices())

	for _, tt := range []struct {
		path, body string
		status     int
		want       string
	}{
		{"vip-services/svc:web", `{"name":"svc:web","tags":null,"config":null,"ports":null}`, 200, `"name":"svc:web"`},
		{"services/svc:web", `{"ports":["tcp:80"]}`, 200, `"ports":["tcp:80"]`},
		{"services/svc:Web", `{"name":"SVC:WEB"}`, 200, `"name":"svc:web"`},
		{"services/svc:web", `{"name":"svc:other"}`, 400, "cannot be renamed"},
		{"services/svc:web", `{"failover":true}`, 422, "unexpected property (body.failover)"},
		{"services/svc:web", `{"comment":"\u0000"}`, 400, "NUL"},
	} {
		status, body := apiCall(
			t,
			http.MethodPut,
			n.srv.URL+"/api/v2/tailnet/-/"+tt.path,
			key,
			tt.body,
		)
		assert.Equal(t, tt.status, status, "%s %s: %s", tt.path, tt.body, body)
		assert.Contains(t, string(body), tt.want)
	}

	// The two paths are one list.
	for _, path := range []string{"vip-services", "services"} {
		status, body := apiCall(
			t,
			http.MethodGet,
			n.srv.URL+"/api/v2/tailnet/-/"+path,
			key,
			"",
		)
		assert.Equal(t, http.StatusOK, status)
		assert.Contains(t, string(body), `{"vipServices":[{"name":"svc:web","addrs":[`)
	}

	status, body := apiCall(
		t,
		http.MethodDelete,
		n.srv.URL+"/api/v2/tailnet/-/services/svc:web",
		key,
		"",
	)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "null", strings.TrimSpace(string(body)))
}
