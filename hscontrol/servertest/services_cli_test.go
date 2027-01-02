package servertest_test

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/cmd/headscale/cli"
	"github.com/juanfont/headscale/cmd/headscale/cli/command"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// headscale runs a line of the command line on the server, as an admin does
// on its terminal, and returns what it prints.
func headscale(t *testing.T, srv *servertest.TestServer, line string) string {
	t.Helper()

	config := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(config, nil, 0o600))

	var out, errOut bytes.Buffer

	code := command.Run(cli.Tree(), strings.Fields(line), command.Env{
		Context: t.Context(),
		Stdin:   strings.NewReader(""),
		Stdout:  &out,
		Stderr:  &errOut,
		Environ: []string{
			"HEADSCALE_CONFIG=" + config,
			"HEADSCALE_UNIX_SOCKET=" + srv.SocketPath,
			"HEADSCALE_CLI_TIMEOUT=1m",
		},
	})
	require.Zero(t, code, "headscale %s: %s", line, errOut.String())
	require.Empty(t, errOut.String())

	return out.String()
}

// TestServicesCommandLine: with commands alone, an admin makes a Service that
// a machine already offers, lets the machine host it, and takes it away.
// Another machine reaches it meanwhile. Both are real clients.
func TestServicesCommandLine(t *testing.T) {
	t.Parallel()

	n := &realNet{T: t, srv: servertest.NewServer(
		t,
		servertest.WithServices(),
		servertest.WithMagicDNS(realDomain),
	)}
	n.setPolicy(`{
		"tagOwners": {"tag:web": []},
		"grants": [{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:80"]}]
	}`)

	user := types.UserID(n.srv.CreateUser(t, "alice").ID)
	n.host = n.start("host", n.srv.CreateTaggedPreAuthKey(t, user, []string{"tag:web"}))
	n.alice = n.start("alice", n.srv.CreatePreAuthKey(t, user))

	var wg sync.WaitGroup
	for _, ts := range []*tsnet.Server{n.host, n.alice} {
		wg.Go(func() { n.up(ts) })
	}

	wg.Wait()
	require.False(t, t.Failed(), "a machine did not join")

	run := func(line string) string {
		t.Helper()

		return headscale(t, n.srv, line)
	}

	assert.Contains(t, run("services create grafana --ports tcp:80"), "created")
	assert.Contains(t, run("services get grafana"), "No node offers it.")

	web, err := n.host.ListenService("svc:grafana", tsnet.ServiceModeHTTP{Port: 80})
	require.NoError(t, err)
	t.Cleanup(func() { web.Close() })

	web80 := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "grafana over http")
		}),
	}

	go func() { _ = web80.Serve(web) }()

	t.Cleanup(func() { web80.Close() })

	n.eventually(func(c *assert.CollectT) {
		assert.Contains(
			c,
			run("services get grafana"),
			"It waits for approval: headscale services approve grafana "+n.id(n.host).
				String(),
		)
	}, "the command shows what to approve")

	_, err = n.get(n.alice, "grafana")
	require.Error(t, err)

	assert.Contains(
		t,
		run("services approve grafana host"),
		"approved for Service svc:grafana. It serves it now.",
	)
	n.eventually(func(c *assert.CollectT) {
		body, err := n.get(n.alice, "grafana")
		require.NoError(c, err)
		assert.Equal(c, "grafana over http", body)
	}, "alice reaches it")

	assert.Contains(
		t,
		run("services withdraw grafana host --force"),
		"withdrawn from Service svc:grafana. No node serves it now.",
	)
	n.eventually(func(c *assert.CollectT) {
		_, err := n.get(n.alice, "grafana")
		assert.Error(c, err)
	}, "alice loses it")
	assert.Contains(t, run("services get grafana"), "An admin withdrew it")

	run("services delete grafana --force")
	assert.NotContains(t, run("services list"), "grafana")
	assert.Contains(t, run("services list --undefined"), "svc:grafana")
}

// TestServicesCommandStates is what services get and approve say in each
// state that only a machine on the wire brings, its name and ports included.
func TestServicesCommandStates(t *testing.T) {
	t.Parallel()

	n := newServeNet(t, serviceRules["grant"])
	run := func(line string) string {
		t.Helper()

		return headscale(t, n.srv, line)
	}
	shows := func(want ...string) {
		t.Helper()

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			got := run("services get grafana")
			for _, text := range want {
				assert.Contains(c, got, text)
			}
		}, 30*time.Second, 50*time.Millisecond)
	}

	waiting := n.join("waiting", "alice", nil, "tag:other")
	n.offer(waiting, "grafana")
	// The host too, as the answer to an approval says who serves.
	shows(
		"host     approved:auto  active  yes      yes     tcp:443",
		"waiting  not-approved   active  no       yes     tcp:443",
		"It waits for approval: headscale services approve grafana "+waiting.id.String(),
	)
	assert.Contains(
		t,
		run("services approve grafana waiting"),
		"(waiting) approved for Service svc:grafana. Node "+n.host.id.String()+" (host) serves it now.",
	)

	n.drain(n.host)
	shows("host     approved:auto    draining  yes      yes     tcp:443")
	n.drain(waiting)
	shows(
		"It drains the Service. To end that, on it: tailscale serve advertise svc:grafana",
	)

	untagged := n.join("untagged", "alice", nil)
	n.offer(untagged, "grafana", "loki")
	requireServices(t, n.srv, untagged.id, "grafana", "loki")
	assert.Contains(
		t,
		run("services approve grafana untagged"),
		"It cannot serve it yet:\n  It has no tag",
	)

	// What nobody created is apart, and the error says how to create it.
	assert.NotContains(t, run("services list"), "loki")
	assert.Contains(
		t,
		run("services list --undefined"),
		"svc:loki",
	)
	assert.Contains(
		t,
		run("services create loki"),
		"(untagged) offers it: headscale services get loki",
	)

	n.srv.SetExtraRecords([]tailcfg.DNSRecord{
		{Name: "grafana." + realDomain, Value: "192.0.2.1"},
	})
	shows("Nothing serves it: a DNS record has the name grafana." + realDomain + ".")
}
