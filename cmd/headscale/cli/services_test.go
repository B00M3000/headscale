package cli

import (
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

const servicesPath = "/api/headscale/v0/services"

var services = listAt{servicesPath, "services"}

// servicesOn is a server with Services and a domain.
var servicesOn = []servertest.ServerOption{
	servertest.WithServices(),
	servertest.WithMagicDNS("example.com"),
}

// shelf is fleet with the Service grafana, approved on gateway (14), and
// metrics, which has nothing.
func shelf(tb testing.TB, f *fixture) {
	tb.Helper()
	fleet(tb, f)

	st := f.srv.State()

	for name, ports := range map[string][]string{
		"svc:grafana": {"tcp:80"},
		"svc:metrics": nil,
	} {
		svc := types.Service{Name: tailcfg.ServiceName(name)}
		_, err := svc.SetPorts(ports)
		require.NoError(tb, err)

		svc.DisplayName, svc.Comment = "Board", "red \x1b[31m"

		_, err = st.DefineService(svc)
		require.NoError(tb, err)
	}

	require.NoError(tb, st.ApproveServiceHost("svc:grafana", 14))

	f.vars["today"] = f.now.Format("2006-01-02 15:04 MST")

	for _, name := range []tailcfg.ServiceName{"svc:grafana", "svc:metrics"} {
		svc, ok := st.ServiceStatus(name)
		require.True(tb, ok)

		key := name.WithoutPrefix()
		f.vars[key+"4"], f.vars[key+"6"] = svc.IPv4.String(), svc.IPv6.String()
	}
}

// without deletes the Service of shelf, for a case that creates it.
func without(name tailcfg.ServiceName) func(testing.TB, *fixture) {
	return func(tb testing.TB, f *fixture) {
		tb.Helper()
		require.NoError(tb, f.srv.State().DeleteService(name))
	}
}

// hostsText is what services get shows of gateway.
const hostsText = `
Hosts:
  ID  NAME     APPROVAL         OFFER  SERVING  ONLINE  PORTS
  14  gateway  approved:manual  none   no       no

Node 14 (gateway):
  It does not offer the Service. On it: tailscale serve --service=svc:grafana --http=80 <port>
`

var servicesCases = []cliCase{
	{
		name: "list",
		args: "services list",
		stdout: `NAME         IP                             PORTS   HOSTS    CREATED
svc:grafana  {grafana4}, {grafana6}  tcp:80  gateway  now
svc:metrics  {metrics4}, {metrics6}                   now
`,
	},
	{
		name:     "a Service that is offered and that nobody created",
		args:     "services list --undefined",
		terminal: true,
		stdout:   "No Services.\n",
	},
	{
		name: "ls with the other columns, and no control character",
		args: "services ls --columns name,dns-name,display-name,comment,name-holder",
		stdout: `NAME         DNS NAME             DISPLAY NAME  COMMENT       NAME HOLDER
svc:grafana  grafana.example.com  Board         red \x1b[31m  -
svc:metrics  metrics.example.com  Board         red \x1b[31m  -
`,
	},
	{
		name: "a column more, as the example does",
		args: "services ls --columns +dns-name",
		stdout: `NAME         IP                             PORTS   HOSTS    CREATED  DNS NAME
svc:grafana  {grafana4}, {grafana6}  tcp:80  gateway  now      grafana.example.com
svc:metrics  {metrics4}, {metrics6}                   now      metrics.example.com
`,
	},
	{
		name:   "a column more",
		args:   "services ls --columns +dns-name,-ip,-created",
		stdout: "NAME         PORTS   HOSTS    DNS NAME\nsvc:grafana  tcp:80  gateway  grafana.example.com\nsvc:metrics                   metrics.example.com\n",
	},
	{
		name: "list as JSON",
		args: "services list -o json",
		want: services.rows(all),
	},
	{
		name: "the offered ones as JSON",
		args: "services list --undefined -o json",
		want: services.rows(all),
	},
	{
		name:  "create as the example does",
		setup: without("svc:grafana"),
		args:  "services create grafana --ports tcp:80,tcp:443",
		want:  createdService("grafana"),
		check: servicePorts("grafana", "tcp:80", "tcp:443"),
	},
	{
		name:  "create with no ports",
		setup: without("svc:metrics"),
		args:  "services create svc:metrics",
		want:  createdService("metrics"),
		check: servicePorts("metrics"),
	},
	{
		name: "list by host",
		args: "services list --filter hosts=builder -o json",
		want: services.rows(func(map[string]any) bool { return false }),
	},
	{
		name: "list by another host",
		args: "services list --filter hosts=gateway -o json",
		want: services.rows(
			func(row map[string]any) bool { return row["name"] == "svc:grafana" },
		),
	},
	{
		name: "get",
		args: "services get grafana",
		stdout: `Name:          svc:grafana
IP:            {grafana4}, {grafana6}
Ports:         tcp:80
DNS name:      grafana.example.com
Name holder:   -
Display name:  Board
Comment:       red \x1b[31m
Created:       now ({today})
` + hostsText,
	},
	{
		name: "get as JSON",
		args: "services get svc:grafana -o json",
		want: answer(servicesPath + "/svc:grafana"),
	},
	{
		name: "get one with no host, in capitals",
		args: "services get SVC:Metrics",
		stdout: `Name:          svc:metrics
IP:            {metrics4}, {metrics6}
Ports:         -
DNS name:      metrics.example.com
Name holder:   -
Display name:  Board
Comment:       red \x1b[31m
Created:       now ({today})

No node offers it. On a node with a tag, run:
  tailscale serve --service=svc:metrics --http=80 <port>
`,
	},
	{
		name:   "get one that is not there",
		args:   "services get loki",
		stderr: "Error: no Service matches \"loki\".\n",
		code:   1,
	},
	{
		name:   "get a word that is no name",
		args:   `services get a/../b`,
		stderr: "Error: no Service matches \"a/../b\".\n",
		code:   1,
	},
	{
		name:   "get nothing",
		args:   `services get ""`,
		stderr: "Error: an empty word names no Service.\n",
		code:   1,
	},
	{
		name:  "create",
		args:  "services create loki --ports tcp:80,tcp:8000-8010",
		want:  createdService("loki"),
		check: servicePorts("loki", "tcp:80", "tcp:8000-8010"),
	},
	{
		name:  "create with svc:",
		args:  "services create svc:loki",
		want:  createdService("loki"),
		check: servicePorts("loki"),
	},
	{
		name: "create as JSON",
		args: "services create loki -o json",
		want: answer(servicesPath),
	},
	{
		name:   "create what is there",
		args:   "services create grafana",
		stderr: "Error: the name \"svc:grafana\" belongs to Service svc:grafana.\n",
		code:   1,
	},
	{
		name:   "create over the name of a node",
		args:   "services create builder",
		stderr: "Error: the name \"svc:builder\" belongs to Node 13 (builder).\n",
		code:   1,
	},
	{
		name: "create with wrong values",
		args: "services create Loki_ --ports udp:53,tcp:80,http",
		stderr: `Error: the server refused a value:
  <name>: has a capital letter; a name is lower case
  --ports: "udp:53" is not TCP, the only protocol of a Service; write it such as tcp:443
  --ports: "http" is not a port, such as tcp:443, or a range, such as tcp:8000-8010
`,
		code: 1,
	},
	{
		name:   "set",
		args:   "services set grafana --ports tcp:80,tcp:443",
		stdout: "Service svc:grafana ports: tcp:80, tcp:443.\n",
		check:  servicePorts("grafana", "tcp:80", "tcp:443"),
	},
	{
		name:   "set with a space, as create takes it",
		args:   `services set grafana --ports "tcp:80, tcp:443"`,
		stdout: "Service svc:grafana ports: tcp:80, tcp:443.\n",
		check:  servicePorts("grafana", "tcp:80", "tcp:443"),
	},
	{
		name:   "a node cannot take the name of a Service",
		args:   "nodes set builder --name grafana",
		stderr: "Error: the name \"grafana\" belongs to Service svc:grafana.\n",
		code:   1,
	},
	{
		name: "a node cannot take the name of a record",
		setup: func(tb testing.TB, f *fixture) {
			tb.Helper()
			f.srv.SetExtraRecords([]tailcfg.DNSRecord{
				{Name: "wiki.example.com", Value: "192.0.2.1"},
			})
		},
		args:   "nodes set builder --name wiki",
		stderr: "Error: the name \"wiki\" belongs to a DNS record (dns.extra_records).\n",
		code:   1,
	},
	{
		name: "create over the name of a record",
		setup: func(tb testing.TB, f *fixture) {
			tb.Helper()
			f.srv.SetExtraRecords([]tailcfg.DNSRecord{
				{Name: "wiki.example.com", Value: "192.0.2.1"},
			})
		},
		args:   "services create wiki",
		stderr: "Error: the name \"svc:wiki\" belongs to a DNS record (dns.extra_records).\n",
		code:   1,
	},
	{
		name:   "set no ports",
		args:   `services set grafana --ports ""`,
		stdout: "Service svc:grafana has no ports now.\n",
		check:  servicePorts("grafana"),
	},
	{
		name: "set as JSON",
		args: "services set grafana --ports tcp:81 -o json",
		want: answer(servicesPath + "/svc:grafana"),
	},
	{
		name:   "set nothing",
		args:   "services set grafana",
		stderr: "Error: nothing to change. Give at least one of\n  --ports\n",
		code:   1,
	},
	{
		name: "approve",
		args: "services approve grafana builder",
		stdout: "Node 13 (builder) approved for Service svc:grafana. It cannot serve it yet:\n" +
			"  It does not offer the Service. On it: tailscale serve --service=svc:grafana --http=80 <port>\n",
		check: hostApproval(13, "approved:manual"),
	},
	{
		name: "approve one that cannot serve",
		args: "services approve grafana web-1",
		stdout: "Node 27 (web-1) approved for Service svc:grafana. It cannot serve it yet:\n" +
			"  It has no tag, and only a node with a tag can serve: headscale nodes tags set 27 <tags>\n" +
			"  Its key is expired: it must log in again.\n" +
			"  It does not offer the Service. On it: tailscale serve --service=svc:grafana --http=80 <port>\n",
		check: hostApproval(27, "approved:manual"),
	},
	{
		name: "approve as JSON",
		args: "services approve grafana 13 -o json",
		want: answer(servicesPath + "/svc:grafana/hosts/13/approval"),
	},
	{
		name:   "approve no node",
		args:   "services approve grafana nobody",
		stderr: "Error: no node matches \"nobody\".\n",
		code:   1,
	},
	{
		name:   "withdraw",
		args:   "services withdraw grafana 14 --force",
		stdout: "Node 14 (gateway) withdrawn from Service svc:grafana. No node serves it now.\n",
		check:  hostApproval(14, ""),
	},
	{
		name:     "withdraw asks",
		args:     "services withdraw grafana gateway",
		terminal: true,
		stdin:    "n\n",
		stderr:   "Withdraw Node 14 (gateway) from Service svc:grafana? Connections to the Service through it end. [y/N] Aborted.\n",
		code:     1,
		check:    hostApproval(14, "approved:manual"),
	},
	{
		name:     "withdraw one that is not approved",
		args:     "services withdraw grafana builder",
		terminal: true,
		stdin:    "y\n",
		stdout:   "Node 13 (builder) withdrawn from Service svc:grafana. No node serves it now.\n",
		stderr:   "Withdraw Node 13 (builder) from Service svc:grafana? Connections to the Service through it end. [y/N] ",
	},
	{
		name:   "withdraw without asking",
		args:   "services withdraw grafana 13 --force",
		stdout: "Node 13 (builder) withdrawn from Service svc:grafana. No node serves it now.\n",
	},
	{
		name:   "delete",
		args:   "services delete grafana --force",
		stdout: "Service svc:grafana deleted.\n",
		check:  goneService("grafana"),
	},
	{
		name:     "delete asks",
		args:     "services delete grafana",
		terminal: true,
		stdin:    "y\n",
		stdout:   "Service svc:grafana deleted.\n",
		stderr:   "Delete Service svc:grafana? It loses its name and its addresses, and connections to it end. [y/N] ",
		check:    goneService("grafana"),
	},
	{
		name:   "delete with nobody to ask",
		args:   "services rm grafana",
		stderr: "Error: confirmation needed, but there is no terminal.\nRun again with --force to delete Service svc:grafana.\n",
		code:   1,
	},
	{
		name:   "rm",
		args:   "services rm grafana --force",
		stdout: "Service svc:grafana deleted.\n",
		check:  goneService("grafana"),
	},
}

func TestServicesCommands(t *testing.T) {
	t.Parallel()

	cases := slices.Clone(servicesCases)
	for i := range cases {
		cases[i].server = servicesOn
	}

	runCases(t, shelf, cases)
}

// TestServicesCommandsOff: with Services off, the list is empty and every
// other command says which setting turns them on.
func TestServicesCommandsOff(t *testing.T) {
	t.Parallel()

	const off = "Error: Tailscale Services are turned off.\n" +
		"To turn them on, set services.enabled to true in the config file of the server and restart it.\n"

	lines := []string{
		"get grafana",
		"create grafana",
		"set grafana --ports tcp:80",
		"approve grafana builder",
		"withdraw grafana builder --force",
		"delete grafana --force",
	}

	cases := make([]cliCase, 0, len(lines)+1)
	cases = append(
		cases,
		cliCase{name: "list", args: "services list -o json", stdout: "[]\n"},
	)

	for _, args := range lines {
		cases = append(
			cases,
			cliCase{name: args, args: "services " + args, stderr: off, code: 1},
		)
	}

	runCases(t, fleet, cases)
}

// createdService is the text of services create, with the addresses it got.
func createdService(name string) func(testing.TB, *fixture, result) string {
	return func(tb testing.TB, f *fixture, _ result) string {
		tb.Helper()

		svc, ok := f.srv.State().ServiceStatus(tailcfg.ServiceName("svc:" + name))
		require.True(tb, ok)

		return "Service svc:" + name + " created: " + svc.IPv4.String() + ", " +
			svc.IPv6.String() + ".\n"
	}
}

func servicePorts(name string, want ...string) func(testing.TB, *fixture, result) {
	return func(tb testing.TB, f *fixture, _ result) {
		tb.Helper()

		svc, ok := f.srv.State().ServiceStatus(tailcfg.ServiceName("svc:" + name))
		require.True(tb, ok)
		require.ElementsMatch(tb, want, svc.PortTexts())
	}
}

// hostApproval checks how node is approved for svc:grafana; "" is not among its
// hosts.
func hostApproval(
	node types.NodeID,
	want string,
) func(testing.TB, *fixture, result) {
	return func(tb testing.TB, f *fixture, _ result) {
		tb.Helper()

		svc, ok := f.srv.State().ServiceStatus("svc:grafana")
		require.True(tb, ok)

		got := ""

		for _, h := range svc.Hosts {
			if h.Node.ID() == node {
				got = string(h.Approval)
			}
		}

		require.Equal(tb, want, got)
	}
}

func goneService(name string) func(testing.TB, *fixture, result) {
	return func(tb testing.TB, f *fixture, _ result) {
		tb.Helper()

		_, ok := f.srv.State().ServiceStatus(tailcfg.ServiceName("svc:" + name))
		require.False(tb, ok)
	}
}
