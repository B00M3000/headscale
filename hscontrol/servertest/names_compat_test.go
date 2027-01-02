// This file replays node name captures from Tailscale SaaS and compares each
// device's MagicDNS label with what SaaS showed.
//
// Test data source: testdata/steps/{names,names-svc}.hujson, loaded by name.
// names-svc ran on names' tailnet right after it, reusing its viewer and
// keys, so the two replay in one server. TestNodeNameReplayCompat in
// ../state replays names through State.
// Source format:    github.com/juanfont/headscale/hscontrol/types/testcapture

package servertest_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tsclient "tailscale.com/client/tailscale/v2"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
)

// nameSkipReasons lists checks where headscale differs from SaaS, keyed
// <test_id>/<step>/<node or action index>/<check>. A listed check that
// matches fails, so a fix must delete its entry.
var nameSkipReasons = map[string]string{
	"names/N11/pdb/label":  adminNameFollowsHostname,
	"names/N11b/pdb/label": adminNameFollowsHostname,
	"names/N12a/pdb/label": adminNameFollowsHostname,
	"names/N12b/pdb/label": adminNameFollowsHostname,
	"names/N13/pdb/label":  adminNameFollowsHostname,
}

const (
	adminNameFollowsHostname = "ADMIN_NAME_FOLLOWS_HOSTNAME: an admin name equal to the hostname's label counts as derived from it, so a hostname change replaces it; SaaS keeps an admin name across hostname changes"
)

// nameViewer is the node whose netmap every step captured.
const nameViewer = "viewer"

// TestNodeNameCompat replays devices joining under taken hostnames, a
// restart, the holder's deletion, hostnames that sanitise to nothing, admin
// renames that differ in case, hostname changes after a rename and the
// longest hostnames a stock client sends; then a Tailscale Service holding
// a label, with a host that serves it. After each step
// it compares, per device, its label in the v2 API, in the viewer's netmap
// and in its own, and its hostname in the v2 API and the viewer's netmap;
// the v2 name's domain; which devices exist; each captured node's extra
// records and what it is told of Services; and each answer to a rename, a
// delete and a write to a Service.
func TestNodeNameCompat(t *testing.T) {
	t.Parallel()

	// One subtest owns the clients, so both captures replay before its
	// cleanup stops them.
	t.Run("replay", func(t *testing.T) {
		t.Parallel()

		names := readStepCapture(t, "names")
		svc := readStepCapture(t, "names-svc")

		self := names.Captures[nameViewer].Netmap
		require.NotNil(t, self, "names: no baseline netmap of %s", nameViewer)

		_, domain, _ := strings.Cut(strings.TrimSuffix(self.SelfNode.Name(), "."), ".")

		n := &nameReplay{
			stepReplay: newStepReplay(
				t,
				names,
				servertest.WithMagicDNS(domain),
				servertest.WithServices(),
				servertest.WithNodeStoreBatchTimeout(time.Millisecond),
			),
			domain:   domain,
			offers:   map[string]*serviceHost{},
			saasVIPs: map[netip.Addr]string{},
			hsVIPs:   map[netip.Addr]string{},
		}
		n.readAPI = true
		n.joinOptions = func(alias string) []servertest.ClientOption {
			n.offers[alias] = &serviceHost{}

			return []servertest.ClientOption{servertest.WithC2NHandler(n.offers[alias])}
		}
		evaluated := map[string]bool{}

		for _, c := range []*testcapture.Capture{names, svc} {
			n.replay(t, c, evaluated)
		}

		for k := range nameSkipReasons {
			if !evaluated[k] {
				t.Errorf("skip entry %q names no check", k)
			}
		}
	})
}

type nameReplay struct {
	*stepReplay

	domain string

	// offers is what each client answers that it offers.
	offers map[string]*serviceHost

	// saasVIPs and hsVIPs name the addresses each side gave a Service.
	saasVIPs, hsVIPs map[netip.Addr]string
}

func (n *nameReplay) replay(
	t *testing.T,
	c *testcapture.Capture,
	evaluated map[string]bool,
) {
	t.Helper()

	n.c = c

	for _, step := range c.Steps {
		require.Contains(
			t,
			[]string{"observed", "expected-refusal"},
			step.Result,
			"%s: the replay follows every step",
			step.Name,
		)

		answers := n.applyStep(t, step)

		devices, _, ok := stepDeviceRead(step)
		if !ok {
			continue
		}

		t.Run(c.TestID+"/"+step.Name, func(t *testing.T) {
			holdChecks(
				t,
				nameSkipReasons,
				c.TestID+"/"+step.Name+"/",
				n.checks(t, step, devices, answers),
				evaluated,
			)
		})
	}
}

// applyStep runs the step's actions one at a time, as the probe let each land
// before the next, and returns headscale's answer to each admin exchange by
// its index in the step.
func (n *nameReplay) applyStep(t *testing.T, step testcapture.Step) map[int]apiAnswer {
	t.Helper()

	answers := map[int]apiAnswer{}

	for i, a := range step.Actions {
		if ans, ok := n.service(t, step.Name, a); ok {
			if ans.status != 0 {
				answers[i] = ans
			}

			continue
		}

		one := step
		one.Actions = []testcapture.Action{a}
		require.Empty(t, n.apply(t, one), "%s: every login succeeds", step.Name)
		n.waitSession(t, step.Name, a)

		if ans, ok := n.answers[0]; ok {
			answers[i] = ans
		}
	}

	return answers
}

// service replays the steps about Tailscale Services, and reports whether a was
// one. The viewer's own DNS answers follow from the records it was sent, which
// checks compares.
func (n *nameReplay) service(
	t *testing.T,
	stepName string,
	a testcapture.Action,
) (apiAnswer, bool) {
	t.Helper()

	switch {
	case a.Kind == "dns_query":
		return apiAnswer{}, true
	case a.Kind == "cli" && len(a.Args) > 0 && a.Args[0] == "serve":
		n.serve(t, a)

		return apiAnswer{}, true
	case a.Kind != "api" || !strings.HasPrefix(a.Path, "/tailnet/-/vip-services"):
		return apiAnswer{}, false
	}

	status, body := n.call(t, a.Method, "/api/v2"+a.Path, a.Body)

	n.learnVIPs(t, a.Response, n.saasVIPs)
	n.learnVIPs(t, body, n.hsVIPs)
	assert.Equal(
		t,
		n.renderServiceAnswer(a.Response, n.saasVIPs),
		n.renderServiceAnswer(body, n.hsVIPs),
		"%s: %s %s",
		stepName,
		a.Method,
		a.Path,
	)

	return apiAnswer{status, body}, true
}

// learnVIPs adds the addresses of the Service that body describes, if it does,
// to vips.
func (n *nameReplay) learnVIPs(
	t *testing.T,
	body []byte,
	vips map[netip.Addr]string,
) {
	t.Helper()

	var svc *tsclient.Service
	require.NoError(t, json.Unmarshal(body, &svc))

	if svc == nil {
		return
	}

	for _, addr := range svc.Addrs {
		ip := netip.MustParseAddr(addr)
		vips[ip] = vipAlias(svc.Name, ip)
	}
}

// renderServiceAnswer is body with the addresses of Services by alias, and,
// of an error, its message alone: Headscale adds the status and who has the
// name.
func (n *nameReplay) renderServiceAnswer(
	body []byte,
	vips map[netip.Addr]string,
) string {
	var failed struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &failed) == nil && failed.Message != "" {
		return failed.Message
	}

	text := canonicalJSON(string(body))
	for ip, name := range vips {
		text = strings.ReplaceAll(text, `"`+ip.String()+`"`, `"`+name+`"`)
	}

	return text
}

// vipAlias is what both sides' address of a Service is compared as.
func vipAlias(service string, ip netip.Addr) string {
	if ip.Is4() {
		return service + "/v4"
	}

	return service + "/v6"
}

// serve is `tailscale serve --service=<svc> --http=<port> <target>`, which
// also offers the Service, or `tailscale serve reset`.
func (n *nameReplay) serve(t *testing.T, a testcapture.Action) {
	t.Helper()

	res := tailcfg.C2NVIPServicesResponse{}

	if len(a.Args) > 1 && a.Args[1] != "reset" {
		name, ok := strings.CutPrefix(a.Args[1], "--service=")
		require.True(t, ok, "serve %q", a.Args)

		port, ok := strings.CutPrefix(a.Args[2], "--http=")
		require.True(t, ok, "serve %q", a.Args)

		var ports tailcfg.ProtoPortRange
		require.NoError(t, ports.UnmarshalText([]byte("tcp:"+port)))

		res.ServicesHash = strings.Join(a.Args, " ")
		res.VIPServices = []*tailcfg.VIPService{{
			Name:   tailcfg.ServiceName(name),
			Ports:  []tailcfg.ProtoPortRange{ports},
			Active: true,
		}}
	}

	host := n.offers[a.Node]
	host.mu.Lock()
	host.res = res
	host.mu.Unlock()

	n.hostinfo[a.Node].ServicesHash = res.ServicesHash
	n.sendHostinfo(t.Context(), t, a.Node)
}

// canonicalJSON is s without its spaces and with its members in order.
func canonicalJSON(s string) string {
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return s
	}

	b, err := json.Marshal(v)
	if err != nil {
		return s
	}

	return string(b)
}

// renderServices is what nm tells of Services: the capabilities of its own
// entry, and, for each entry that leads to one, its addresses in order and its
// primary routes; then each filter rule to one. Nodes and Services are named
// by alias, as both sides give them other addresses.
func renderServices(
	nm *netmap.NetworkMap,
	vips map[netip.Addr]string,
	alias func(tailcfg.NodeID) (string, bool),
) string {
	if nm == nil || !nm.SelfNode.Valid() {
		return "no netmap"
	}

	var out []string

	byAddr := make(map[string]string, len(vips))
	pairs := make([]string, 0, 2*len(vips))

	for ip, name := range vips {
		byAddr[ip.String()] = name
		pairs = append(pairs, ip.String(), name)
	}

	named := strings.NewReplacer(pairs...)

	for name, values := range nm.SelfNode.CapMap().All() {
		if name == nodecap.ServiceHost ||
			strings.HasPrefix(string(name), string(nodecap.ServicesPrefix)) {
			for _, v := range values.All() {
				value := named.Replace(canonicalJSON(string(v)))
				out = append(out, fmt.Sprintf("cap %s %s", name, value))
			}
		}
	}

	for _, n := range append([]tailcfg.NodeView{nm.SelfNode}, nm.Peers...) {
		render := func(prefixes views.Slice[netip.Prefix]) ([]string, bool) {
			var (
				names []string
				leads bool
			)

			for _, p := range prefixes.All() {
				switch name, ok := vips[p.Addr()]; {
				case ok && p.IsSingleIP():
					names, leads = append(names, name), true
				case views.SliceContains(n.Addresses(), p):
					names = append(names, "own")
				default:
					names = append(names, p.String())
				}
			}

			return names, leads
		}

		allowed, leads := render(n.AllowedIPs())
		primary, _ := render(n.PrimaryRoutes())

		if leads {
			x, _ := alias(n.ID())
			out = append(
				out,
				fmt.Sprintf("%s allowed %q primary %q", x, allowed, primary),
			)
		}
	}

	for _, r := range nm.PacketFilterRules.All() {
		for _, d := range r.DstPorts {
			ip, _, _ := strings.Cut(d.IP, "/")
			if name, ok := byAddr[ip]; ok {
				out = append(out, fmt.Sprintf(
					"filter %q to %s %d-%d proto %v",
					slices.Sorted(slices.Values(r.SrcIPs)),
					name,
					d.Ports.First,
					d.Ports.Last,
					r.IPProto,
				))
			}
		}
	}

	return sortedStrings(out)
}

// checks compares, per device of the capture's topology in the step's device
// list, its label and hostname; per step, the viewer's peers, the v2 name's
// domain and which devices exist; per node SaaS captured, its extra records
// and Services; and per rename, delete or write to a Service, its status and,
// for a refusal, its message.
func (n *nameReplay) checks(
	t *testing.T,
	step testcapture.Step,
	devices []saasDevice,
	answers map[int]apiAnswer,
) []stepCheck {
	t.Helper()

	saasViewer := step.Captures[nameViewer].Netmap
	require.NotNil(t, saasViewer, "%s: no netmap of %s", step.Name, nameViewer)

	var (
		checks  []stepCheck
		listed  []string
		domains []string
	)

	for _, d := range devices {
		x := deviceLabelAlias(d.ID)
		// Devices left from the capture before this one are not in its
		// topology.
		if _, ok := n.c.Topology.Nodes[x]; !ok {
			continue
		}

		listed = append(listed, x)

		label, _, _ := strings.Cut(d.Name, ".")
		domains = append(domains, nameDomain(d.Name))

		saasSeen, saasMissing := nodeIn(saasViewer, n.c.NodeIDs[x])

		saasSelf, captured := step.Captures[x]

		checks = append(
			checks,
			stepCheck{
				x + "/label",
				agreed(
					label,
					peerName(saasSeen, saasMissing),
					selfLabel(saasSelf.Netmap, captured),
				),
				func() string {
					dev, missing := n.hsDevice(t, x)
					if missing != "" {
						return missing
					}

					hsLabel, _, _ := strings.Cut(dev.Name, ".")
					seen, seenMissing := n.hsSeen(x)

					return agreed(
						hsLabel,
						peerName(seen, seenMissing),
						selfLabel(n.clients[x].Netmap(), captured),
					)
				},
			},
			stepCheck{
				x + "/hostname",
				agreed(d.Hostname, peerHostname(saasSeen, saasMissing), ""),
				func() string {
					dev, missing := n.hsDevice(t, x)
					if missing != "" {
						return missing
					}

					return agreed(dev.Hostname, peerHostname(n.hsSeen(x)), "")
				},
			},
		)
	}

	// Only this capture's devices: the one before left its own behind.
	inTopology := func(alias func(tailcfg.NodeID) (string, bool)) func(tailcfg.NodeID) (string, bool) {
		return func(id tailcfg.NodeID) (string, bool) {
			x, ok := alias(id)
			_, mine := n.c.Topology.Nodes[x]

			return x, ok && mine
		}
	}

	checks = append(
		checks,
		stepCheck{
			nameViewer + "/peers",
			peerAliases(saasViewer, inTopology(n.saasAlias)),
			func() string {
				return peerAliases(n.clients[nameViewer].Netmap(), inTopology(n.hsAlias))
			},
		},
		stepCheck{"devices", sortedStrings(listed), func() string {
			var live []string

			for x := range n.c.Topology.Nodes {
				if len(n.machineNodes(x)) > 0 {
					live = append(live, x)
				}
			}

			return sortedStrings(live)
		}},
		stepCheck{"domain", distinct(domains), func() string {
			var got []string

			for _, x := range listed {
				dev, missing := n.hsDevice(t, x)
				if missing != "" {
					return missing
				}

				got = append(got, nameDomain(dev.Name))
			}

			return distinct(got)
		}},
	)

	for _, x := range slices.Sorted(maps.Keys(step.Captures)) {
		saas := step.Captures[x].Netmap
		require.NotNil(t, saas, "%s: no netmap of %s", step.Name, x)

		checks = append(
			checks,
			stepCheck{x + "/records", renderRecords(saas, n.saasVIPs), func() string {
				return renderRecords(n.clients[x].Netmap(), n.hsVIPs)
			}},
			stepCheck{
				x + "/services",
				renderServices(saas, n.saasVIPs, n.saasAlias),
				func() string {
					return renderServices(n.clients[x].Netmap(), n.hsVIPs, n.hsAlias)
				},
			},
		)
	}

	for i, a := range step.Actions {
		if a.Kind != "api" || a.Method == http.MethodGet ||
			!strings.HasPrefix(a.Path, "/device/") &&
				!strings.HasPrefix(a.Path, "/tailnet/-/vip-services/") {
			continue
		}

		got, ok := answers[i]
		require.True(t, ok, "%s: %s %s not replayed", step.Name, a.Method, a.Path)

		idx := strconv.Itoa(i)
		checks = append(
			checks,
			stepCheck{
				idx + "/status",
				strconv.Itoa(a.Status),
				func() string { return strconv.Itoa(got.status) },
			},
		)

		if a.Status >= http.StatusBadRequest {
			want := errorMessage(a.Response)
			checks = append(checks, stepCheck{idx + "/message", want, func() string {
				hs := errorMessage(got.body)
				if strings.Contains(hs, want) {
					return want
				}

				return hs
			}})
		}
	}

	return checks
}

// hsDevice reads alias's device from headscale's v2 API, while its machine
// holds one node.
func (n *nameReplay) hsDevice(t *testing.T, alias string) (saasDevice, string) {
	t.Helper()

	nodes := n.machineNodes(alias)
	if len(nodes) != 1 {
		return saasDevice{}, fmt.Sprintf("devices %d", len(nodes))
	}

	status, body := n.call(t, http.MethodGet, "/api/v2/device/"+nodes[0].StringID(), nil)
	require.Equal(t, http.StatusOK, status, "%s", body)

	var dev saasDevice
	require.NoError(t, json.Unmarshal(body, &dev))

	return dev, ""
}

// hsSeen is alias's node as headscale's viewer sees it.
func (n *nameReplay) hsSeen(alias string) (tailcfg.NodeView, string) {
	nodes := n.machineNodes(alias)
	if len(nodes) != 1 {
		return tailcfg.NodeView{}, fmt.Sprintf("devices %d", len(nodes))
	}

	return nodeIn(n.clients[nameViewer].Netmap(), nodes[0].ID().NodeID())
}

// nodeIn finds node id in nm, itself or as a peer.
func nodeIn(nm *netmap.NetworkMap, id tailcfg.NodeID) (tailcfg.NodeView, string) {
	if nm != nil && nm.SelfNode.Valid() && nm.SelfNode.ID() == id {
		return nm.SelfNode, ""
	}

	return peerByID(nm, id)
}

// agreed is the one value the API, the viewer and the node itself show, or
// all three when they differ. self is empty when not compared.
func agreed(api, viewer, self string) string {
	if api == viewer && (self == "" || self == api) {
		return api
	}

	return fmt.Sprintf("api %q, viewer %q, self %q", api, viewer, self)
}

// selfLabel is the first label of nm's own name, when SaaS captured it.
func selfLabel(nm *netmap.NetworkMap, captured bool) string {
	if !captured {
		return ""
	}

	if nm == nil || !nm.SelfNode.Valid() {
		return "no netmap"
	}

	label, _, _ := strings.Cut(nm.SelfNode.Name(), ".")

	return label
}

func peerHostname(p tailcfg.NodeView, missing string) string {
	if missing != "" {
		return missing
	}

	return p.Hostinfo().Hostname()
}

// nameDomain is what follows a device name's first label.
func nameDomain(name string) string {
	if _, domain, ok := strings.Cut(name, "."); ok {
		return domain
	}

	return "none"
}

func distinct(s []string) string {
	return fmt.Sprint(slices.Compact(slices.Sorted(slices.Values(s))))
}

// renderRecords lists nm's extra DNS records, an address of a Service by its
// name in vips.
func renderRecords(nm *netmap.NetworkMap, vips map[netip.Addr]string) string {
	if nm == nil {
		return "no netmap"
	}

	out := make([]string, 0, len(nm.DNS.ExtraRecords))
	for _, r := range nm.DNS.ExtraRecords {
		value := r.Value

		ip, err := netip.ParseAddr(value)
		if name, ok := vips[ip]; err == nil && ok {
			value = name
		}

		out = append(out, r.Name+" "+r.Type+" "+value)
	}

	return sortedStrings(out)
}

// errorMessage is an error body's text: SaaS's message, or headscale's
// detail and error messages.
func errorMessage(body []byte) string {
	var e struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if json.Unmarshal(body, &e) != nil {
		return string(body)
	}

	texts := []string{e.Message, e.Detail}
	for _, x := range e.Errors {
		texts = append(texts, x.Message)
	}

	return strings.Join(
		slices.DeleteFunc(texts, func(s string) bool { return s == "" }),
		" | ",
	)
}
