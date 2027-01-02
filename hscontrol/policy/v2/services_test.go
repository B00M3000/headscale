package v2

import (
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

var (
	grafanaIPs = []netip.Addr{
		netip.MustParseAddr("100.64.0.50"),
		netip.MustParseAddr("fd7a:115c:a1e0::50"),
	}
	wikiIPs = []netip.Addr{
		netip.MustParseAddr("100.64.0.51"),
		netip.MustParseAddr("fd7a:115c:a1e0::51"),
	}
	testServices = Services{"svc:grafana": grafanaIPs, "svc:wiki": wikiIPs}
)

// serviceTailnet is a user with a laptop, and a tagged host that routes a
// subnet.
func serviceTailnet() (types.Users, types.Nodes) {
	users := types.Users{{ID: 1, Name: "alice", Email: "alice@example.com"}}
	route := netip.MustParsePrefix("10.0.0.0/8")

	return users, types.Nodes{
		{
			ID:       1,
			Hostname: "laptop",
			Approved: true,
			IPv4:     ap("100.64.0.1"),
			IPv6:     ap("fd7a:115c:a1e0::1"),
			User:     &users[0],
			UserID:   &users[0].ID,
		},
		{
			ID:             2,
			Hostname:       "host",
			Approved:       true,
			Tags:           []string{"tag:web"},
			IPv4:           ap("100.64.0.2"),
			IPv6:           ap("fd7a:115c:a1e0::2"),
			Hostinfo:       &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}},
			ApprovedRoutes: []netip.Prefix{route},
		},
	}
}

func serviceManager(t *testing.T, pol string, services Services) *PolicyManager {
	t.Helper()

	users, nodes := serviceTailnet()
	pm, err := NewPolicyManager(
		[]byte(pol),
		users,
		nodes.ViewSlice(),
		WithServices(services),
	)
	require.NoError(t, err)

	return pm
}

// dstPorts lists every destination of the rules, as "address first-last".
func dstPorts(pm *PolicyManager) []string {
	rules, _ := pm.Filter()

	var out []string

	for _, r := range rules {
		for _, d := range r.DstPorts {
			out = append(out, fmt.Sprintf("%s %d-%d", d.IP, d.Ports.First, d.Ports.Last))
		}
	}

	return out
}

const serviceBase = `"tagOwners": {"tag:web": ["alice@"]}, "groups": {"group:ops": ["alice@"]}`

func TestServiceDestination(t *testing.T) {
	for _, tt := range []struct {
		name, rule string
		want       []string
	}{
		{
			name: "acl",
			rule: `"acls": [{"action": "accept", "proto": "tcp", "src": ["alice@"], "dst": ["svc:grafana:443,8000-8010"]}]`,
			want: []string{
				"100.64.0.50 443-443",
				"100.64.0.50 8000-8010",
				"fd7a:115c:a1e0::50 443-443",
				"fd7a:115c:a1e0::50 8000-8010",
			},
		},
		{
			name: "acl in another case",
			rule: `"acls": [{"action": "accept", "src": ["alice@"], "dst": ["svc:Grafana:443"]}]`,
			want: []string{"100.64.0.50 443-443", "fd7a:115c:a1e0::50 443-443"},
		},
		{
			name: "grant",
			rule: `"grants": [{"src": ["alice@"], "dst": ["svc:grafana"], "ip": ["tcp:443"]}]`,
			want: []string{"100.64.0.50 443-443", "fd7a:115c:a1e0::50 443-443"},
		},
		{
			name: "grant of two Services and two ports",
			rule: `"grants": [{"src": ["alice@"], "dst": ["svc:grafana", "svc:wiki"], "ip": ["tcp:80", "udp:53"]}]`,
			want: []string{
				"100.64.0.50 80-80", "fd7a:115c:a1e0::50 80-80",
				"100.64.0.51 80-80", "fd7a:115c:a1e0::51 80-80",
				"100.64.0.50 53-53", "fd7a:115c:a1e0::50 53-53",
				"100.64.0.51 53-53", "fd7a:115c:a1e0::51 53-53",
			},
		},
		{
			name: "a Service that does not exist beside one that does",
			rule: `"grants": [{"src": ["alice@"], "dst": ["svc:gone", "svc:wiki"], "ip": ["tcp:80"]}]`,
			want: []string{"100.64.0.51 80-80", "fd7a:115c:a1e0::51 80-80"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pm := serviceManager(
				t,
				`{`+serviceBase+`, "autoApprovers": {"services": {"svc:grafana": ["tag:web"]}}, `+tt.rule+`}`,
				testServices,
			)
			assert.ElementsMatch(t, tt.want, dstPorts(pm))

			rules, _ := pm.Filter()
			for _, r := range rules {
				assert.ElementsMatch(
					t,
					[]string{"100.64.0.1", "fd7a:115c:a1e0::1"},
					r.SrcIPs,
				)
			}
		})
	}
}

// TestServiceMissing: a Service that does not exist is no error, and no rule.
func TestServiceMissing(t *testing.T) {
	for name, rule := range map[string]string{
		"acl":               `"acls": [{"action": "accept", "src": ["*"], "dst": ["svc:grafana:*"]}]`,
		"grant":             `"grants": [{"src": ["*"], "dst": ["svc:grafana"], "ip": ["*"]}]`,
		"grant of an app":   `"grants": [{"src": ["*"], "dst": ["svc:grafana"], "app": {"example.com/cap/x": [{}]}}]`,
		"grant of drive":    `"grants": [{"src": ["*"], "dst": ["svc:grafana"], "app": {"tailscale.com/cap/drive": [{}]}}]`,
		"grant of a relay":  `"grants": [{"src": ["*"], "dst": ["svc:grafana"], "app": {"tailscale.com/cap/relay": [{}]}}]`,
		"ports and an app":  `"grants": [{"src": ["*"], "dst": ["svc:grafana"], "ip": ["*"], "app": {"example.com/cap/x": [{}]}}]`,
		"sources are empty": `"grants": [{"src": ["tag:web"], "dst": ["svc:grafana"], "ip": ["*"], "app": {"example.com/cap/x": [{}]}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			pol := `{` + serviceBase + `, ` + rule + `}`
			for _, services := range []Services{
				nil,
				{"svc:wiki": wikiIPs},
				{"svc:grafana": nil},
			} {
				pm := serviceManager(t, pol, services)
				rules, matchers := pm.Filter()
				assert.Empty(t, rules)
				assert.Empty(t, matchers)

				// A write takes it too.
				users, nodes := serviceTailnet()
				_, err := PreparePolicy(
					[]byte(pol),
					users,
					nodes.ViewSlice(),
					WithServices(services),
				)
				require.NoError(t, err)
			}
		})
	}
}

// TestServiceGrantOfAnApp: the capability names the Service's addresses, and
// another destination keeps its own.
func TestServiceGrantOfAnApp(t *testing.T) {
	pol := `{` + serviceBase + `, "grants": [
		{"src": ["alice@"], "dst": ["svc:grafana", "tag:web"], "app": {"example.com/cap/x": [{}]}}
	]}`

	dsts := func(pm *PolicyManager) [][]netip.Prefix {
		rules, _ := pm.Filter()
		require.Len(t, rules, 1)

		out := make([][]netip.Prefix, 0, len(rules[0].CapGrant))
		for _, c := range rules[0].CapGrant {
			out = append(out, c.Dsts)
		}

		return out
	}
	host := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.2/32"),
		netip.MustParsePrefix("fd7a:115c:a1e0::2/128"),
	}

	assert.Equal(
		t,
		[][]netip.Prefix{{
			netip.PrefixFrom(grafanaIPs[0], 32),
			netip.PrefixFrom(grafanaIPs[1], 128),
		}, host},
		dsts(serviceManager(t, pol, testServices)),
	)
	assert.Equal(
		t,
		[][]netip.Prefix{host},
		dsts(serviceManager(t, pol, nil)),
	)
}

func TestServiceRefused(t *testing.T) {
	// The place is where the message says the entry is; the entry starts at «.
	for _, tt := range []struct{ pol, place string }{
		{`"acls": [{"action": "accept", "src": ["*", «"svc:web"], "dst": ["*:*"]}]`, "acls[0].src[1]"},
		{`"grants": [{"src": [«"svc:web"], "dst": ["*"], "ip": ["*"]}]`, "grants[0].src[0]"},
		{`"grants": [{"src": ["*"], "dst": [«"svc:web"], "ip": ["*"], "via": ["tag:web"]}]`, "grants[0].dst[0]"},
		{`"grants": [{"src": ["*"], "dst": [«"svc:web"], "app": {"example.com/x": []}, "via": ["tag:web"]}]`, "grants[0].dst[0]"},
		{`"grants": [{"src": ["*"], "dst": ["10.0.0.0/8"], "ip": ["*"], "via": [«"svc:web"]}]`, "grants[0].via[0]"},
		{`"ssh": [{"action": "accept", "src": [«"svc:web"], "dst": ["tag:web"], "users": ["root"]}]`, "ssh[0].src[0]"},
		{`"ssh": [{"action": "accept", "src": ["tag:web"], "dst": [«"svc:web"], "users": ["root"]}]`, "ssh[0].dst[0]"},
		{`"nodeAttrs": [{"target": [«"svc:web"], "attr": ["randomize-client-port"]}]`, "nodeAttrs[0].target[0]"},
		{`"autoApprovers": {"routes": {"10.0.0.0/8": [«"svc:web"]}}`, "autoApprovers.routes.10.0.0.0/8[0]"},
		{`"autoApprovers": {"routes": {"svc:web": «["tag:web"]}}`, "autoApprovers.routes.svc:web"},
		{`"autoApprovers": {"exitNode": [«"svc:web"]}`, "autoApprovers.exitNode[0]"},
		{`"autoApprovers": {"services": {"svc:db": [«"svc:web"]}}`, "autoApprovers.services.svc:db[0]"},
		{`"hosts": {"svc:web": «"100.64.0.9"}`, "hosts.svc:web"},
		{`"hosts": {"web": «"svc:web"}`, "hosts.web"},
		{`"sshTests": [{"src": «"svc:web", "dst": ["tag:web"], "accept": ["root"]}]`, "sshTests[0].src"},
		{`"sshTests": [{"src": "tag:web", "dst": [«"svc:web"], "accept": ["root"]}]`, "sshTests[0].dst[0]"},
		// A name that no Service can have is refused there as well.
		{`"autoApprovers": {"exitNode": [«"svc:a.b"]}`, "autoApprovers.exitNode[0]"},
	} {
		t.Run(tt.pol, func(t *testing.T) {
			requireRefused(t, `{`+serviceBase+`, `+tt.pol+`}`, tt.place)
		})
	}

	for _, tt := range []struct{ pol, place string }{
		{`{"groups": {"group:a": ["alice@", «"svc:web"]}}`, "groups.group:a[1]"},
		{`{"groups": {"svc:web": «["alice@"]}}`, "groups.svc:web"},
		{`{"tagOwners": {"svc:web": «["alice@"]}}`, "tagOwners.svc:web"},
		{`{"tagOwners": {"tag:a": [«"svc:web"]}}`, "tagOwners.tag:a[0]"},
	} {
		t.Run(tt.pol, func(t *testing.T) { requireRefused(t, tt.pol, tt.place) })
	}
}

func requireRefused(t *testing.T, pol, place string) {
	t.Helper()

	at := strings.Index(pol, "«")
	pol = strings.ReplaceAll(pol, "«", "")

	_, err := ParsePolicy([]byte(pol))
	require.ErrorIs(t, err, ErrServiceNotAllowed)
	require.ErrorContains(t, err, place+`: "svc:`)

	e := Explain([]byte(pol), err)
	require.Len(t, e.Errors, 1)
	assert.Contains(t, e.Errors[0].Message, place)
	assert.Equal(t, at+1, e.Errors[0].Column)
}

// TestServiceIsNoTestSource: a test may not start at a Service. The server
// still starts with such a policy, as with every test that fails.
func TestServiceIsNoTestSource(t *testing.T) {
	pol := `{"tests": [{"src": "svc:grafana", "accept": ["svc:grafana:443"]}]}`
	serviceManager(t, pol, testServices)

	users, nodes := serviceTailnet()
	_, err := PreparePolicy(
		[]byte(pol),
		users,
		nodes.ViewSlice(),
		WithServices(testServices),
	)
	require.ErrorContains(
		t,
		err,
		`source "svc:grafana": a Service can only be a destination`,
	)

	e := Explain([]byte(pol), err)
	require.Len(t, e.Errors, 1)
	assert.Contains(
		t,
		e.Errors[0].Message,
		`tests[0]: the source "svc:grafana" is refused`,
	)
}

func TestServiceNameRefused(t *testing.T) {
	for _, pol := range []string{
		`{"acls": [{"action": "accept", "src": ["*"], "dst": ["NAME:443"]}]}`,
		`{"grants": [{"src": ["*"], "dst": ["NAME"], "ip": ["*"]}]}`,
		`{"tests": [{"src": "alice@", "deny": ["NAME:443"]}]}`,
		`{"autoApprovers": {"services": {"NAME": []}}}`,
	} {
		for _, name := range []string{
			"svc:", "svc:a.b", "svc:-a", "svc:a_b", "svc:*",
			"svc:" + strings.Repeat("a", 64),
		} {
			_, err := ParsePolicy([]byte(strings.ReplaceAll(pol, "NAME", name)))
			require.ErrorContains(t, err, name, pol)
			require.ErrorContains(t, err, "invalid name of a Service", pol)
		}
	}
}

// TestUserNamedLikeAService: a name with an @ was a user before there were
// Services, and a policy that was accepted stays so.
func TestUserNamedLikeAService(t *testing.T) {
	pol := `{"groups": {"group:a": ["svc:a@"]}, "acls": [{"action": "accept", "src": ["svc:a@"], "dst": ["svc:a@:22"]}]}`
	_, err := ParsePolicy([]byte(pol))
	require.NoError(t, err)
}

func TestServiceApproverKeys(t *testing.T) {
	for key, want := range map[string]error{
		"tag:web": ErrServiceApproverTag,
		"web":     ErrServiceApproverKey,
		"*":       ErrServiceApproverKey,
		"svc:a.b": ErrServiceInvalid,
	} {
		pol := fmt.Sprintf(
			`{%s, "autoApprovers": {"services": {%q: ["tag:web"]}}}`,
			serviceBase,
			key,
		)
		_, err := ParsePolicy([]byte(pol))
		require.ErrorIs(t, err, want)
		require.ErrorContains(t, err, fmt.Sprintf("autoApprovers.services[%q]", key))
	}

	_, err := ParsePolicy(
		[]byte(`{"autoApprovers": {"services": {"svc:web": [], "svc:Web": []}}}`),
	)
	require.ErrorIs(t, err, ErrServiceApproverTwice)
}

func TestServiceApprovers(t *testing.T) {
	_, nodes := serviceTailnet()
	laptop, host := nodes[0].View(), nodes[1].View()

	for approver, want := range map[string]bool{
		"tag:web":           true,
		"tag:other":         false,
		"autogroup:tagged":  true,
		"autogroup:member":  false,
		"group:ops":         false,
		"alice@":            false,
		"alice@example.com": false,
	} {
		pol := fmt.Sprintf(
			`{
			"tagOwners": {"tag:web": ["alice@"], "tag:other": []},
			"groups": {"group:ops": ["alice@"]},
			"autoApprovers": {"services": {"svc:Grafana": [%q]}}
		}`,
			approver,
		)
		pm := serviceManager(t, pol, nil)

		assert.Equal(t, want, pm.NodeCanHostService(host, "svc:grafana"), approver)
		assert.Equal(t, want, pm.NodeCanHostService(host, "svc:GRAFANA"), approver)
		assert.False(
			t,
			pm.NodeCanHostService(host, "svc:wiki"),
			approver,
		)
		assert.False(
			t,
			pm.NodeCanHostService(laptop, "svc:grafana"),
			"%s: no tag",
			approver,
		)
		assert.False(
			t,
			pm.NodeCanHostService(types.NodeView{}, "svc:grafana"),
		)
	}

	var none *PolicyManager
	assert.False(t, none.NodeCanHostService(host, "svc:grafana"))
	assert.False(t, serviceManager(t, "", nil).NodeCanHostService(host, "svc:grafana"))

	for approver, want := range map[string]error{
		"tag:nope":           ErrTagNotDefined,
		"group:nope":         ErrGroupNotDefined,
		"*":                  ErrInvalidAutoApprover,
		"web":                ErrInvalidAutoApprover,
		"autogroup:self":     ErrInvalidAutoApprover,
		"autogroup:internet": ErrInvalidAutoApprover,
	} {
		pol := fmt.Sprintf(`{"autoApprovers": {"services": {"svc:web": [%q]}}}`, approver)
		_, err := ParsePolicy([]byte(pol))
		require.ErrorIs(t, err, want, approver)
		require.ErrorContains(t, err, approver)
	}
}

func TestServicePolicyRoundTrip(t *testing.T) {
	for _, approvers := range []string{
		`{"services": {"svc:Grafana": ["tag:web", "group:ops", "alice@", "autogroup:tagged"], "svc:wiki": []}}`,
		`{"routes": {"10.0.0.0/8": ["tag:web"]}, "exitNode": ["tag:web"], "services": {"svc:wiki": ["tag:web"]}}`,
		`{"routes": {"10.0.0.0/8": ["tag:web"]}}`,
		`{}`,
	} {
		first, err := ParsePolicy([]byte(`{` + serviceBase + `,
			"acls": [{"action": "accept", "src": ["alice@"], "dst": ["svc:Grafana:443"]}],
			"grants": [{"src": ["alice@"], "dst": ["svc:wiki"], "ip": ["tcp:80"]}],
			"tests": [{"src": "alice@", "accept": ["svc:grafana:443"]}],
			"autoApprovers": ` + approvers + `}`))
		require.NoError(t, err)

		b, err := json.Marshal(first)
		require.NoError(t, err)

		second, err := ParsePolicy(b)
		require.NoError(t, err, "%s", b)
		assert.Equal(t, first.AutoApprovers.Services, second.AutoApprovers.Services)

		again, err := json.Marshal(second)
		require.NoError(t, err)
		assert.JSONEq(t, string(b), string(again))
		assert.Equal(
			t,
			strings.Contains(approvers, "services"),
			strings.Contains(string(b), `"services"`),
			"a policy without Services is written as before",
		)
	}
}

func TestServiceInPolicyTests(t *testing.T) {
	const acl = `"acls": [{"action": "accept", "src": ["alice@"], "dst": ["svc:grafana:443"]}]`

	users, nodes := serviceTailnet()

	for _, tt := range []struct {
		name, test string
		services   Services
		err        string
		// check is what `headscale check policy` says, which has no tailnet.
		check string
	}{
		{
			name:     "holds",
			test:     `{"src": "alice@", "accept": ["svc:Grafana:443"], "deny": ["svc:grafana:80", "svc:wiki:443"]}`,
			services: testServices,
		},
		{
			name:     "accept fails",
			test:     `{"src": "alice@", "accept": ["svc:grafana:80"]}`,
			services: testServices,
			err:      "expected ALLOWED, got DENIED",
			check:    "expected ALLOWED, got DENIED",
		},
		{
			name:     "deny fails",
			test:     `{"src": "alice@", "deny": ["svc:grafana:443"]}`,
			services: testServices,
			err:      "expected DENIED, got ALLOWED",
			check:    "expected DENIED, got ALLOWED",
		},
		{
			name: "accept of an unknown Service",
			test: `{"src": "alice@", "accept": ["svc:grafana:443"]}`,
			err:  "there is no such Service, or Services are turned off",
		},
		{
			name: "deny of an unknown Service",
			test: `{"src": "alice@", "deny": ["svc:wiki:443"]}`,
			err:  "there is no such Service, or Services are turned off",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pol := []byte(`{` + acl + `, "tests": [` + tt.test + `]}`)

			_, err := PreparePolicy(
				pol,
				users,
				nodes.ViewSlice(),
				WithServices(tt.services),
			)
			if tt.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.err)
			}

			err = CheckPolicy(pol)
			if tt.check == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.check)
			}

			// The server starts with it all the same.
			serviceManager(t, string(pol), tt.services)
		})
	}
}

// TestStandInServices: a Service `headscale check policy` makes up has no
// address of a stand-in node, or that the policy names.
func TestStandInServices(t *testing.T) {
	pol, err := ParsePolicy([]byte(`{` + serviceBase + `,
		"hosts": {"printer": "100.64.0.3"},
		"acls": [{"action": "accept", "src": ["alice@"], "dst": ["svc:a:1", "svc:b:1", "printer:1"]}]
	}`))
	require.NoError(t, err)

	_, nodes := standIns(pol)
	services := standInServices(pol, nodes)
	require.Len(t, services, 2)

	seen := map[netip.Addr]bool{netip.MustParseAddr("100.64.0.3"): true}

	for _, n := range nodes {
		for _, ip := range n.IPs() {
			seen[ip] = true
		}
	}

	for name, ips := range services {
		require.Len(t, ips, 2, name)

		for _, ip := range ips {
			assert.False(t, seen[ip], "%s has %s", name, ip)
			seen[ip] = true
		}
	}
}

func TestSetServices(t *testing.T) {
	pol := `{` + serviceBase + `, "acls": [{"action": "accept", "src": ["alice@"], "dst": ["svc:grafana:443"]}]}`
	pm := serviceManager(t, pol, nil)
	require.Empty(t, dstPorts(pm))

	set := func(s Services) bool {
		t.Helper()

		changed, err := pm.SetServices(s)
		require.NoError(t, err)

		return changed
	}

	// compiled is the policy of the last compile.
	compiled := func() *Policy { return pm.resolvedPol }

	before := compiled()

	assert.False(t, set(Services{"svc:wiki": wikiIPs}), "the policy does not name it")
	assert.Same(t, before, compiled(), "compiled for a Service the policy does not name")

	assert.True(t, set(testServices))
	assert.ElementsMatch(
		t,
		[]string{"100.64.0.50 443-443", "fd7a:115c:a1e0::50 443-443"},
		dstPorts(pm),
	)

	before = compiled()

	assert.False(t, set(Services{"svc:grafana": grafanaIPs}), "svc:wiki is gone")
	assert.Same(t, before, compiled())

	assert.True(t, set(Services{"svc:grafana": wikiIPs}), "other addresses")
	assert.ElementsMatch(
		t,
		[]string{"100.64.0.51 443-443", "fd7a:115c:a1e0::51 443-443"},
		dstPorts(pm),
	)

	// A policy that is installed later has the Services of now, not those it
	// was prepared with.
	users, nodes := serviceTailnet()
	prepared, err := PreparePolicy(
		[]byte(strings.ReplaceAll(pol, "443", "80")),
		users,
		nodes.ViewSlice(),
		WithServices(testServices),
	)
	require.NoError(t, err)
	_, err = pm.InstallPolicy(prepared)
	require.NoError(t, err)
	assert.ElementsMatch(
		t,
		[]string{"100.64.0.51 80-80", "fd7a:115c:a1e0::51 80-80"},
		dstPorts(pm),
	)

	assert.True(t, set(nil))
	assert.Empty(t, dstPorts(pm))

	// Nor does a policy that names none compile again.
	other := serviceManager(
		t,
		`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`,
		nil,
	)
	before = other.resolvedPol
	changed, err := other.SetServices(testServices)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Same(t, before, other.resolvedPol)

	var none *PolicyManager

	_, err = none.SetServices(testServices)
	require.NoError(t, err)
}

// TestServicePeerFilters: nobody has an address of a Service yet, so no
// node's own packet filter has a rule for it.
func TestServicePeerFilters(t *testing.T) {
	pm := serviceManager(
		t,
		`{"acls": [{"action": "accept", "src": ["*"], "dst": ["svc:grafana:443"]}]}`,
		testServices,
	)

	_, nodes := serviceTailnet()
	for _, n := range nodes {
		rules, err := pm.FilterForNode(n.View())
		require.NoError(t, err)
		assert.Empty(t, rules, n.Hostname)
	}
}
