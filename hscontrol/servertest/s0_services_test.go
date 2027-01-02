package servertest_test

// S0 PROTOTYPE of Tailscale Services. Scratch code: never merge.
//
// Checks 1 to 3 of "S0" in .agents/plans/services.md, with real tsnet machines, a
// fake ACME authority and the fork's embedded DNS server:
//
//	go test ./hscontrol/servertest -run 'TestS0' -count=5 -v

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	hsdns "github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/acmetest"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

const (
	s0Domain = "ts.example.com"
	s0FQDN   = "web." + s0Domain
	s0Body   = "hello from svc:web"

	s0AllowAll = `{
		"tagOwners": {"tag:s0-host": []},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]
	}`

	// The only grant: alice to the VIPs on tcp:443.
	s0Restricted = `{
		"tagOwners": {"tag:s0-host": []},
		"grants": [{
			"src": ["alice@"],
			"dst": ["100.100.90.10", "fd7a:115c:a1e0::5a0a"],
			"ip":  ["tcp:443"]
		}]
	}`
)

type s0Env struct {
	srv    *servertest.TestServer
	ca     *acmetest.Server
	host   *tsnet.Server
	client *tsnet.Server // alice
	other  *tsnet.Server // bob

	mu   sync.Mutex
	txts map[string][]string // TXT values the CA saw, by identifier
}

func newS0Env(t *testing.T, policy string) *s0Env {
	t.Helper()

	env := &s0Env{txts: map[string][]string{}}

	// The fork's own DNS server, on a free port.
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, ln.Close())

	dnsAddr := ln.Addr().String()
	provider := &hsdns.Embedded{ListenAddr: dnsAddr, Nameserver: "ns1.example.com"}
	_, stop, err := provider.Start(t.Context(), s0Domain)
	require.NoError(t, err)
	t.Cleanup(func() { stop(context.Background()) })

	// The authority accepts a name only if it can read its TXT record from that
	// server over the network, as a public one would.
	env.ca = acmetest.Start(t)
	env.ca.Validate = func(identifier, challengeType string) error {
		if challengeType != "dns-01" {
			return fmt.Errorf("unexpected challenge %q", challengeType)
		}

		client := dns.Client{Net: "udp"}
		res, _, err := client.Exchange(
			new(dns.Msg).SetQuestion("_acme-challenge."+identifier+".", dns.TypeTXT),
			dnsAddr,
		)
		if err != nil {
			return err
		}

		if len(res.Answer) == 0 {
			return errors.New("no TXT record for " + identifier)
		}

		env.mu.Lock()
		defer env.mu.Unlock()

		for _, rr := range res.Answer {
			if txt, ok := rr.(*dns.TXT); ok {
				env.txts[identifier] = append(env.txts[identifier], txt.Txt...)
			}
		}

		return nil
	}

	t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", env.ca.DirectoryURL())
	// The client waits 30s by default for the CA's view of public DNS to settle.
	// Here the CA reads the one server that holds the record.
	t.Setenv("TS_DEBUG_ACME_DNS_SETTLE", "0")

	env.srv = servertest.NewServer(
		t,
		servertest.WithS0Service(),
		servertest.WithMagicDNS(s0Domain),
		servertest.WithCertificates(provider),
	)
	types.S0TakeSetDNSCalls()

	alice := env.srv.CreateUser(t, "alice")
	bob := env.srv.CreateUser(t, "bob")
	env.setPolicy(t, policy)

	hostKey := env.srv.CreateTaggedPreAuthKey(
		t,
		types.UserID(alice.ID),
		[]string{types.S0HostTag},
	)
	aliceKey := env.srv.CreatePreAuthKey(t, types.UserID(alice.ID))
	bobKey := env.srv.CreatePreAuthKey(t, types.UserID(bob.ID))

	env.host = env.start(t, "svchost", hostKey)
	env.client = env.start(t, "alice-laptop", aliceKey)
	env.other = env.start(t, "bob-laptop", bobKey)

	var wg sync.WaitGroup
	for _, ts := range []*tsnet.Server{env.host, env.client, env.other} {
		wg.Go(func() { assert.NoError(t, s0Up(t.Context(), ts)) })
	}

	wg.Wait()
	require.False(t, t.Failed(), "a machine did not join")

	// The Service itself, over HTTPS.
	web, err := env.host.ListenService(
		types.S0ServiceName.String(),
		tsnet.ServiceModeHTTP{HTTPS: true, Port: 443},
	)
	require.NoError(t, err)
	t.Cleanup(func() { web.Close() })
	require.Equal(t, s0FQDN, web.FQDN)

	webSrv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, s0Body)
		}),
	}

	go func() { _ = webSrv.Serve(web) }()
	t.Cleanup(func() { webSrv.Close() })

	// Things that must stay closed under the restricted policy. They all listen,
	// so a refusal is the policy's work.
	vip8443, err := env.host.ListenService(
		types.S0ServiceName.String(),
		tsnet.ServiceModeTCP{Port: 8443},
	)
	require.NoError(t, err)
	t.Cleanup(func() { vip8443.Close() })

	go s0Banner(vip8443, "vip:8443")

	for _, port := range []string{"443", "8081"} {
		own, err := env.host.Listen("tcp", ":"+port)
		require.NoError(t, err)
		t.Cleanup(func() { own.Close() })

		go s0Banner(own, "own:"+port)
	}

	return env
}

func s0Banner(ln net.Listener, text string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}

		_, _ = io.WriteString(c, text+"\n")
		c.Close()
	}
}

// start returns a machine that has not joined yet.
func (env *s0Env) start(t *testing.T, name, key string) *tsnet.Server {
	t.Helper()

	controlAddr := strings.TrimPrefix(env.srv.URL, "http://")
	ts := &tsnet.Server{
		Dir:        t.TempDir(),
		Hostname:   name,
		ControlURL: env.srv.URL,
		AuthKey:    key,
		SystemDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == controlAddr {
				return env.srv.MemNet().Dial(ctx, network, addr)
			}

			// A machine that has no route to a tailnet address falls back to this
			// dialer. Never let that reach a tailnet the test machine is on.
			ap, err := netip.ParseAddrPort(addr)
			if err == nil && tsaddr.IsTailscaleIP(ap.Addr()) {
				return nil, errS0NoRoute
			}

			return new(net.Dialer).DialContext(ctx, network, addr)
		},
		Logf: logger.Discard,
	}
	t.Cleanup(func() { ts.Close() })

	return ts
}

var errS0NoRoute = errors.New("s0: this machine has no peer with that address")

func s0Up(ctx context.Context, ts *tsnet.Server) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	_, err := ts.Up(ctx)
	if err != nil {
		return err
	}

	lc, err := ts.LocalClient()
	if err != nil {
		return err
	}

	// --accept-routes=false, said out loud.
	_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{RouteAllSet: true})

	return err
}

func (env *s0Env) setPolicy(t *testing.T, policy string) {
	t.Helper()

	changed, err := env.srv.State().SetPolicy([]byte(policy))
	require.NoError(t, err)

	if changed {
		changes, err := env.srv.State().ReloadPolicy()
		require.NoError(t, err)
		env.srv.App.Change(changes...)
		// A policy change does not send DNS; the Service's name depends on it.
		env.srv.App.Change(change.ExtraRecords())
	}
}

func (env *s0Env) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(env.ca.Root())

	return pool
}

// get fetches https://web.<domain>/ from ts. dialIP, if valid, replaces the address
// the name resolves to. It returns the address that answered.
func (env *s0Env) get(
	ctx context.Context,
	ts *tsnet.Server,
	roots *x509.CertPool,
	dialIP netip.Addr,
) (string, *tls.ConnectionState, string, error) {
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dialIP.IsValid() {
				addr = netip.AddrPortFrom(dialIP, 443).String()
			}

			return ts.Dial(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()

	var remote string

	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { remote = i.Conn.RemoteAddr().String() },
	})

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"https://"+s0FQDN+"/",
		nil,
	)
	if err != nil {
		return "", nil, "", err
	}

	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", nil, remote, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)

	return string(body), resp.TLS, remote, err
}

// waitHTTPS waits until the client gets the Service's page by name.
func (env *s0Env) waitHTTPS(t *testing.T) (*tls.ConnectionState, string) {
	t.Helper()

	var (
		state  *tls.ConnectionState
		remote string
	)

	start := time.Now()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()

		body, st, addr, err := env.get(ctx, env.client, env.roots(), netip.Addr{})
		if !assert.NoError(c, err) {
			return
		}

		assert.Equal(c, s0Body, body)

		state, remote = st, addr
	}, 60*time.Second, 200*time.Millisecond)
	t.Logf(
		"GET https://%s/ -> %q from %s after %v",
		s0FQDN,
		s0Body,
		remote,
		time.Since(start).Round(time.Millisecond),
	)

	return state, remote
}

// resolve asks the machine's own MagicDNS resolver.
func s0Resolve(t *testing.T, ts *tsnet.Server, name, qtype string) []string {
	t.Helper()

	lc, err := ts.LocalClient()
	require.NoError(t, err)

	raw, _, err := lc.QueryDNS(t.Context(), name+".", qtype)
	require.NoError(t, err)

	msg := new(dns.Msg)
	require.NoError(t, msg.Unpack(raw))

	var ips []string

	for _, rr := range msg.Answer {
		switch rr := rr.(type) {
		case *dns.A:
			ips = append(ips, rr.A.String())
		case *dns.AAAA:
			ips = append(ips, rr.AAAA.String())
		}
	}

	return ips
}

// TestS0ServiceHTTPS is checks 1 and 2.
func TestS0ServiceHTTPS(t *testing.T) { //nolint:paralleltest // process-wide Service
	env := newS0Env(t, s0AllowAll)

	// The first contact between two machines is slow here because the test has no
	// relay. Measure it on the host's own address, so it is not blamed on the
	// Service.
	own, _ := env.host.TailscaleIPs()
	start := time.Now()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()

		assert.NoError(c, env.try(ctx, s0Target{
			from: env.client,
			addr: netip.AddrPortFrom(own, 8081).String(),
			want: "own:8081",
		}))
	}, 60*time.Second, 200*time.Millisecond)
	t.Logf(
		"first contact, host's own address: %v",
		time.Since(start).Round(time.Millisecond),
	)

	state, remote := env.waitHTTPS(t)

	t.Run("check1_accept_routes_off", func(t *testing.T) { //nolint:paralleltest
		lc, err := env.client.LocalClient()
		require.NoError(t, err)

		prefs, err := lc.GetPrefs(t.Context())
		require.NoError(t, err)
		require.False(t, prefs.RouteAll)
		t.Logf("client RouteAll (accept-routes) = %v", prefs.RouteAll)
	})

	t.Run("check1_name_resolves_to_vip", func(t *testing.T) { //nolint:paralleltest
		a := s0Resolve(t, env.client, s0FQDN, "A")
		aaaa := s0Resolve(t, env.client, s0FQDN, "AAAA")

		t.Logf("MagicDNS on the client: %s A %v AAAA %v", s0FQDN, a, aaaa)
		assert.Equal(t, []string{types.S0VIPs[0].String()}, a)
		assert.Equal(t, []string{types.S0VIPs[1].String()}, aaaa)

		ap, err := netip.ParseAddrPort(remote)
		require.NoError(t, err)
		assert.Contains(t, types.S0VIPs, ap.Addr(), "the page came from a VIP")
	})

	t.Run("check1_certificate_verified", func(t *testing.T) { //nolint:paralleltest
		leaf := state.PeerCertificates[0]
		t.Logf(
			"certificate names %v, issuer %q, verified chains %d",
			leaf.DNSNames,
			leaf.Issuer.CommonName,
			len(state.VerifiedChains),
		)
		assert.Equal(t, []string{s0FQDN}, leaf.DNSNames)
		assert.NotEmpty(t, state.VerifiedChains)
		require.NoError(t, leaf.VerifyHostname(s0FQDN))
		require.Error(t, leaf.VerifyHostname("svchost."+s0Domain))

		// The same request fails without the authority's root, so verification is
		// on.
		_, _, _, err := env.get(t.Context(), env.client, x509.NewCertPool(), netip.Addr{})

		var unknown x509.UnknownAuthorityError
		require.ErrorAs(t, err, &unknown)
		t.Logf("without the CA's root: %v", err)
	})

	t.Run("check1_both_families", func(t *testing.T) { //nolint:paralleltest
		for _, vip := range types.S0VIPs {
			body, _, addr, err := env.get(t.Context(), env.client, env.roots(), vip)
			require.NoError(t, err)
			assert.Equal(t, s0Body, body)
			t.Logf("GET via %s -> %q", addr, body)
		}
	})

	t.Run("check2_set_dns", func(t *testing.T) { //nolint:paralleltest
		calls := types.S0TakeSetDNSCalls()
		for _, c := range calls {
			t.Logf("/machine/set-dns: %+v", c)
		}

		require.Len(t, calls, 1)
		assert.Equal(t, "svchost", calls[0].Node)
		assert.Equal(t, "_acme-challenge."+s0FQDN, calls[0].Name)
		assert.Equal(t, "accepted", calls[0].Result)

		env.mu.Lock()
		defer env.mu.Unlock()

		t.Logf("TXT values the CA read over DNS: %v", env.txts)
		assert.Equal(t, map[string][]string{s0FQDN: {calls[0].Value}}, env.txts)
	})

	t.Run("check2_only_a_host_may_ask", func(t *testing.T) { //nolint:paralleltest
		lc, err := env.client.LocalClient()
		require.NoError(t, err)

		sum := sha256.Sum256([]byte("forged"))
		err = lc.SetDNS(
			t.Context(),
			"_acme-challenge."+s0FQDN,
			base64.RawURLEncoding.EncodeToString(sum[:]),
		)
		require.Error(t, err)

		calls := types.S0TakeSetDNSCalls()
		require.Len(t, calls, 1)
		assert.Equal(t, "alice-laptop", calls[0].Node)
		assert.Contains(t, calls[0].Result, "refused")
		t.Logf("/machine/set-dns: %+v", calls[0])
	})
}

type s0Target struct {
	from *tsnet.Server
	who  string
	addr string
	want string // the listener's banner
}

// targets is everything the restricted policy must refuse.
func (env *s0Env) targets(t *testing.T) []s0Target {
	t.Helper()

	v4, v6 := env.host.TailscaleIPs()

	var ret []s0Target

	add := func(ts *tsnet.Server, who string, ip netip.Addr, port uint16, want string) {
		ret = append(
			ret,
			s0Target{ts, who, netip.AddrPortFrom(ip, port).String(), want},
		)
	}

	for i, own := range []netip.Addr{v4, v6} {
		add(env.client, "alice, other port on the VIP", types.S0VIPs[i], 8443, "vip:8443")
		add(env.client, "alice, same port on the host", own, 443, "own:443")
		add(env.client, "alice, other port on the host", own, 8081, "own:8081")
		add(env.other, "bob, outside the grant, VIP", types.S0VIPs[i], 443, "https")
	}

	return ret
}

// try connects and reads the banner; for the HTTPS target it fetches the page.
func (env *s0Env) try(ctx context.Context, tg s0Target) error {
	if tg.want == "https" {
		ip := netip.MustParseAddrPort(tg.addr).Addr()

		body, _, _, err := env.get(ctx, tg.from, env.roots(), ip)
		if err == nil && body != s0Body {
			return fmt.Errorf("unexpected body %q", body)
		}

		return err
	}

	c, err := tg.from.Dial(ctx, "tcp", tg.addr)
	if err != nil {
		return err
	}
	defer c.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetReadDeadline(dl)
	}

	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return fmt.Errorf("connected, then: %w", err)
	}

	if strings.TrimSpace(line) != tg.want {
		return fmt.Errorf("unexpected banner %q", line)
	}

	return nil
}

func (env *s0Env) requireRefused(t *testing.T) {
	t.Helper()

	var wg sync.WaitGroup
	for _, tg := range env.targets(t) {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()

			err := env.try(ctx, tg)
			if assert.Error(t, err, "%s %s must be refused", tg.who, tg.addr) {
				assert.NotContains(t, err.Error(), "connected, then")
				t.Logf("refused: %-30s %-28s %v", tg.who, tg.addr, err)
			}
		})
	}

	wg.Wait()
}

// TestS0RestrictedGrant is check 3.
func TestS0RestrictedGrant(t *testing.T) { //nolint:paralleltest // process-wide Service
	env := newS0Env(t, s0Restricted)

	t.Run("service_works", func(t *testing.T) { //nolint:paralleltest
		env.waitHTTPS(t)

		for _, vip := range types.S0VIPs {
			_, _, addr, err := env.get(t.Context(), env.client, env.roots(), vip)
			require.NoError(t, err)
			t.Logf("allowed: alice, the Service  %s", addr)
		}
	})

	t.Run("host_filter_is_one_rule", func(t *testing.T) { //nolint:paralleltest
		host, ok := env.srv.State().GetNodeByID(findNodeID(t, env.srv, "svchost"))
		require.True(t, ok)

		rules, err := env.srv.State().FilterForNode(host)
		require.NoError(t, err)

		b, err := json.Marshal(rules)
		require.NoError(t, err)
		t.Logf("host's packet filter: %s", b)
		require.Len(t, rules, 1)
		require.Len(t, rules[0].DstPorts, 2)

		v4, v6 := env.client.TailscaleIPs()
		assert.ElementsMatch(t, []string{v4.String(), v6.String()}, rules[0].SrcIPs)

		for i, dp := range rules[0].DstPorts {
			assert.Equal(t, types.S0VIPs[i].String(), dp.IP)
			assert.Equal(t, uint16(443), dp.Ports.First)
			assert.Equal(t, uint16(443), dp.Ports.Last)
		}

		// bob has no route to the VIP, so his own machine stops him first. Ask the
		// client's filter code what the host would do with his packets.
		matches, err := filter.MatchesFromFilterRules(rules)
		require.NoError(t, err)

		var local netipx.IPSetBuilder
		for _, ip := range append(host.IPs(), types.S0VIPs...) {
			local.Add(ip)
		}

		localSet, err := local.IPSet()
		require.NoError(t, err)

		f := filter.New(matches, nil, localSet, localSet, nil, logger.Discard)
		bob4, bob6 := env.other.TailscaleIPs()

		for i, from := range []struct{ alice, bob netip.Addr }{{v4, bob4}, {v6, bob6}} {
			vip := types.S0VIPs[i]
			assert.Equal(t, filter.Accept, f.CheckTCP(from.alice, vip, 443))
			assert.Equal(t, filter.Drop, f.CheckTCP(from.alice, vip, 8443))
			assert.Equal(t, filter.Drop, f.CheckTCP(from.alice, host.IPs()[i], 443))
			assert.Equal(t, filter.Drop, f.CheckTCP(from.alice, host.IPs()[i], 8081))
			assert.Equal(t, filter.Drop, f.CheckTCP(from.bob, vip, 443))
			t.Logf(
				"host's filter: alice -> %s:443 %v, bob -> %s:443 %v",
				vip,
				f.CheckTCP(from.alice, vip, 443),
				vip,
				f.CheckTCP(from.bob, vip, 443),
			)
		}
	})

	t.Run("nothing_else_opens", func(t *testing.T) { //nolint:paralleltest
		env.requireRefused(t)
		assert.Empty(t, s0Resolve(t, env.other, s0FQDN, "A"), "bob does not see the name")
	})

	// The same connections succeed under allow-all, so the refusals above come from
	// the policy, not from a missing listener or a slow start.
	t.Run("control_allow_all_opens_each", func(t *testing.T) { //nolint:paralleltest
		env.setPolicy(t, s0AllowAll)

		for _, tg := range env.targets(t) {
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
				defer cancel()

				assert.NoError(c, env.try(ctx, tg))
			}, 30*time.Second, 200*time.Millisecond, "%s %s", tg.who, tg.addr)
			t.Logf("opens under allow-all: %-30s %s", tg.who, tg.addr)
		}
	})

	t.Run("taking_it_back_closes_again", func(t *testing.T) { //nolint:paralleltest
		env.setPolicy(t, s0Restricted)

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()

			assert.Error(c, env.try(ctx, env.targets(t)[0]))
		}, 30*time.Second, 200*time.Millisecond)
		env.requireRefused(t)
		env.waitHTTPS(t)
	})
}
