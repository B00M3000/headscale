package servertest_test

// HTTPS Services between real Tailscale machines: tsnet orders the certificate
// from an ACME authority that reads the challenge from the embedded DNS
// server, as a public one does.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	hsdns "github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/acmetest"
)

var (
	errNotDNS01    = errors.New("not a dns-01 challenge")
	errNoChallenge = errors.New("no TXT record")
)

// httpsNet is a realNet with certificates: a tagged host, which serves nothing
// yet, and alice, who may reach everything.
type httpsNet struct {
	*realNet

	roots *x509.CertPool
}

// newHTTPSNet sets process-wide variables, so its tests are not parallel.
func newHTTPSNet(t *testing.T) *httpsNet {
	t.Helper()

	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, ln.Close())

	dnsAddr := ln.Addr().String()
	provider := &hsdns.Embedded{ListenAddr: dnsAddr, Nameserver: "ns1.example.com"}
	_, stop, err := provider.Start(t.Context(), realDomain)
	require.NoError(t, err)
	t.Cleanup(func() { stop(context.Background()) })

	ca := acmetest.Start(t)
	ca.Validate = func(name, kind string) error {
		if kind != "dns-01" {
			return fmt.Errorf("%w: %s", errNotDNS01, kind)
		}

		client := dns.Client{Net: "udp"}

		res, _, err := client.Exchange(
			new(dns.Msg).SetQuestion(types.ACMEChallengePrefix+name+".", dns.TypeTXT),
			dnsAddr,
		)
		if err != nil {
			return err
		}

		if len(res.Answer) == 0 {
			return fmt.Errorf("%w for %s", errNoChallenge, name)
		}

		return nil
	}

	t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", ca.DirectoryURL())
	// Otherwise each certificate takes 30 seconds.
	t.Setenv("TS_DEBUG_ACME_DNS_SETTLE", "0")

	n := &httpsNet{
		realNet: &realNet{T: t, srv: servertest.NewServer(
			t,
			servertest.WithServices(),
			servertest.WithMagicDNS(realDomain),
			servertest.WithCertificates(provider),
		)},
		roots: x509.NewCertPool(),
	}
	n.roots.AddCert(ca.Root())
	n.setPolicy(realAllowAll)

	alice := n.srv.CreateUser(t, "alice")
	n.host = n.start("host", n.srv.CreateTaggedPreAuthKey(
		t,
		types.UserID(alice.ID),
		[]string{"tag:web"},
	))
	n.alice = n.start("alice", n.srv.CreatePreAuthKey(t, types.UserID(alice.ID)))

	var wg sync.WaitGroup
	for _, ts := range []*tsnet.Server{n.host, n.alice} {
		wg.Go(func() { n.up(ts) })
	}

	wg.Wait()
	require.False(t, t.Failed(), "a machine did not join")

	return n
}

// serveHTTPS makes the host serve the Service on port 443, as
// `tailscale serve --service=svc:<name> 3000` does.
func (n *httpsNet) serveHTTPS(name string) {
	n.Helper()

	ln, err := n.host.ListenService(
		"svc:"+name,
		tsnet.ServiceModeHTTP{HTTPS: true, Port: 443},
	)
	require.NoError(n, err)
	n.Cleanup(func() { ln.Close() })

	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, name+" over https")
		}),
	}

	go func() { _ = srv.Serve(ln) }()

	n.Cleanup(func() { srv.Close() })
}

func (n *httpsNet) define(name string) {
	n.Helper()

	_, err := n.srv.State().CreateService(tailcfg.ServiceName("svc:"+name), nil)
	require.NoError(n, err)
}

func (n *httpsNet) approve(name string) {
	n.Helper()
	require.NoError(n, n.srv.State().ApproveServiceHost(
		tailcfg.ServiceName("svc:"+name),
		n.id(n.host),
	))
}

// fetch is alice opening https://<name>.<domain>/. It returns the page and the
// names of the certificate, which is verified.
func (n *httpsNet) fetch(name string) (string, []string, error) {
	ctx, cancel := context.WithTimeout(n.Context(), 20*time.Second)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       n.alice.Dial,
		TLSClientConfig:   &tls.Config{RootCAs: n.roots, MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"https://"+name+"."+realDomain+"/",
		nil,
	)
	if err != nil {
		return "", nil, err
	}

	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)

	return string(body), res.TLS.PeerCertificates[0].DNSNames, err
}

func (n *httpsNet) requireHTTPS(names ...string) {
	n.Helper()

	for _, name := range names {
		n.eventually(func(c *assert.CollectT) {
			body, certNames, err := n.fetch(name)
			require.NoError(c, err)
			assert.Equal(c, name+" over https", body)
			assert.Equal(c, []string{name + "." + realDomain}, certNames)
		}, "https://"+name)
	}
}

func (n *httpsNet) requireCertDomains(msg string, names ...string) {
	n.Helper()

	want := make([]string, 0, len(names))
	for _, name := range names {
		want = append(want, name+"."+realDomain)
	}

	n.eventually(func(c *assert.CollectT) {
		assert.Equal(c, want, append([]string{}, n.host.CertDomains()...))
	}, msg)
}

// TestServiceHTTPSServedBeforeApproval is the usual order: the host serves the
// Service, an admin approves it later, and it works without serving it again.
// Then the host loses its own name, and has no name left that tsnet could
// take for it.
func TestServiceHTTPSServedBeforeApproval(t *testing.T) {
	n := newHTTPSNet(t)
	n.define("web")
	n.serveHTTPS("web")
	n.eventually(func(c *assert.CollectT) {
		list, ok := n.srv.State().NodeServices(n.id(n.host))
		assert.True(c, ok && len(list.Services) == 1)
	}, "the host offers it")
	n.requireCertDomains("not approved", "host")

	_, _, err := n.fetch("web")
	require.Error(t, err)

	n.approve("web")
	n.requireCertDomains("approved", "host", "web")
	n.requireHTTPS("web")

	// A machine that is no host cannot have it, whatever it asks for.
	lc, err := n.alice.LocalClient()
	require.NoError(t, err)

	_, _, err = lc.CertPair(t.Context(), "web."+realDomain)
	require.ErrorContains(t, err, "web."+realDomain)

	n.srv.SetExtraRecords(
		[]tailcfg.DNSRecord{{Name: "host." + realDomain, Value: "100.64.0.9"}},
	)
	n.requireCertDomains("no name of its own")

	ln, err := n.host.ListenTLS("tcp", ":8443")
	if err == nil {
		ln.Close()
	}

	require.ErrorContains(t, err, "HTTPS")

	n.srv.SetExtraRecords(nil)
	n.requireCertDomains("its own name again", "host", "web")

	// The certificate the host has stays valid, but it gets no other.
	require.NoError(t, n.srv.State().WithdrawServiceHost("svc:web", n.id(n.host)))
	n.requireCertDomains("withdrawn", "host")

	lc, err = n.host.LocalClient()
	require.NoError(t, err)

	_, _, err = lc.CertPair(t.Context(), "web."+realDomain)
	require.Error(t, err)
}

// TestServiceHTTPSApprovedBeforeServing: the other order, and six Services on
// one host, each with a certificate of its own.
func TestServiceHTTPSApprovedBeforeServing(t *testing.T) {
	n := newHTTPSNet(t)
	names := []string{"app-1", "app-2", "app-3", "app-4", "app-5", "app-6"}

	for _, name := range names {
		n.define(name)
		n.approve(name)
	}

	n.requireCertDomains("approved", append([]string{"host"}, names...)...)

	for _, name := range names {
		n.serveHTTPS(name)
	}

	// The first visitors of all of them come at once.
	var wg sync.WaitGroup
	for _, name := range names {
		wg.Go(func() { _, _, _ = n.fetch(name) })
	}

	wg.Wait()
	n.requireHTTPS(names...)
}
