package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tstest"
)

const (
	embeddedZone = "ts.example.com"
	embeddedName = "_acme-challenge.laptop.ts.example.com."
)

// startEmbedded serves embeddedZone on a random loopback port and returns
// its address.
func startEmbedded(t *testing.T) (*Embedded, string) {
	t.Helper()

	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, ln.Close())

	e := &Embedded{ListenAddr: ln.Addr().String(), Nameserver: "NS1.example.com"}

	failed, stop, err := e.Start(t.Context(), embeddedZone)
	require.NoError(t, err)

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		stop(ctx)

		assert.Empty(t, failed, "a listener stopped by itself")
	})

	return e, e.ListenAddr
}

func ask(t *testing.T, network, addr string, req *dns.Msg) *dns.Msg {
	t.Helper()

	client := dns.Client{Net: network, Timeout: 5 * time.Second}

	res, _, err := client.ExchangeContext(t.Context(), req, addr)
	require.NoError(t, err)

	return res
}

func query(t *testing.T, network, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()

	return ask(t, network, addr, new(dns.Msg).SetQuestion(name, qtype))
}

// txtValues returns the values in m, one string to a record.
func txtValues(t *testing.T, m *dns.Msg) []string {
	t.Helper()

	var values []string

	for _, rr := range m.Answer {
		txt, ok := rr.(*dns.TXT)
		require.True(t, ok, "%T", rr)
		require.Len(t, txt.Txt, 1)

		values = append(values, txt.Txt[0])
	}

	return values
}

func challengeTXT(name, value string) []libdns.Record {
	return []libdns.Record{libdns.TXT{Name: name, TTL: ChallengeTTL, Text: value}}
}

// TestEmbeddedServes asks the server over UDP and TCP, as a resolver does.
func TestEmbeddedServes(t *testing.T) {
	tstest.ResourceCheck(t)

	const (
		zone     = embeddedZone + "."
		relative = "_acme-challenge.laptop"
	)

	e, addr := startEmbedded(t)

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			txts := func(name string) []string {
				res := query(t, network, addr, name, dns.TypeTXT)
				assert.Equal(t, dns.RcodeSuccess, res.Rcode)
				assert.True(t, res.Authoritative)
				assert.False(t, res.RecursionAvailable)

				return txtValues(t, res)
			}

			assert.Empty(t, txts(embeddedName))

			_, err := e.AppendRecords(t.Context(), zone, challengeTXT(relative, "one"))
			require.NoError(t, err)
			assert.Equal(
				t,
				[]string{"one"},
				txts(embeddedName),
			)
			assert.Equal(
				t,
				[]string{"one"},
				txts("_acme-CHALLENGE.Laptop.ts.EXAMPLE.com."),
				"names ignore case",
			)

			// A wildcard order needs both at once.
			_, err = e.AppendRecords(t.Context(), zone, challengeTXT(relative, "two"))
			require.NoError(t, err)
			assert.ElementsMatch(t, []string{"one", "two"}, txts(embeddedName))

			_, err = e.DeleteRecords(t.Context(), zone, challengeTXT(relative, "one"))
			require.NoError(t, err)
			assert.Equal(t, []string{"two"}, txts(embeddedName))

			_, err = e.DeleteRecords(t.Context(), zone, challengeTXT(relative, "two"))
			require.NoError(t, err)
			assert.Empty(t, txts(embeddedName))

			res := query(t, network, addr, zone, dns.TypeSOA)
			require.Len(t, res.Answer, 1)

			soa, ok := res.Answer[0].(*dns.SOA)
			require.True(t, ok)
			assert.Equal(t, "ns1.example.com.", soa.Ns)

			res = query(t, network, addr, zone, dns.TypeNS)
			require.Len(t, res.Answer, 1)

			ns, ok := res.Answer[0].(*dns.NS)
			require.True(t, ok)
			assert.Equal(t, "ns1.example.com.", ns.Ns)

			for _, name := range []string{
				"example.com.",
				"example.org.",
				"_acme-challenge.laptop.example.org.",
				// Not below the zone, though its text ends in it.
				"notts.example.com.",
				".",
			} {
				res := query(t, network, addr, name, dns.TypeTXT)
				assert.Equal(t, dns.RcodeRefused, res.Rcode, name)
				assert.False(t, res.Authoritative, name)
				assert.Empty(t, res.Answer, name)
				assert.Empty(t, res.Ns, name)
			}
		})
	}
}

// TestEmbeddedEmptyAnswers: a name in the zone without the record asked for
// exists but is empty, with the SOA that says for how long. "No such name"
// for laptop would deny _acme-challenge.laptop too.
func TestEmbeddedEmptyAnswers(t *testing.T) {
	e, addr := startEmbedded(t)

	_, err := e.AppendRecords(
		t.Context(),
		embeddedZone+".",
		challengeTXT("_acme-challenge.laptop", "one"),
	)
	require.NoError(t, err)

	for _, q := range []dns.Question{
		{Name: "laptop.ts.example.com.", Qtype: dns.TypeA},
		{Name: "laptop.ts.example.com.", Qtype: dns.TypeCAA},
		{Name: "ts.example.com.", Qtype: dns.TypeTXT},
		{Name: "desktop.ts.example.com.", Qtype: dns.TypeSOA},
		{Name: embeddedName, Qtype: dns.TypeANY},
		{Name: embeddedName, Qtype: dns.TypeCNAME},
	} {
		res := query(t, "udp", addr, q.Name, q.Qtype)
		assert.Equal(t, dns.RcodeSuccess, res.Rcode, q.String())
		assert.Empty(t, res.Answer, q.String())
		require.Len(t, res.Ns, 1, q.String())
		assert.IsType(t, &dns.SOA{}, res.Ns[0], q.String())
	}

	chaos := new(dns.Msg).SetQuestion(embeddedName, dns.TypeTXT)
	chaos.Question[0].Qclass = dns.ClassCHAOS
	assert.Equal(t, dns.RcodeRefused, ask(t, "udp", addr, chaos).Rcode)
}

// TestEmbeddedTruncates: an answer over what UDP carries says so, and is
// whole over TCP. Values of nodes that held the name in turn add up.
func TestEmbeddedTruncates(t *testing.T) {
	e, addr := startEmbedded(t)

	const values = 12

	for i := range values {
		_, err := e.AppendRecords(
			t.Context(),
			embeddedZone+".",
			challengeTXT("_acme-challenge.laptop", fmt.Sprintf("%043d", i)),
		)
		require.NoError(t, err)
	}

	res := query(t, "udp", addr, embeddedName, dns.TypeTXT)
	assert.True(t, res.Truncated)
	assert.Less(t, len(res.Answer), values)

	res = query(t, "tcp", addr, embeddedName, dns.TypeTXT)
	assert.False(t, res.Truncated)
	assert.Len(t, res.Answer, values)

	req := new(dns.Msg).SetQuestion(embeddedName, dns.TypeTXT).SetEdns0(4096, false)
	res = ask(t, "udp", addr, req)
	assert.False(t, res.Truncated)
	assert.Len(t, res.Answer, values)
	assert.NotNil(t, res.IsEdns0())
}

func TestEmbeddedRefusesRecords(t *testing.T) {
	e, addr := startEmbedded(t)

	for _, tt := range []struct {
		name string
		zone string
		rec  libdns.Record
	}{
		{
			name: "not a challenge",
			zone: embeddedZone + ".",
			rec:  libdns.TXT{Name: "laptop", Text: "x"},
		},
		{
			name: "not TXT",
			zone: embeddedZone + ".",
			rec:  libdns.CNAME{Name: "_acme-challenge.laptop", Target: "example.org."},
		},
		{
			name: "another zone",
			zone: "example.org.",
			rec:  libdns.TXT{Name: "_acme-challenge.laptop", Text: "x"},
		},
		{
			name: "above the zone",
			zone: "example.com.",
			rec:  libdns.TXT{Name: "_acme-challenge.headscale", Text: "x"},
		},
		{
			name: "too long for one string",
			zone: embeddedZone + ".",
			rec: libdns.TXT{
				Name: "_acme-challenge.laptop",
				Text: strings.Repeat("x", maxTXTString+1),
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// A record before it is not kept either.
			_, err := e.AppendRecords(t.Context(), tt.zone, []libdns.Record{
				libdns.TXT{Name: "_acme-challenge.laptop", Text: "good"},
				tt.rec,
			})
			require.ErrorIs(t, err, errEmbeddedRecord)
			assert.Empty(t, query(t, "udp", addr, embeddedName, dns.TypeTXT).Answer)
		})
	}

	_, err := new(Embedded).AppendRecords(
		t.Context(),
		embeddedZone+".",
		challengeTXT("_acme-challenge.laptop", "one"),
	)
	require.ErrorIs(t, err, errEmbeddedNotServing)
}

// TestEmbeddedDeletesExactly: Challenges deletes one value at a time, and
// neither an unknown nor an empty value may take the others along.
func TestEmbeddedDeletesExactly(t *testing.T) {
	e, addr := startEmbedded(t)

	const relative = "_acme-challenge.laptop"

	zone := embeddedZone + "."

	_, err := e.AppendRecords(t.Context(), zone, challengeTXT(relative, "one"))
	require.NoError(t, err)

	for _, value := range []string{"", "two"} {
		deleted, err := e.DeleteRecords(t.Context(), zone, challengeTXT(relative, value))
		require.NoError(t, err)
		assert.Empty(t, deleted)
	}

	assert.Equal(
		t,
		[]string{"one"},
		txtValues(t, query(t, "udp", addr, embeddedName, dns.TypeTXT)),
	)
}

// TestEmbeddedWithChallenges publishes through [Challenges], as headscale
// does, which passes names relative to the zone.
func TestEmbeddedWithChallenges(t *testing.T) {
	e, addr := startEmbedded(t)
	c := NewChallenges(e, embeddedZone, nil, 0)

	require.NoError(
		t,
		c.Present(t.Context(), 1, embeddedName, "one"),
	)
	require.NoError(
		t,
		c.Present(t.Context(), 2, "_acme-challenge.desktop.ts.example.com", "two"),
	)

	assert.Equal(
		t,
		[]string{"one"},
		txtValues(t, query(t, "udp", addr, embeddedName, dns.TypeTXT)),
	)

	c.Close(t.Context())
	assert.Empty(t, query(t, "udp", addr, embeddedName, dns.TypeTXT).Answer)
	assert.Empty(t, e.records)
}

func TestEmbeddedCheckNameserver(t *testing.T) {
	for nameserver, inside := range map[string]bool{
		"ns1.example.com":     false,
		"ns.other.net.":       false,
		"nsts.example.com":    false,
		"ts.example.com":      true,
		"TS.Example.com.":     true,
		"ns.ts.example.com":   true,
		"a.ns.ts.example.com": true,
		// Left unread by a check, so not known.
		"file:/run/secrets/nameserver": false,
	} {
		err := (&Embedded{Nameserver: nameserver}).CheckNameserver(embeddedZone)
		if inside {
			require.ErrorIs(t, err, errEmbeddedNameserverInZone, nameserver)
		} else {
			require.NoError(t, err, nameserver)
		}
	}
}

// TestEmbeddedBindFailure: with TCP taken, UDP does not stay bound.
func TestEmbeddedBindFailure(t *testing.T) {
	tstest.ResourceCheck(t)

	taken, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	defer taken.Close()

	e := &Embedded{ListenAddr: taken.Addr().String(), Nameserver: "ns1.example.com"}

	_, _, err = e.Start(t.Context(), embeddedZone)
	require.Error(t, err)

	udp, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", e.ListenAddr)
	require.NoError(t, err, "UDP is still bound")
	require.NoError(t, udp.Close())
}
