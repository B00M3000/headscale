package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/libdns/libdns"
	"github.com/miekg/dns"
	"github.com/rs/zerolog/log"
	"tailscale.com/util/dnsname"
)

const (
	// defaultEmbeddedAddr is where resolvers look for a nameserver.
	defaultEmbeddedAddr = ":53"
	// embeddedZoneTTL is the TTL, in seconds, of the zone's SOA and NS.
	embeddedZoneTTL = 300
	// embeddedNegativeTTL is how long, in seconds, a resolver may remember
	// that a name has no record. Short, as the next challenge may add one.
	embeddedNegativeTTL = 60
	// embeddedUDPSize is the largest UDP answer, small enough never to be
	// fragmented; a longer one is truncated and asked for again over TCP.
	embeddedUDPSize = 1232
	// maxTXTString is the longest string a TXT record holds.
	maxTXTString = 255

	challengePrefix = "_acme-challenge."
)

var (
	errEmbeddedListenAddr = errors.New(
		"listen_addr must be host:port with a numeric port",
	)
	errEmbeddedNameserver = errors.New(
		"nameserver must be the public DNS name of this server, such as ns1.example.com",
	)
	errEmbeddedNameserverInZone = errors.New(
		"nameserver is dns.base_domain or a name below it, which nothing outside the tailnet can resolve",
	)
	errEmbeddedNotServing = errors.New("embedded DNS server is not running")
	errEmbeddedRecord     = errors.New(
		"embedded DNS server only holds ACME challenge TXT records below dns.base_domain",
	)
)

// Embedded is the provider that needs no DNS host: headscale is the
// authoritative nameserver of dns.base_domain and serves the records from
// memory. It answers only the zone's SOA and NS, and TXT for the challenges
// it was given; node addresses stay inside the tailnet. [Challenges] bounds
// how many records there are.
//
// Building one binds nothing, as checking a configuration builds one too;
// [Embedded.Start] does.
type Embedded struct {
	// ListenAddr is the UDP and TCP address to serve on.
	ListenAddr string `json:"listen_addr"`
	// Nameserver is this server's public name, the one the parent zone
	// delegates to.
	Nameserver string `json:"nameserver"`

	mu sync.RWMutex
	// zone is the served zone, "" unless started.
	zone string
	// records holds the TXT values of each name, both canonical.
	records map[string][]string
}

// Addr is the address the server listens on.
func (e *Embedded) Addr() string { return cmp.Or(e.ListenAddr, defaultEmbeddedAddr) }

// validate reports at startup what would only show at the first
// certificate. A setting left unread is checked once it is read. No error
// quotes a setting, which may be the contents of the wrong file.
func (e *Embedded) validate(unread map[string]bool) error {
	if !unread[e.ListenAddr] {
		_, port, _ := net.SplitHostPort(e.Addr())

		// Port 0 would be a different one for UDP and TCP.
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return errEmbeddedListenAddr
		}
	}

	if !unread[e.Nameserver] {
		_, err := netip.ParseAddr(e.Nameserver)
		if err == nil ||
			dnsname.ValidHostname(strings.TrimSuffix(e.Nameserver, ".")) != nil {
			return errEmbeddedNameserver
		}
	}

	return nil
}

// CheckNameserver reports a nameserver inside zone. This server answers
// for zone but has no addresses in it, so a resolver that asks it for the
// nameserver's address, as strict ones do, would be told there is none.
func (e *Embedded) CheckNameserver(zone string) error {
	if dns.IsSubDomain(dns.CanonicalName(zone), dns.CanonicalName(e.Nameserver)) {
		return errEmbeddedNameserverInZone
	}

	return nil
}

// Start serves zone on UDP and TCP. Its error is one of binding them. failed
// gets the error of a listener that stops by itself. stop ends both and
// waits for the queries being answered, until its context ends.
func (e *Embedded) Start(
	ctx context.Context,
	zone string,
) (failed <-chan error, stop func(context.Context), err error) {
	var lc net.ListenConfig

	udp, err := lc.ListenPacket(ctx, "udp", e.Addr())
	if err != nil {
		return nil, nil, err
	}

	tcp, err := lc.Listen(ctx, "tcp", e.Addr())
	if err != nil {
		_ = udp.Close()

		return nil, nil, err
	}

	e.mu.Lock()
	e.zone = dns.CanonicalName(zone)
	e.records = make(map[string][]string)
	e.mu.Unlock()

	servers := []*dns.Server{{PacketConn: udp}, {Listener: tcp}}
	errs := make(chan error, len(servers))

	var running, started sync.WaitGroup

	for _, srv := range servers {
		srv.Handler = dns.HandlerFunc(e.serveDNS)

		started.Add(1)

		srv.NotifyStartedFunc = started.Done

		running.Go(func() {
			// Nil once shut down.
			err := srv.ActivateAndServe()
			if err != nil {
				errs <- err
			}
		})
	}

	// A server refuses to shut down before it has started, then starts.
	started.Wait()

	log.Info().
		Stringer("addr", udp.LocalAddr()).
		Str("zone", zone).
		Msg("serving ACME challenges with the embedded DNS server")

	return errs, func(ctx context.Context) {
		for _, srv := range servers {
			err := srv.ShutdownContext(ctx)
			if err != nil {
				log.Warn().Err(err).Msg("stopping the embedded DNS server")
			}
		}

		running.Wait()

		e.mu.Lock()
		defer e.mu.Unlock()

		e.zone, e.records = "", nil
	}, nil
}

// AppendRecords serves recs next to the values already there.
func (e *Embedded) AppendRecords(
	_ context.Context,
	zone string,
	recs []libdns.Record,
) ([]libdns.Record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.zone == "" {
		return nil, errEmbeddedNotServing
	}

	// All or none, so that a refused call leaves nothing behind.
	for _, rec := range recs {
		rr, name := rec.RR(), recordName(rec, zone)
		if rr.Type != "TXT" || len(rr.Data) > maxTXTString ||
			!strings.HasPrefix(name, challengePrefix) || !dns.IsSubDomain(e.zone, name) {
			return nil, fmt.Errorf("%w: %s %s", errEmbeddedRecord, rr.Type, name)
		}
	}

	for _, rec := range recs {
		name, value := recordName(rec, zone), rec.RR().Data
		if !slices.Contains(e.records[name], value) {
			e.records[name] = append(e.records[name], value)
		}
	}

	return recs, nil
}

// DeleteRecords stops serving exactly recs; other values on their names
// stay.
func (e *Embedded) DeleteRecords(
	_ context.Context,
	zone string,
	recs []libdns.Record,
) ([]libdns.Record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.zone == "" {
		return nil, errEmbeddedNotServing
	}

	var deleted []libdns.Record

	for _, rec := range recs {
		name := recordName(rec, zone)

		i := slices.Index(e.records[name], rec.RR().Data)
		if i < 0 {
			continue
		}

		deleted = append(deleted, rec)

		e.records[name] = slices.Delete(e.records[name], i, i+1)
		if len(e.records[name]) == 0 {
			delete(e.records, name)
		}
	}

	return deleted, nil
}

// recordName is the canonical full name of rec, whose own is relative to
// zone.
func recordName(rec libdns.Record, zone string) string {
	return dns.CanonicalName(libdns.AbsoluteName(rec.RR().Name, zone))
}

// serveDNS answers one query. An in-zone name without the record asked for
// gets an empty answer, never "no such name", which would also deny the
// names below it.
func (e *Embedded) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)

	e.mu.RLock()
	defer e.mu.RUnlock()

	switch {
	case r.Opcode != dns.OpcodeQuery:
		m.SetRcode(r, dns.RcodeNotImplemented)
	case len(r.Question) != 1:
		m.SetRcode(r, dns.RcodeFormatError)
	case r.Question[0].Qclass != dns.ClassINET ||
		!dns.IsSubDomain(e.zone, dns.CanonicalName(r.Question[0].Name)):
		m.SetRcode(r, dns.RcodeRefused)
	default:
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = e.answer(r.Question[0])

		if len(m.Answer) == 0 {
			m.Ns = []dns.RR{e.soa(e.zone, embeddedNegativeTTL)}
		}
	}

	size := dns.MinMsgSize

	if opt := r.IsEdns0(); opt != nil {
		m.SetEdns0(embeddedUDPSize, false)

		size = min(max(size, int(opt.UDPSize())), embeddedUDPSize)
	}

	if _, ok := w.RemoteAddr().(*net.UDPAddr); !ok {
		size = dns.MaxMsgSize
	}

	m.Truncate(size)

	err := w.WriteMsg(m)
	if err != nil {
		log.Debug().Err(err).Msg("answering a DNS query")
	}
}

// answer returns the records for q; e.mu must be held. They carry q's name
// as asked, since resolvers may vary its case to detect forged answers.
func (e *Embedded) answer(q dns.Question) []dns.RR {
	name := dns.CanonicalName(q.Name)

	switch {
	case q.Qtype == dns.TypeSOA && name == e.zone:
		return []dns.RR{e.soa(q.Name, embeddedZoneTTL)}
	case q.Qtype == dns.TypeNS && name == e.zone:
		return []dns.RR{&dns.NS{
			Hdr: rrHeader(q.Name, dns.TypeNS, embeddedZoneTTL),
			Ns:  dns.CanonicalName(e.Nameserver),
		}}
	case q.Qtype == dns.TypeTXT:
		values := e.records[name]
		rrs := make([]dns.RR, 0, len(values))

		for _, v := range values {
			rrs = append(rrs, &dns.TXT{
				Hdr: rrHeader(q.Name, dns.TypeTXT, uint32(ChallengeTTL.Seconds())),
				Txt: []string{v},
			})
		}

		return rrs
	}

	return nil
}

func (e *Embedded) soa(name string, ttl uint32) dns.RR {
	return &dns.SOA{
		Hdr:  rrHeader(name, dns.TypeSOA, ttl),
		Ns:   dns.CanonicalName(e.Nameserver),
		Mbox: "hostmaster." + e.zone,
		// The rest is for secondary servers, which cannot exist: there are
		// no zone transfers.
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  embeddedNegativeTTL,
	}
}

func rrHeader(name string, rrtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: ttl}
}
