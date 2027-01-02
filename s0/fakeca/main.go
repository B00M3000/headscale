// Command fakeca is a throwaway ACME authority for s0/lab.sh. It issues a
// certificate only for a name whose TXT record it can read from -dns.
//
// S0 PROTOTYPE of Tailscale Services. Scratch code: never merge.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/miekg/dns"
	"tailscale.com/tstest/acmetest"
)

func main() {
	listen := flag.String("listen", "", "host:port to serve ACME on")
	dnsAddr := flag.String("dns", "", "host:port of the DNS server with the records")
	root := flag.String("root", "", "file to write the root certificate to")

	flag.Parse()

	ca := acmetest.New("http://" + *listen)
	ca.Validate = func(identifier, challengeType string) error {
		name := "_acme-challenge." + identifier + "."

		res, err := dns.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeTXT), *dnsAddr)
		if err != nil {
			return err
		}

		if len(res.Answer) == 0 {
			return errors.New("no TXT record at " + name)
		}

		fmt.Printf("%s validated, read %v\n", challengeType, res.Answer[0])

		return nil
	}

	err := os.WriteFile(*root, ca.RootPEM(), 0o600)
	if err != nil {
		log.Fatal(err)
	}

	log.Fatal(http.ListenAndServe(*listen, ca)) //nolint:gosec
}
