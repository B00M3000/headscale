package config

import (
	"net/netip"
	"net/url"

	"github.com/juanfont/headscale/hscontrol/types"
)

// plainHTTPWarnings warns of a server that hosts of Services may not reach when
// they need a certificate. A client that connected a short while ago connects
// again over HTTPS on port 443, whatever port server_url has, unless the host is
// private. The rule for that is the client's: NewClient in Tailscale's
// control/ts2021.
func plainHTTPWarnings(c *types.Config) []string {
	if !c.Services.Enabled || !c.DNSConfig.Certificates.Enabled {
		return nil
	}

	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Scheme != "http" {
		return nil
	}

	host := u.Hostname()
	addr, _ := netip.ParseAddr(host)

	if host == "localhost" || addr.IsLoopback() || addr.IsPrivate() {
		return nil
	}

	return []string{
		"Warning: services and dns.certificates are enabled, but server_url is plain HTTP on a public hostname: Tailscale clients also connect over HTTPS on port 443 there, so nodes may fail to get certificates; use an https:// server_url",
	}
}
