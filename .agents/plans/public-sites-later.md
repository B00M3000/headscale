# Saved for later: public sites

**Parked on 2026-12-31. Do not build any of this until the owner asks for it.** Nothing in
the active plan depends on it. It would need Headplane steps H1 to H4 and H6 first.

Two options were studied. The owner preferred the first, then put both on hold.

## Option A: `cloudflared` connectors (the owner's idea)

The owner hosts a connector. The public end is always Cloudflare's network. Headscale
needs no code changes.

How a request travels: visitor, Cloudflare (which decrypts it), a tunnel the connector
opened from the inside, the connector, then the app over the tailnet. The connector is an
ordinary tagged machine, so the Headscale policy limits what it can reach.

- **P1. Connector setup.** A Docker Compose file with the official Tailscale and
  `cloudflared` images sharing one network, joined as `tag:public-connector`. Untested.
  Done when a test site opens from outside and the connector can reach nothing else on the
  tailnet.
- **P2. Link Headplane to Cloudflare.** An API token with "Cloudflare Tunnel: Edit" on the
  account and "DNS: Edit" on one zone. Read it from a file on the server and never send it
  to the browser.
- **P3. Publish a site.** Pick a machine, a port and a name, and confirm that it becomes
  public. Headplane then writes the tunnel route and the DNS record.
  - Show the exact policy rule the connector needs. Mark the site live only after a real
    request works.
  - Cloudflare's API replaces a tunnel's whole site list on every save. Read it again
    first, and keep entries Headplane did not create.
  - Allow it only for roles that hold `write_network`.
- **P4. Status and diagram.** Combine Cloudflare's tunnel status (healthy, degraded, down,
  inactive) with whether Headscale sees the machine online. Healthy needs both.
- **P5. Optional login page** with Cloudflare Access.

**Security:** whoever steals the Cloudflare token can point public names at anything the
connector can reach. Refuse to publish while the policy allows everything, and give the
connector its own Docker network.

**What it costs**

- Cloudflare can read the public traffic.
- The domain's DNS must be at Cloudflare. Its free certificates cover `app.example.com`
  but no deeper names. Nothing under the delegated tailnet domain (`ts.example.com`) can be
  public this way.
- Plain visitors get web sites only. SSH and other TCP need `cloudflared` on the visitor's
  side.
- Uploads over 100 MB are refused on the Free and Pro plans. Cloudflare's terms restrict
  video and large files below Enterprise.
- `tailscale funnel` still does not work.
- Headscale itself must stay off Cloudflare's proxy and tunnels. See
  `docs/ref/integration/reverse-proxy.md`.

Documentation read on 2026-12-31:
[tunnels through the API](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/),
[protocols](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/),
[replicas](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-availability/),
[certificate coverage](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/),
[upload limit](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/4xx-client-error/error-413/),
[video](https://developers.cloudflare.com/fundamentals/reference/policies-compliances/delivering-videos-with-cloudflare/).

**Questions to ask first:** can the domain's DNS be at Cloudflare, and is it acceptable that
Cloudflare can read traffic to the public sites?

## Option B: Tailscale-style Funnel

Upstream has an open pull request, 3712 (read at commit `f462bdca5`, no reviews yet). It
adds a `funnel` config section, a policy grant for the relay, and a relay program,
`funneld`. Only the owner's machine can read the traffic, but someone has to host a public
relay.

- **It applies cleanly** on `ecb3f7a0b` except for `docs/about/features.md` and
  `mkdocs.yml`. It was not compiled. It merges most easily before the Services policy step
  (S3), because both change `hscontrol/policy/v2`, but **do not hold S3 for it**.
- **Public DNS is missing.** The embedded DNS server answers only SOA, NS and TXT (`answer`
  in `hscontrol/dns/embedded.go`). Funnel names need A and AAAA answers with the relay's
  address, only for machines that the policy allows and that have Funnel turned on.
- **The relay needs hardening before it is public:** retry a failed accept, reject names
  outside the tailnet's domain before any status lookup, and add connection limits and an
  idle timeout.
- **Contain the relay.** Under an allow-everything policy it can reach every machine.
  `IsJailed` on the relay's peer entry might limit it to Funnel traffic. That is
  unproven: test it with a real client.
- **It can share port 443 with Headscale** behind a proxy that routes by SNI, but a
  separate server keeps a flood of public traffic away from Headscale.
- **The Tailscale client refuses Funnel on a Service.** To make a Service public, run
  Funnel on one machine and point it at the same app.

If upstream merges it, it arrives with a normal update, and both options can exist side by
side.
