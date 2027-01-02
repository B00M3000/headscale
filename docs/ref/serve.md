# Tailscale Serve and HTTPS certificates

[Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) lets a node expose a local service, such as a
reverse proxy, a file server or static text, to the rest of the tailnet. The serve configuration lives on the node, not
on Headscale.

| Command                                       | Needs from Headscale                                                          |
| --------------------------------------------- | ----------------------------------------------------------------------------- |
| `tailscale serve --http=<port>`               | [MagicDNS](dns.md)                                                            |
| `tailscale serve --https=<port>` (or neither) | MagicDNS and node certificates, see below                                     |
| `tailscale cert`                              | MagicDNS and node certificates, see below                                     |
| `tailscale serve --service=svc:<name>`        | The same for each, and a [Tailscale Service](services.md)                     |
| `tailscale funnel`                            | Not supported, see [#1040](https://github.com/juanfont/headscale/issues/1040) |

## How a node gets its certificate

A node requests the certificate for its MagicDNS name (`<node>.<base_domain>`) from [Let's
Encrypt](https://letsencrypt.org/) itself. Nodes are not reachable from the internet, so only the DNS-01 challenge
works, which looks up a public DNS record:

1. Headscale tells the node which name it may request a certificate for.
1. The node starts the request and sends the challenge value to Headscale.
1. Headscale publishes the value as a TXT record at `_acme-challenge.<node>.<base_domain>`, through the configured [DNS
   provider](dns.md#dns-01-challenge-provider).
1. Let's Encrypt looks the record up and issues the certificate. Headscale removes the record later.

A node can only publish the challenge of its own name, and of the [Tailscale Services](services.md#https) it is approved
to host. The private keys stay on the node.

## Set up node certificates

`dns.base_domain` must be a public domain you control, and it needs one of these:

- A DNS host with an API: configure its [provider](dns.md#dns-01-challenge-provider) and Headscale writes the records
  there.
- No DNS host for the domain: delegate it to Headscale and use the [embedded DNS server](dns.md#embedded-dns-server).

For example, with the embedded DNS server:

```yaml title="config.yaml"
dns:
  magic_dns: true
  base_domain: ts.example.com
  certificates:
    enabled: true
  challenge:
    provider:
      name: embedded
      nameserver: ns1.example.com
```

## Use it

```console
# Get a certificate for the MagicDNS name of this node
$ sudo tailscale cert laptop.ts.example.com

# Serve a local service over HTTPS
$ sudo tailscale serve --bg 8080

# Serve over plain HTTP, without a certificate
$ sudo tailscale serve --bg --http=80 8080
```
