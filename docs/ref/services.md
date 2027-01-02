# Tailscale Services

A [Tailscale Service](https://tailscale.com/docs/features/tailscale-services) is a name and a pair of addresses for an
application, such as `grafana.example.com`, that do not depend on the node it runs on. A tagged node hosts the Service
with `tailscale serve --service`, and every node the policy allows reaches it over the tailnet.

!!! warning "This is not finished"

    A Service works over HTTP and over plain TCP, from one host at a time. Still missing:

    - **Creating a Service:** there is no command and no API to create or delete a Service, or to approve a host by hand.
      Until there is, Services are of use only for development.
    - **HTTPS:** a host gets no certificate for the name of a Service, so `tailscale serve --service=svc:grafana 3000`,
      which serves HTTPS, does not work. Use `--http` or `--tcp`.
    - **Failover:** another host takes over when the one that serves may no longer do so or stops offering the Service,
      but not when it goes offline.
    - **UDP and `tailscale serve --tun`** are not supported.

## Requirements

- [`services.enabled`](configuration-options.md#services.enabled) is `true`.
- [MagicDNS](dns.md) is on. Without `dns.base_domain` a Service is reached by its addresses only.
- The host has a [tag](tags.md). Headscale accepts no untagged node as host.
- The nodes that use the Service need no setup, and not `--accept-routes`. According to Tailscale, Linux clients older
  than 1.94 do need it.

## Set up a Service

1. Allow a tag to host the Service, and somebody to use it. The last rule opens the two ports of the Service and nothing
   else on its host:

    ```json title="policy.json"
    {
      "tagOwners": {
        "tag:monitoring": ["alice@"]
      },
      "autoApprovers": {
        "services": {
          "svc:grafana": ["tag:monitoring"]
        }
      },
      "grants": [
        {
          "src": ["autogroup:member"],
          "dst": ["svc:grafana"],
          "ip": ["tcp:80", "tcp:5432"]
        }
      ]
    }
    ```

    See [Tailscale Services in the policy](policy.md#tailscale-services) for what else is possible.

1. Create the Service `svc:grafana` on Headscale. See the warning above: there is no command for it yet.

1. On the tagged node, offer the application over HTTP, over TCP, or both:

    ```console
    $ sudo tailscale serve --service=svc:grafana --http=80 127.0.0.1:3000
    $ sudo tailscale serve --service=svc:grafana --tcp=5432 127.0.0.1:5432
    ```

1. Open it from another node, by the short or the full name:

    ```console
    $ curl http://grafana/
    $ curl http://grafana.example.com/
    ```

The order of the steps does not matter. Each change reaches the nodes it concerns while they stay connected.

## Which node serves

A node may serve a Service while it offers it, is approved to host it, has a tag, is not expired and, with [device
approval](registration.md#device-approval), is approved as a device. Of several such nodes exactly one serves:

- The one that serves keeps the Service for as long as it may serve it.
- Otherwise a node that does not drain the Service comes before one that does, and then the node that joined first.

What nodes with access see:

| The host                                              | Name     | Connections                             |
| ----------------------------------------------------- | -------- | --------------------------------------- |
| serves                                                | resolves | work                                    |
| drains the Service, `tailscale serve drain`           | resolves | work, until the node clears the Service |
| is offline                                            | resolves | time out, until the node is back        |
| stops offering it or may not host it, another one may | resolves | new ones go to the other                |
| stops offering it or may not host it, no other may    | is gone  | fail                                    |

Headscale keeps what nodes offer in memory only. After it restarts, a Service is gone until a host has connected and
answered, which usually takes a few seconds. Programs that use `tsnet` stop offering their Services when they start, and
the same happens with each start of such a program.

## Who learns what

- A node learns the name, the addresses and the ports of a Service only if it hosts the Service or a rule gives it
  access, whichever port the rule has. All other nodes, also nodes that could host the Service and subnet routers that
  cover its addresses, are told nothing.
- A node with access to a Service gets the node that hosts it as a peer. It sees what it sees of every peer, such as the
  name, the tags and the addresses of that node, but cannot connect to it unless another rule allows that.
- Hosting a Service gives a node no access. The addresses of a Service are never a source: a rule with a source such as
  `100.64.0.0/24` does not include the Services in that range.
- A subnet router that is approved for the range of the nodes, or for the addresses of the Service, does not get the
  traffic of a Service that somebody hosts.

## Good to know

- **Names:** a Service whose name belongs to a node or to an [extra DNS record](dns.md#setting-extra-dns-records) is not
  served, and the log says so. It works again once the name is free.
- **IPv4:** a node with the [node attribute](policy.md#node-attributes) `disable-ipv4` gets the IPv6 address of a Service
  only. So does everybody, if its host has the attribute.
- **App capabilities:** an application behind the Service asks for them with the name of the Service, such as
  `WhoIsForService` of `tailscale.com/client/local`. The header `Tailscale-App-Capabilities`, which `tailscale serve` can
  add, has only what was granted on the host itself.
- **Ports:** the ports a Service is created with are shown to nodes. What a node can reach follows from the policy and
  from what the host serves.
