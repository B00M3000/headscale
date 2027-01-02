# Tailscale Services

A [Tailscale Service](https://tailscale.com/docs/features/tailscale-services) is a name and a pair of addresses for an
application, such as `grafana.example.com`, that do not depend on the node it runs on. A tagged node hosts the Service
with `tailscale serve --service`, and every node the policy allows reaches it over the tailnet.

!!! warning "This is not finished"

    A Service works over HTTP and over plain TCP, from one host at a time. Still missing:

    - **HTTPS:** a host gets no certificate for the name of a Service, so `tailscale serve --service=svc:grafana 3000`,
      which serves HTTPS, does not work. Use `--http` or `--tcp`.
    - **Failover:** another host takes over when the one that serves may no longer do so or stops offering the Service,
      but not when it goes offline.
    - **UDP and `tailscale serve --tun`** are not supported.

## Requirements

- [`services.enabled`](configuration-options.md#services.enabled) is `true`. Restart Headscale after you set it.
- [MagicDNS](dns.md) is on. Without `dns.base_domain` a Service is reached by its addresses only.
- The host has a [tag](tags.md). Headscale accepts no untagged node as host.
- The nodes that use the Service need no setup, and not `--accept-routes`. According to Tailscale, Linux clients older
  than 1.94 do need it.

## Set up a Service

1. Create the Service. It gets its name and its addresses, which never change:

    ```console
    $ headscale services create grafana --ports tcp:80,tcp:5432
    Service svc:grafana created: 100.64.0.7, fd7a:115c:a1e0::7.
    ```

    `--ports` tells people and tools what the Service has. It opens and closes nothing.

1. Say in the policy who may use it. This rule opens the two ports of the Service and nothing else on its host. The tag is
   for the node that will host it:

    ```json title="policy.json"
    {
      "tagOwners": {
        "tag:monitoring": ["alice@"]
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

1. Give the node that runs the application the tag, if it has none. Here it is called `box`:

    ```console
    $ headscale nodes tags set box tag:monitoring
    ```

1. On that node, offer the application over HTTP, over TCP, or both:

    ```console
    $ sudo tailscale serve --service=svc:grafana --http=80 127.0.0.1:3000
    $ sudo tailscale serve --service=svc:grafana --tcp=5432 127.0.0.1:5432
    ```

1. Approve the node as a host. The command says so if the node lacks something, such as a tag:

    ```console
    $ headscale services approve grafana box
    Node 3 (box) approved for Service svc:grafana. It serves it now.
    ```

    To approve every node with the tag without this command, name the tag in the policy:

    ```json title="policy.json"
    {
      "autoApprovers": {
        "services": {
          "svc:grafana": ["tag:monitoring"]
        }
      }
    }
    ```

1. Open it from another node, by the short or the full name:

    ```console
    $ curl http://grafana/
    $ curl http://grafana.example.com/
    ```

A node may offer the Service before you create it, and you may approve a node before it offers the Service. Each change
reaches the nodes it concerns while they stay connected.

## Manage Services

| To                                                | Run                                                      |
| ------------------------------------------------- | -------------------------------------------------------- |
| list the Services                                 | `headscale services list`                                |
| list what nodes offer and nobody created          | `headscale services list --undefined`                    |
| see the hosts of one, and what each of them lacks | `headscale services get grafana`                         |
| change the ports that are shown                   | `headscale services set grafana --ports tcp:80,tcp:3000` |
| stop a node from hosting it                       | `headscale services withdraw grafana box`                |
| delete it, with its name, addresses and approvals | `headscale services delete grafana`                      |

- A node that waits for your approval is among the hosts as `not-approved`.
- `withdraw` also ends an approval by `autoApprovers`. The policy does not approve the node again until it stops offering
  the Service and offers it anew. `headscale services approve` does at any time.
- An approval you gave stays until you withdraw it, also while the node does not offer the Service. An automatic one ends
  when the node stops offering it.
- A Service cannot be renamed. Create another one and delete the first.

See the [command reference](cli.md#headscale-services-list) for every option. Programs can do the same through the
[API](api.md#manage-services).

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
  `100.64.0.0/24` does not include the Services in that range. The packet filter of every node that such a rule concerns
  leaves their addresses out, so these nodes can see that an address in the range is taken, but never the name of what has
  it.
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
- **Ports:** the ports you give a Service are shown to nodes. What a node can reach follows from the policy and
  from what the host serves.
