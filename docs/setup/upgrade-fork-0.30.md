# Upgrade this fork from 0.29 to 0.30

This page is for a server that runs this fork of Headscale, and for the people and agents that maintain its
`config.yaml`. The fork is Headscale with one addition: the [embedded DNS server](../ref/dns.md#embedded-dns-server),
which answers the challenges of [node certificates](../ref/serve.md) without a DNS host.

!!! warning "Before you start"

    - 0.30 is a pre-release. Its images never move the `latest` tag, so set the version yourself.
    - It upgrades only from 0.29.x, and changes the database in a way that cannot be reversed. Only a backup brings 0.29
      back.
    - The database is changed even when the first start fails later, for example because port 53 is in use.
    - Every Tailscale client must be v1.86.0 or newer.

## Change config.yaml

An unknown or removed key stops Headscale. Change the file before you start 0.30, not after.

### Certificates

`dns.https_certs` is replaced by `dns.certificates` and `dns.challenge.provider`:

=== "0.30"

    ```yaml title="config.yaml"
    dns:
      magic_dns: true
      base_domain: ts.example.com
      certificates:
        enabled: true
      challenge:
        provider:
          name: embedded
          listen_addr: ":53"
          nameserver: ns1.example.com
    ```

=== "0.29"

    ```yaml title="config.yaml"
    dns:
      magic_dns: true
      base_domain: ts.example.com
      https_certs:
        enabled: true
        listen_addr: ":53"
        nameserver: ""
    ```

| 0.29                          | 0.30                                 | Note                                               |
| ----------------------------- | ------------------------------------ | -------------------------------------------------- |
| `dns.https_certs.enabled`     | `dns.certificates.enabled`           | Also set `dns.challenge.provider.name: embedded`   |
| `dns.https_certs.listen_addr` | `dns.challenge.provider.listen_addr` | The default is still `:53`                         |
| `dns.https_certs.nameserver`  | `dns.challenge.provider.nameserver`  | Now required, and must be outside of `base_domain` |

- Remove the whole `https_certs` block, also when it has `enabled: false`.
- With `dns.challenge.provider` but without `dns.certificates.enabled: true`, Headscale starts and logs a warning, and
  nodes get no certificates.
- If certificates were off in 0.29, remove `https_certs` and add nothing.

### The nameserver

In 0.29 an empty `nameserver` meant `ns.` below `base_domain`. 0.30 rejects a name in there, as strict resolvers could
not look it up. If yours was empty or below `base_domain`:

1. Pick a name in the parent zone. For the `base_domain` `ts.example.com`, that is a name such as `ns1.example.com`.

1. At the DNS host of the parent zone, add the public address of the Headscale server, and delegate `base_domain` to it:

    ```text
    ns1.example.com.  A   203.0.113.10
    ts.example.com.   NS  ns1.example.com.
    ```

1. Set `nameserver` to that name.

This also works with 0.29, so the DNS records and `dns.https_certs.nameserver` can change before the upgrade.

### Other keys

These were in the example configuration of 0.29 or are common. The [configuration
options](../ref/configuration-options.md#removed-keys) list all removed keys.

| 0.29                                                 | 0.30                                                       |
| ---------------------------------------------------- | ---------------------------------------------------------- |
| `grpc_listen_addr`, `grpc_allow_insecure`            | Remove, gRPC is gone                                       |
| `disable_check_updates`                              | `check_updates`, with the opposite value                   |
| `ephemeral_node_inactivity_timeout`                  | `node.ephemeral.inactivity_timeout`                        |
| `database.gorm.prepare_stmt`                         | Remove                                                     |
| `derp.auto_update_enabled`, `derp.update_frequency`  | `derp.refresh_interval`, where `0` turns it off            |
| `derp.server.automatically_add_embedded_derp_region` | `derp.server.add_region_to_map`                            |
| `tls_cert_path`, `tls_key_path`                      | `tls.cert_path`, `tls.key_path`                            |
| `tls_letsencrypt_hostname`                           | `tls.acme.hostname`                                        |
| `tls_letsencrypt_challenge_type`                     | `tls.acme.challenge_type`, not `DNS-01` with this provider |
| `tls_letsencrypt_listen`                             | `tls.acme.http_listen_addr`                                |
| `tls_letsencrypt_cache_dir`                          | `tls.acme.cache_dir`                                       |
| `acme_url`, `acme_email`                             | `tls.acme.url`, `tls.acme.email`                           |
| `oidc.allowed_users`                                 | `oidc.allowed_emails`                                      |
| `oidc.client_secret_path`                            | `oidc.client_secret: "file:<path>"`                        |
| `oidc.only_start_if_oidc_is_available`               | `oidc.require_provider_at_startup`                         |
| `oidc.email_verified_required`                       | `oidc.require_verified_email`                              |

Values are strict too: booleans are `true` or `false` and not `yes` or `on`, a duration has a unit, and
`unix_socket_permission` is a quoted string such as `"0770"`.

An option that is not in the file may have a new default. Read the "New and changed configuration defaults" section of
the [changelog](https://github.com/B00M3000/headscale/blob/main/CHANGELOG.md) for them.

### Environment variables

Variables of removed keys are only a warning, so with them certificates turn off silently. Set the new ones:

| 0.29                                    | 0.30                                               |
| --------------------------------------- | -------------------------------------------------- |
| `HEADSCALE_DNS_HTTPS_CERTS_ENABLED`     | `HEADSCALE_DNS_CERTIFICATES_ENABLED`               |
|                                         | `HEADSCALE_DNS_CHALLENGE_PROVIDER_NAME` `embedded` |
| `HEADSCALE_DNS_HTTPS_CERTS_LISTEN_ADDR` | `HEADSCALE_DNS_CHALLENGE_PROVIDER_LISTEN_ADDR`     |
| `HEADSCALE_DNS_HTTPS_CERTS_NAMESERVER`  | `HEADSCALE_DNS_CHALLENGE_PROVIDER_NAMESERVER`      |

## Upgrade the container

The steps use the directories of the [container guide](install/container.md): `config` and `lib` below the current one.
Releases of the fork are at `ghcr.io/b00m3000/headscale`, with tags such as `v0.30.0-beta.1-fork.1`. Check that the tag
exists first.

1. Write the 0.30 configuration to a new file, `config/config-0.30.yaml`, and check it. The check needs no server,
   does not open the database and changes nothing. If the server gets `HEADSCALE_*` variables, pass them here too:

    ```shell
    docker run --rm \
      --volume "$(pwd)/config:/etc/headscale:ro" \
      --volume "$(pwd)/lib:/var/lib/headscale:ro" \
      ghcr.io/b00m3000/headscale:<VERSION> \
      check all /etc/headscale/config-0.30.yaml
    ```

    Fix every error and read every warning before you continue.

1. Stop Headscale, then [back up](upgrade.md#backup) the whole directory. A copy of only `db.sqlite` can miss recent
   data, which may still be in `db.sqlite-wal`.

1. Replace `config/config.yaml` with the new file, and set the image to the new version.

1. Change a healthcheck that runs the old health command to `["CMD", "headscale", "debug", "health"]`.

1. Start Headscale and read its log. Then check the server, the DNS delegation from outside of the tailnet, and a
   certificate on a node:

    ```shell
    docker exec headscale headscale nodes list
    dig +short NS ts.example.com @9.9.9.9
    sudo tailscale cert laptop.ts.example.com
    ```

To go back, stop Headscale, restore the whole backup, and start the 0.29 image. 0.29 cannot use a database that 0.30 has
opened.

## Headplane

No release of [Headplane](https://github.com/tale/headplane) supports Headscale 0.30 yet, as of December 2026. The calls
to `/api/v1` that it makes work, but Headplane itself is not tested with 0.30. If you use it anyway:

- Do not let it change the list of allowed OIDC users. It writes `oidc.allowed_users`, which stops Headscale 0.30 from
  starting.
- It may show the version of Headscale or of nodes as unknown.
- Headscale limits API requests by address. Behind a reverse proxy, set `trusted_proxies`.
