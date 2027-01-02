# Fork roadmap: start here

This is the shared plan for two forks that are built together:

- **Headscale:** `B00M3000/headscale`, upstream `juanfont/headscale` (this repository)
- **Headplane:** `B00M3000/headplane`, upstream `tale/headplane`

Last updated 2027-01-02. In Headplane, H1 to H4 are built and merged. In Headscale, S0 was a
throwaway prototype (below) and S1 to S6 are built: **a Service works over HTTPS, HTTP and TCP,
from one host, and an admin manages it with `headscale services` or the API**. Failover needs S7.
Beyond what S0 to S6 tested, the Headscale plan comes from reading source and documentation:
treat such a claim as "read in the source", and test it before you rely on it.

## The goal

1. A connectors dashboard in Headplane, with diagrams, modelled on the layout of
   Cloudflare's connectors pages.
2. Tailscale Services (`tailscale serve --service=svc:web`) in Headscale, managed from
   Headplane.
3. Later, and only when the owner asks: public sites.

## Files

- [services.md](services.md): Services in Headscale, how to move a tailnet to another
  domain, and what to do when upstream ships its own version.
- [public-sites-later.md](public-sites-later.md): parked. Do not build it.
- `.agents/plans/connectors.md` in the Headplane fork: the dashboard, steps H1 to H6.

## Decisions the owner has made

- Keep the embedded DNS server that answers certificate challenges.
- If upstream ships its own Services, either run both or switch the backend to upstream's
  without users noticing.
- S1 to S8 are approved (2027-01-02), one step at a time.
- The tailnet already uses a domain the owner owns, and HTTPS works there. So there is no
  domain move to wait for. Do not write the domain down here.
- Public sites (Funnel, or `cloudflared` connectors) are out of the plan for now.

## Status

Tick a step in the pull request that finishes it, and note what you learned beside it. S0 is
the exception: its branch is never merged, so record its results in a small pull request that
changes only these notes.

Headplane, usable on its own:

- [x] H1. Mark the repository as a fork, turn off upstream-only workflows
- [x] H2. Support Headscale 0.30
- [x] H3. Connectors list and detail pages
- [x] H4. Routes map (first version the owner can use)
- [ ] H5. Whole-tailnet map
- [ ] H6. "Add connector" wizard

Headscale:

- [x] S0. Throwaway prototype. All four checks passed, see "Result of S0" below.
- [x] S1. Ask machines for their service list. Setting: `services.enabled`. What it taught is
      in [services.md](services.md), marked "S1:".
- [x] S2. Storage, IPs and names. Setting: `services.sqlite_path`, optional. What it taught is
      in [services.md](services.md), marked "S2:".
- [x] S3. Policy: `svc:` as a destination, and `autoApprovers.services`. What it taught is in
      [services.md](services.md), marked "S3:".
- [x] S4. One host, over HTTP and TCP. What it taught is in [services.md](services.md), marked
      "S4:". How to use it is in `docs/ref/services.md`.
- [x] S5. API and CLI. What it taught, and what S8 gets, is in [services.md](services.md) under
      "S5. API and CLI".
- [x] S6. Certificates. What it taught is in [services.md](services.md), marked "S6:". How to
      use HTTPS is in `docs/ref/services.md`.
- [ ] S7. Failover and draining
- [ ] S8. Services page in Headplane

## Order

1. H1, H2, H3, H4.
2. Beside those: S0, then S1 to S5, while H5 and H6 continue.
3. S6, then S7 and S8.

**Next up:** S7. S1 to S8 are approved, one step at a time. **H5 and H6 are not**, so ask
before starting them. Pushing a branch and opening a pull request in the fork is part of an
approved step. The Coordinator merges the pull request once it is reviewed and its checks
pass.

## Result of S0

Seen on 2027-01-02 at commit [`a087419b`][s0] of the branch `prototype/s0-services`, which is
never merged. Clients were 1.107.0.

[s0]: https://github.com/B00M3000/headscale/commit/a087419b937211ec94373b0e14d5ab4765094729

| Check                                                                               | Result | How it was seen                                                                                                                                                                                                          |
| ----------------------------------------------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1. A second machine reaches the Service by name, over HTTPS, with accept-routes off | Yes    | `RouteAll` was false, MagicDNS gave the VIPs, and the certificate was for the Service's name only and verified. Over IPv4 and IPv6. Also with the real `tailscaled` and `tailscale serve --service=svc:web` as the host. |
| 2. The certificate request for the Service's name reaches `/machine/set-dns`        | Yes    | One request, from the host, for `_acme-challenge.web.<base_domain>`. The embedded DNS server answered it. The same request from another machine got 403.                                                                 |
| 3. It works when the only grant is to the VIPs, and that grant opens nothing else   | Yes    | Refused: another port on the VIP, the same and another port on the host's own address, and a machine outside the grant. Each of them opened under allow-all.                                                             |
| 4. Upstream `v0.30.0-beta.1` opens the used database once the fork's lines are gone | Yes    | Machines and users were still there, both machines reconnected, and the schema was identical before and after.                                                                                                           |

Run it again from that branch. The tests for checks 1 to 3 passed 5 times in a row:

```bash
go test ./hscontrol/servertest -run 'TestS0' -count=5 -v
UPSTREAM_SRC=<checkout of upstream's v0.30.0-beta.1> s0/lab.sh   # check 4, real clients
```

What it changes for the next steps is in [services.md](services.md), marked "S0:". In short:

- Approving a host must also send it its DNS config again, or HTTPS never starts working.
- The first HTTPS request can wait for more than 30 seconds.
- Going back to upstream means removing two blocks from `config.yaml`, and it turns off
  machine certificates too.

S0 did not test: fetching lists from machines (S1 does), policies with `autogroup:self` or
`via`, hosts that are also subnet routers, app capabilities, several hosts, draining,
PostgreSQL, a public certificate authority, or older clients.

## Questions still open for the owner

- Which upstream version should a Headplane fork release be based on? See H1.
- Should Headplane keep supporting Headscale 0.29? The recommendation is yes, until the
  owner says their server runs 0.30.

## How to work here

- Read `AGENTS.md` in the repository you are changing. It overrides this file.
- Each step is its own pull request with tests.
- The Coordinator merges a pull request once it is reviewed and its checks pass.
- **Ask the owner before** making a release, pushing a tag, publishing an image, turning
  workflows on or off, or changing anything on a live server.
- Merging publishes nothing, as long as `docs-deploy.yml` and `container-main.yml` stay
  turned off (`gh workflow list --all --repo B00M3000/headscale`).
- In this repository, a tag `vX.Y.Z-fork.N` publishes an image to
  `ghcr.io/b00m3000/headscale` and moves `latest`. A tag such as `vX.Y.Z-beta.N-fork.N`
  publishes an image without moving `latest`. Never move a tag that has been pushed.
- In a fork, `gh pr create` targets **upstream** by default. Always pass
  `--repo B00M3000/headscale` or `--repo B00M3000/headplane`.
- Do not open issues or pull requests upstream, or comment there, unless the owner asks.
  Do not write `owner/repo#123` for an upstream issue in a commit or pull request: GitHub
  posts a link to it on their side.
- Both repositories are public. Keep the owner's domain, addresses, keys and server
  details out of them.
- Keep merges from upstream easy: put logic in new files, and keep hooks in upstream's
  files to a line or two. Never hand-merge generated files; regenerate them.

## Other work that is waiting

- When upstream releases stable 0.30: merge it, repeat the upgrade test from 0.29, then
  ask the owner before pushing `v0.30.0-fork.1`. Published so far: `v0.29.9-fork.1`
  (`latest`) and `v0.30.0-beta.1-fork.1`.
- `docs/setup/upgrade-fork-0.30.md` is the guide for moving a server's `config.yaml` to
  0.30.
- 0.33 is planned to remove `/api/v1`, which Headplane mostly uses today. Upstream also
  plans Services for 0.33.
