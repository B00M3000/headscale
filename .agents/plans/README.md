# Fork roadmap: start here

This is the shared plan for two forks that are built together:

- **Headscale:** `B00M3000/headscale`, upstream `juanfont/headscale` (this repository)
- **Headplane:** `B00M3000/headplane`, upstream `tale/headplane`

Last updated 2026-12-31. **Nothing in this plan has been built yet.** It comes from
reading source and documentation; no code was compiled or run for it. Treat every
technical claim as "read in the source", and test it before you rely on it.

## The goal

1. A connectors dashboard in Headplane, with diagrams, modelled on the layout of
   Cloudflare's connectors pages.
2. Tailscale Services (`tailscale serve --service=svc:web`) in Headscale, managed from
   Headplane.
3. Later, and only when the owner asks: public sites.

## Files

- [services.md](services.md): Services in Headscale, the domain move, and what to do when
  upstream ships its own version.
- [public-sites-later.md](public-sites-later.md): parked. Do not build it.
- `.agents/plans/connectors.md` in the Headplane fork: the dashboard, steps H1 to H6.

## Decisions the owner has made

- Keep the embedded DNS server that answers certificate challenges.
- If upstream ships its own Services, either run both or switch the backend to upstream's
  without users noticing.
- The tailnet moves to its own domain before Services go live.
- Public sites (Funnel, or `cloudflared` connectors) are out of the plan for now.

## Status

Tick a step in the pull request that finishes it, and note what you learned beside it. S0 is
the exception: its branch is never merged, so record its results in a small pull request that
changes only these notes.

Headplane, usable on its own:

- [ ] H1. Mark the repository as a fork, turn off upstream-only workflows
- [ ] H2. Support Headscale 0.30
- [ ] H3. Connectors list and detail pages
- [ ] H4. Routes map (first version the owner can use)
- [ ] H5. Whole-tailnet map
- [ ] H6. "Add connector" wizard

Headscale:

- [ ] S0. Throwaway prototype. **If it fails, stop and ask the owner.**
- [ ] S1. Ask machines for their service list
- [ ] S2. Storage, IPs and names
- [ ] S3. Policy
- [ ] S4. One host, over HTTP and TCP
- [ ] S5. API and CLI
- [ ] Domain move (the owner does this on their server)
- [ ] S6. Certificates
- [ ] S7. Failover and draining
- [ ] S8. Services page in Headplane

## Order

1. H1, H2, H3, H4.
2. Beside those: S0, then S1 to S5, while H5 and H6 continue.
3. Domain move, then S6, S7, S8.

**Next up:** H1 and H2. S0 can start at the same time. The owner has **not approved any step
yet**, so ask first, and ask again after S0 before starting S1. Once they approve a step,
pushing a branch and opening a pull request in the fork is part of it. Merging is not.

## Questions still open for the owner

- Which domain will the tailnet use? This blocks only the domain move and what follows it.
- Which upstream version should a Headplane fork release be based on? See H1.
- Should Headplane keep supporting Headscale 0.29? The recommendation is yes, until the
  owner says their server runs 0.30.

## How to work here

- Read `AGENTS.md` in the repository you are changing. It overrides this file.
- Each step is its own pull request with tests.
- **Ask the owner before** merging, pushing a tag, publishing an image, turning workflows
  on or off, or changing anything on a live server.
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
