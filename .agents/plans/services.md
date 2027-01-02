# Tailscale Services in this fork

Read [README.md](README.md) first for the order, the status and the working rules.

Code references are to this repository at `ecb3f7a0b`. Tailscale client references (`ts:`)
are to `tailscale/tailscale` at `b3c6c8175` (1.107.0). Search for the symbol if a file has
moved. Everything here was read, not run, except what is marked "S0:" to "S6:". S0 was run in the
prototype, see "Result of S0" in [README.md](README.md). S1 to S6 are built, with tests.

## What a Service is

`svc:web` gets its own IPv4 and IPv6 address (a VIP) and a name, `web.<base_domain>`. One
or more **tagged** machines host it. Clients need no special code: they see a DNS record,
and a peer whose `AllowedIPs` include the VIP. The control server does nearly all of the
work.

1. An admin defines `web`. Headscale reserves a VIP pair and the name.
2. On a tagged machine: `tailscale serve --service=svc:web 8080`. The client's
   `Hostinfo.ServicesHash` changes.
3. Headscale asks that machine for its list over c2n (`GET /vip-services`), then checks
   that the machine is tagged and approved for the Service.
4. For HTTPS, the machine requests a certificate for `web.<base_domain>`. The embedded DNS
   server answers the challenge.
5. Headscale sends the name, the VIP and the access rules to everyone the policy allows.
   Their traffic goes straight to the machine.

## Design choices

### Data goes in a separate `services.sqlite`

On SQLite, `hscontrol/db/db.go` validates the main database against `schema.sql` at every
start (`squibble.Validate`). Extra tables there would stop upstream Headscale from opening
the file. A second file leaves the main one untouched, so the owner can return to
upstream by removing the fork's lines from `config.yaml`.

S0: both halves are true. Upstream `v0.30.0-beta.1` refused a database with one extra table
("invalid schema"), and opened the one the prototype had used with `services.sqlite` beside it.
"The fork's lines" are two blocks, and upstream refuses to start while either is there:

- the settings of Services ("unknown configuration key"). S2: upstream's binary opened a
  database that this branch had used with Services on, and the schema was the same after.
- `dns.challenge.provider` with `name: embedded` ("unknown DNS provider"). Without another
  provider, `dns.certificates` has to go as well, so **going back also ends HTTPS certificates
  for machines**.

S3: the policy comes before both. Upstream refuses a policy that names a Service, and with
such a policy stored it does not start. Remove `autoApprovers.services` and every `svc:` from
the policy first, in tests too, while this fork still runs.

Rules for the second file:

- On PostgreSQL, put the tables in their own schema. S2: they share the main database's
  connections. The database user needs the right to create a schema, or an admin creates
  `headscale_services` for it.
- Foreign keys cannot cross the two files. Delete a host's rows when its node is deleted,
  and drop rows for unknown nodes at startup.
- Store the machine key beside the node ID in every approval. Restoring an old backup of
  one file must not hand an approval to another machine.
- Keep the advertised ports and the `Active` flag in memory only. They are fetched again
  on every connect.

### VIPs never go through the subnet route path

- `Config.ServesRoute` (`hscontrol/types/config.go`) returns false for a single address
  inside the node prefixes. It is applied at the end of `RoutesForPeer`
  (`hscontrol/state/state.go`) and to the machine's own `PrimaryRoutes` in `WithSelfNode`
  (`hscontrol/mapper/builder.go`). A VIP sent that way **disappears without an error**.
- Do not loosen that check. It is what stops a router approved for the single address of a
  VIP from taking it over. S4: a router approved for `100.64.0.0/10` is sent that range, as
  before, and the host's /32 wins because it is more exact. While nobody hosts the Service its
  name is gone, and the bare address leads to such a router, as any unused address does.
- Subnet routes also count as a source in `CanAccess` (`hscontrol/types/node.go`), so a VIP
  stored there would widen what its host may reach.
- Give VIPs their own field and their own election, add them after the `ServesRoute`
  filter, and treat them **only as destinations**. S4: that field is `Node.HostedVIPs`.

### Match Tailscale's formats

Use Tailscale's policy syntax and API shape. Upstream usually copies both, and that is what
makes a later switch to upstream's version realistic.

## Wire format

Recorded from Tailscale in `hscontrol/servertest/testdata/steps/names-svc.hujson`. The
recording covers one HTTP Service, one host and an allow-all policy. It shows nothing about
HTTPS, several hosts, draining, or viewers without access.

- **Host's own capability map:** `"service-host": [{"svc:grafana": ["<v4>", "<v6>"]}]`. The
  list must hold **exactly one** map with every Service in it. With two maps the client
  drops all of them (`ts:types/netmap/netmap.go`, `GetVIPServiceIPMap`).
- **Host and viewers:** `"services/grafana": [{"Name": "svc:grafana", "Addrs": [...], "Ports": ["tcp:80"]}]`.
  The key has no `svc:`.
- **Host's own node and its peer entry:** both VIPs in `AllowedIPs` and `PrimaryRoutes`, as
  /32 and /128.
- **Host's packet filter:** a rule from the viewers to `VIP:port`. Without a rule that covers
  the VIP the first packet is dropped. A `*` destination covers it too.
- **DNS:** one `ExtraRecords` entry for each address, with a trailing dot and **no `Type`**.
- **c2n answer** (from the client's source, not the recording):
  `{"VIPServices": [{"Name", "Ports", "Active"}], "ServicesHash"}`. `VIPServices` is left out
  when empty, and `Ports` can be `null`. One CLI command can produce two hash changes, first
  active without ports, then with ports. See `ts:tailcfg/c2ntypes.go` and
  `ts:ipn/ipnlocal/serve.go`. S1: the real client answers this way.
- **Names:** creating a Service over a machine's name gives 409 "name is in use but is not
  a service". Renaming a machine onto a Service's name gives 400 "already taken". A machine
  joining with the name gets `grafana-1`.
- **Policy:** `"autoApprovers": {"services": {"svc:grafana": ["tag:svc"]}}`, and `svc:grafana`
  as a grant destination. A grant naming an unknown Service is accepted.
- **API:** `PUT /tailnet/-/vip-services/svc:grafana` with `{"name", "ports"}` returns
  `addrs`, `name` and `ports`. Tailscale's published API uses `/services` for the same calls,
  and adds `/services/{name}/devices` and `/services/{name}/device/{id}/approved`. Tailscale's
  Go client (`tailscale.com/client/tailscale/v2`, already in `go.mod`) uses `/vip-services` to
  list, read, write and delete, and `/services/...` to approve. Serve both.

## Steps

Services stay behind a setting that is off by default. S6 is done and did not change that: the
owner decides when it is on by default. While it is off, send no c2n requests and answer the API as an empty tailnet. Expect 4,000 to 6,000 lines
including tests.

### S0. Throwaway prototype

On a scratch branch, never merged. Record the result of each check in a small pull request
that updates [README.md](README.md).

Done on 2027-01-02, every check passed. The results are in [README.md](README.md).

**In memory:** two `tsnet` machines against `servertest`, and one hard-coded Service.

- [x] A second machine reaches the Service **by name, over HTTPS, with `--accept-routes`
      off**.
- [x] The certificate request for the Service's name reaches `/machine/set-dns`.
- [x] It works with a policy whose only grant has the VIP's addresses as its destination, and
      that grant opens nothing else on the host. `svc:` does not parse until S3. Expect to
      patch the destination checks listed in S4 for this.

**On disk, separately:**

- [x] A database used by the prototype, with a second file beside it, still opens in a build
      of upstream `v0.30.0-beta.1` once the fork's lines are gone from `config.yaml`. Use that
      version: Headscale refuses to go back a minor version, and `hscontrol/db` is the same
      in both.

Where to start:

- `TestTailSQLAccess` (`hscontrol/tailsql_access_test.go`) runs `tsnet` machines against an
  in-memory Headscale, but never HTTPS. `TestSetDNS`
  (`hscontrol/servertest/setdns_test.go`) is the nearest test for certificates.
- Host the Service with `tsnet.Server.ListenService`, on a tagged machine.
  `setUpServiceState` in `ts:tsnet/tsnet_test.go` shows what the control server must send.
- For the certificate, run the fake authority in `ts:tstest/acmetest` and point
  `TS_DEBUG_ACME_DIRECTORY_URL` at it. Use `servertest.WithMagicDNS` and
  `servertest.WithCertificates`.
- Hard-code `service-host`, `AllowedIPs`, `PrimaryRoutes`, `ExtraRecords`, the filter rule,
  `CertDomains`, and the Service's name in `validateSetDNS`.

A single address in Tailscale's range is always routable
(`ts:net/routemanager/routemanager.go`), which is why accept-routes can stay off. Tailscale's
own test turns it on and uses addresses outside its range.

For later tests with `tsnet`:

- `servertest` has no relay, so the first contact between two machines takes about 10 seconds,
  also to a machine's own address. It is not the Service.
- A `tsnet` machine without a route to an address falls back to its `SystemDial`. Refuse
  Tailscale's range there, or a test can reach a real tailnet the computer is on.
- Set `TS_DEBUG_ACME_DNS_SETTLE=0`, or each certificate takes 30 seconds.

### S1. Ask machines for their service list

Done. The code is in `hscontrol/state/services.go`, and the setting is `services.enabled`.

How it works:

- `State.NodeServices(id)` returns a machine's last checked list and the hash it belongs to.
  S3 uses it through `serviceLists.offered`.
- A machine is asked once its stream is up and its first changes are sent
  (`serveLongPoll` in `hscontrol/poll.go`), and when its `ServicesHash` changes
  (`UpdateNodeFromMapRequest`). A map request that opens a stream asks only once the stream is
  up.
- The answer is kept only if its hash is the newest one the machine reported. Otherwise it is
  dropped and the machine is asked again. An empty hash clears the list without asking, and
  deleting the machine removes it.
- One event leads to at most 3 requests, with 1 and then 2 seconds between them. A new report
  starts the count again. After that the old list stays until the machine reconnects or
  reports another hash.
- At most 16 machines are asked at once. A request waits 10 seconds for its answer.
- A list with anything wrong in it is refused as a whole. The limits are 256 Services for a
  machine, 64 port ranges for a Service, and 64 KiB for the answer.

What to know for the next steps:

- S1: `RequestClientUpdate` was not a pattern to copy. It shares the answer of the request in
  flight, and here that answer can be from before the change. So each machine has one
  goroutine, and a report that comes meanwhile makes it ask again.
- S1: between a change and the new answer, or after a machine gave no usable one, the list
  is the **old** one. Compare `ServiceList.Hash` with the `ServicesHash` in the machine's
  `Hostinfo` where that matters. The list also stays while the machine is offline.
- S1: `ServiceName.Validate` accepts upper case. Two names that differ only in case are
  refused as duplicates, but a single `svc:Web` is kept as it came. S2 and S6 need lower case.
- S1: the list says what a machine claims, nothing more. Untagged and expired machines are
  asked too. S4 has to check both.
- S3: `serviceLists.settled` runs when a machine answered its newest list or reported no
  Services. It settles the approvals. S4 can tell the other machines from there too.
- S1: `services` is now a top-level key, so the style test of the configuration docs needed an
  exception for the NixOS options `services.headscale.*`.
- This is small, general, and a good piece to offer upstream if the owner wants that.

### S2. Storage, IPs and names

Done. The code is in `hscontrol/state/service_store.go` and `hscontrol/db/services.go`. The
file is `services.sqlite` beside the main database, or `services.sqlite_path`. On PostgreSQL it
is the schema `headscale_services`.

How it works:

- `State` has `CreateService`, `GetService`, `ListServices`, `UpdateService` (ports only),
  `DeleteService`, `ApproveServiceHost` and `WithdrawServiceHost`. S5 added the API.
  Reads come from memory.
- A name is reserved inside the `NodeStore`'s writer goroutine (`NodeStore.inWriter`), and
  addresses come from the machines' allocator. Those are the two places where machines get
  theirs, so two requests cannot take one.
- A Service cannot take the name of a machine or an extra DNS record. A machine cannot be
  renamed to a Service's name, and one that joins with it gets a suffix.

When something else has what a Service had:

- S2: a machine that joined while Services were off **keeps** the address and the name.
  - The Service gets another address at the next start with Services on, which is logged.
    Without a free address the server still starts, and the Service has none until a later
    start finds one.
  - The Service is without its name for as long as the machine has it, which is logged too. It
    has the name back once the machine is renamed or deleted, without a restart. An extra DNS
    record that is added later does the same.
- S2: a change of the configured ranges changes no address a Service has, as for machines. A
  Service gets an address of a family that is added, at the next start. It keeps the one of a
  family that is removed, so that nobody else has it when the family comes back.
- S2: `BackfillNodeIPs` uses the same allocator and never touches a Service.

What to know for the next steps:

- S2: **check `Service.NameHolder` before you send a Service or allow its certificate** (S4,
  S6). When it is not empty, the name leads to something else.
- S2: a Service can have one address or none, and one of a family that is no longer configured.
  S4 has to handle each.
- S2: `Service.Hosts` leaves out machines that are gone and those whose machine key is not the
  approved one. It says nothing about tags, expiry or the device approval. S4 and S6 have to
  check those.
- S2: a machine that has a Service's name gets no certificate (`CertDomain`), because an
  admin gave the name to the Service. Deleting that Service allows it again, and S5 tells the
  machine.
- S2: no function returns a `change.Change` yet. S4 has to add that to the writes.
- S3: an approval now stores whether it was automatic (`Service.AutoHosts`). S5 needs that for
  `approved:auto`.
- S2: the API shape also has a comment, tags and annotations. S5 stores all but the tags, and
  refuses ports that are not TCP.
- S2: a Service cannot be renamed, and Tailscale's Go client has no call for it either.
- S2: a new machine is stored under the name it asked for before the name gets its suffix. A
  crash between the two leaves the Service without its name at the next start. It is logged,
  and renaming the machine fixes it.
- S2: back up both files together. One server at a time can use a `services.sqlite`.

### S3. Policy

Done. The code is in `hscontrol/policy/v2/services.go` (the syntax, and who may host) and
`hscontrol/state/service_policy.go` (the approvals, and telling the policy about Services).
What an admin has to know is in `docs/ref/policy.md`.

How it works:

- `svc:` is an alias of its own type, `Service`. It is a destination of ACLs, of grants without
  `via` and of policy tests, and is refused everywhere else. A new place that reads aliases has
  to refuse it too: see `validateServices` and the places in `TestServiceRefused`.
- The policy manager holds the addresses of every Service. `serviceStore.updatePolicy` hands
  them over after each create, delete and change of addresses. Only a policy that names a
  Service whose addresses changed is compiled again.
- A Service without addresses is left out of a rule, and a rule with no other destination
  disappears. An empty destination would have meant "everything" further on.
- `NodeCanHostService` answers for the policy alone. `autoApproveServices` also checks that the
  machine is tagged, not expired and approved as a device. It looks at what is so now, so it may
  run after any change. It runs after an answer of the machine, a new Service, a new policy, and
  a change of tags, expiry or device approval.
- An approval has the columns `auto` and `withdrawn`. A withdrawal is stored, because offers
  are only in memory: after a restart each one looks new, and would be approved again.
- When a machine stops offering a Service, its automatic approval and its withdrawal are
  removed. That is known only from a report of no Services, or from the newest list.

What to know for the next steps:

- S3: **a rule that changes with a Service reaches no client yet.** The compiled rules are right
  at once, but no function returns a `change.Change`. S4 has to send one.
- S3: an approval stays when the machine loses its tag, expires or loses its device approval. S4
  and S6 have to check all three for each use, as S2 says.
- S3: an automatic approval stays when its approver leaves the policy, as for routes.
- S3: a user, a group and `autogroup:member` are accepted as approvers, as Tailscale does, but
  match nobody, because only tagged machines can host.
- S3: `tsnet` clears its Services at each start, so the approval goes and comes back, and a
  withdrawal ends. `tailscaled` keeps them. S4 should expect the short gap.
- S3: a client that reconnects may replace its first stream at once. The request for its list
  is then lost, and the next one goes out after the 10 seconds of the first. The list from
  before the reconnect stays, but a change made in these seconds is seen late. S4 could end a
  request when the stream it went to closes.
- S3: a drained Service is still on the list, so its host keeps the approval.
- S3: if the policy cannot be compiled with a change of Services, the old rules stay, and the
  addresses of a deleted Service are not given to anyone else.
- S3: a policy test about a missing Service fails when an admin saves the policy, and is only
  logged at startup. `headscale check policy` assumes that each Service named exists.
- S3: approval by a Service's own tags (`tag:` as a key) is refused.

### S4. One host, over HTTP and TCP

Done. Who serves is in `hscontrol/state/service_hosts.go`, who is told what and when in
`hscontrol/state/service_views.go`, the policy side in `hscontrol/policy/v2/service_vips.go`,
and the wire format in `hscontrol/mapper/services.go`. What an admin has to know is in
`docs/ref/services.md`.

How it works:

- The `NodeStore`'s writer chooses the host as the last step of every batch
  (`serviceStore.place`). So each snapshot has one host for a Service at most, and the machine
  that stops serving and the one that takes over are in the same snapshot.
- `mayServe` is the one answer to "may this machine serve this Service now": approved for it,
  tagged, not expired, approved as a device, and it offers the Service.
- The machine that serves keeps the Service while it may serve. Otherwise one that does not
  drain comes first, then the lowest ID. Being online does not count until S7.
- The host gets the addresses in `Node.HostedVIPs`, which only the writer sets.
  `Node.DestinationIPs` are its own addresses and these. Whatever asks "is this node the
  destination" uses `DestinationIPs`, and whatever asks for a source uses `IPs`.
- `State.ServicesFor(node)` is the one place that says which Services a machine may know of.
  The capability, the routes and the DNS records all come from it.
- `State.DrainSelfRefreshes` compares what each machine may see with what it was last told, and
  sends a change to those for which it differs. So no write has to know who is concerned. A
  write that can change it only has to go through the `NodeStore`, or to call `settleHosts` or
  `servicesChanged`.

What the plan had wrong or not at all:

- S4: `HasPolicyChange` must **not** look at the VIPs. It would compile the policy again at each
  change of a host. Dropping that host's own cached filter is enough (`invalidateHostCache`).
- S4: `CanAccessRoutes` (`hscontrol/types/node.go`) asks for the destination too. Without the
  VIPs there, a host is not sent the route back to a subnet that may use its Service.
- S4: a range as a source, such as `100.64.0.0/24`, covers VIPs, so a host could have used it.
  They are taken out when the policy is compiled (`withoutVIPSources`). `*` stays whole. Creating
  or deleting a Service in such a range changes the filter of every machine the rule concerns.
- S4: a router or exit node gets every rule its routes cover, and would have seen the addresses
  of Services it has no access to. They are removed from its filter (`withoutForeignVIPs`).
- S4: a router approved for the range of the nodes covers every source in it, and would have been
  told of their Services. Its routes in that range do not count (`rangesBehind`).
- S4: a client keeps a peer's old addresses until that peer is sent again. So the former host and
  the new one go out in the same response (`mapper.serviceMoves`, `ServedService.FormerHosts`).
- S4: `installLocked` keeps writes to Services waiting until the policy is stored or put back,
  which can take seconds with a slow database. So `serviceLists.settled` never runs on the
  goroutine that sends a machine its first map.

What to know for the next steps:

- S4: there is no change to send from the API of S5. Each write of a Service tells the machines
  itself, through the function that `StartServiceLists` gets. A write of a **machine** still
  returns a `change.Change`, as before.
- S4: who serves is `ServedService.Host` in the snapshot. S5 exports it in `ServicesStatus`.
- S4: for S6, `mayServe` is right for `validateSetDNS` except that it also asks for the offer.
  The order "serve first, approve after" sends the DNS config at approval. Test it with
  `CertDomains`.
- S4: for S7, replace `pick`, and nothing else. The writer runs it at every change of a machine,
  going offline included, so a choice that looks at `IsOnline` takes effect at once.
  A machine that comes back has an empty list after a restart of Headscale only.
- S4: after a restart no Service is served until a host has answered. If S7 wants the same host as
  before, it has to store it.
- S4: a draining host stays, as tested with a real client. Whether open connections survive a
  handover was not tested.
- S4: an app behind a Service gets its capabilities from `WhoIsForService`. The header that
  `tailscale serve` adds has only those on the machine itself. That is how the client does it.
- S4: the request for the list of a client that reconnects can still be lost for 10 seconds, see
  S3. That only delays what the client changed in that time.
- S4: in tests, `servertest.WithNodeStoreBatchTimeout(time.Millisecond)` takes seconds off each
  write. Maps are in `TestClient.History`, which shows states that lasted for one response.
- S4: not compared with the recording: what the client answers to `dns query`. S5 compares the
  API calls.

### S5. API and CLI

Done. Tailscale's shape is in `hscontrol/api/v2/services.go`, Headscale's own resource in
`hscontrol/api/headscale/v0/services.go`, and the commands in `cmd/headscale/cli/services.go`.
Both APIs and the commands read `hscontrol/state/service_status.go`. How to use them is in
`docs/ref/services.md` and `docs/ref/api.md`.

What S8 gets from API v0:

- `GET /services` has every Service with all its hosts, from one snapshot. A host has its
  `approval`, `withdrawn`, `connectedToControl`, `offer`, `ports`, `serving` and `obstacles`. So
  the page needs one request, and a machine that waits for approval is one with `not-approved`.
- `?undefined=true` has what machines offer and nobody created, and no other.
- `nameHolder` is the machine or DNS record that has the name. Nothing serves the Service then.
- The writes answer with the whole Service. An approval of a machine that cannot serve is
  stored, and its `obstacles` and `offer` say what it lacks.
- With Services off the list is empty and everything else is `services_disabled`.

What was decided about the fields of Tailscale's Service:

| Field                                   | Headscale                                                         |
| --------------------------------------- | ----------------------------------------------------------------- |
| `displayName`, `comment`, `annotations` | stored and returned, and used for nothing else                    |
| `ports`                                 | TCP only. `do-not-validate` is stored, and changes nothing        |
| `addrs`                                 | may be sent back as they are. Any other address is refused        |
| `tags`, `serviceType`, `config`         | refused with the reason, because they would suggest that it works |
| a field nobody knows                    | refused                                                           |

What to know for the next steps:

- S5: `do-not-validate` tells Tailscale not to compare the ports of a host with those of the
  Service. Headscale never compares them, so a host with other ports serves. If S7 or S8 wants a
  warning, both lists are in the v0 answer.
- S5: `configured` of a v2 device is `ready` only while the machine offers the Service and does
  not drain it. Nothing recorded shows when Tailscale sends another value.
- S5: Tailscale's documentation asks for `devices:core` beside `services` to approve a host.
  Headscale asks for `services` alone.
- S5: the replay in `names_compat_test.go` calls the v2 API now and every answer it compares
  matches. Still different: addresses, which are replaced before they are compared; `status` and
  `data` in the body of an error, which say what has the name; and what the client answers to
  `dns query`, which is not replayed.
- S5: huma ignores the path and query fields of an embedded struct whose type is not exported.
- S5: a new command has to be named in several lists of tests, and in the recorded completions in
  `cmd/headscale/cli/testdata/shells/want`. `run.sh` beside them needs Nix to write them.
- S5: no Docker integration test runs `headscale services`. One needs its own job in
  `.github/workflows/test-integration.yaml`. `TestServicesCommandLine` runs real clients instead.
- S5: the subtests for `tscli` and OpenTofu of step 6 in `hscontrol/api/v2/README.md` are not
  written, because neither tool was at hand.

### S6. Certificates

Done. Which names a machine may have is in `hscontrol/types/service_certs.go`, and who is told
when is in `hscontrol/state/service_certs.go`. What an admin has to know is under "HTTPS" in
`docs/ref/services.md`.

How it works:

- `NodeView.CertDomains` is the one answer to "which names may this machine get a certificate
  for": its own, then each Service it may host. The names in the DNS config, the `https`
  capability and `validateSetDNS` all read it, and it is computed again for each use. **This is
  the main security boundary of the whole feature.** A new place that needs the answer has to
  call it too.
- `mayHost` is the part of `mayServe` without the offer: approved for the Service, tagged, not
  expired, approved as a device. So the host has the name before its first visitor comes, and
  `mayServe` still decides who serves.
- A Service whose name a machine or an extra DNS record has gives nobody a certificate. The
  writer of the `NodeStore` keeps the names that machines hold in `serviceStore.heldLabels`.
- `State.drainServiceCerts` compares the names of each approved machine with those it was last
  told, and sends the machine its own entry and its DNS config again when they differ. As in S4,
  no write has to know whom it concerns.
- A machine has 4 pending challenges, and one more for each Service in `CertDomains`
  (`dns.Owner`). Losing a Service lowers the limit at once.
- `plainHTTPWarnings` (`hscontrol/config/services.go`) warns about a plain HTTP `server_url` on a
  public hostname.

What was decided:

- S6: a machine whose own name cannot have a certificate gets **none for a Service either**.
  `tsnet` takes the first name for its own, so the name of a Service there would be wrong.
  Renaming the machine fixes it, and the log says so. The API does not say it yet. If S8 wants
  to show it, add an obstacle in `hscontrol/state/service_status.go`.
- S6: an expired machine is still sent its own name, as before this step, while every challenge
  of it is refused. The names of Services are gone at once.
- S6: a challenge that is published stays when the approval is withdrawn, for up to 10 minutes
  and the propagation timeout. The machine can finish the order it began. Let's Encrypt also
  remembers a proof for up to 30 days for the same account, and asks for no challenge in that
  time. Headscale can change neither, and `docs/ref/services.md` says so.

What to know for the next steps:

- S6: for S7, a standby host has the name as soon as it is approved, but the client orders a
  certificate only when somebody connects. So the first visitor after a failover waits about 30
  seconds, unless `tailscale cert` ran on that host before. The certificates of all hosts count
  towards the 5 for one name in 7 days.
- S6: two hosts may have a challenge for the same name at once, and both values are in the DNS.
  `Challenges.hold` (`hscontrol/dns/challenge.go`) holds a new value back until no resolver of the
  CA can have the name cached without it. Only a lookup from before the new value was served
  matters, so the holds of several hosts do not add up, and none is longer than 65 seconds. A
  value whose client was cut off counts for as long as it is in the DNS: when that client tries
  again, it finds the value there and asks the CA without asking Headscale. Clients before 1.107 do not wait the 30 seconds, so one could meet what the CA cached
  at the end of a newer client's wait. The hold covers that, for values of another machine only.
- S6: acme-dns keeps two values for a name, so of three hosts that order within 10 minutes the
  third is refused. For S7, its standby hosts should not all order at once there.
- S6: the key of a tagged machine does not expire by itself. In tests, use `State.ExpireNodeAt`,
  as `headscale nodes expire` does. `SetNodeExpiry` changes nothing for it.
- S6: the tests with real certificates are in `hscontrol/servertest/services_https_test.go`. They
  set `TS_DEBUG_ACME_DIRECTORY_URL` for the whole process, so they cannot run in parallel.
- S6: Funnel on a Service was not tested. The client refuses it in its source.

### S7. Failover and draining

- One host serves at a time. `electPrimaryRoutes` (`hscontrol/state/node_store.go`) builds its
  own candidates from approved routes. Split that part out first, then reuse the choice for
  VIPs. Keep the result out of `PrimaryRoutes`, which feeds the subnet route path.
- It prefers the oldest current session, while Tailscale prefers the machine that joined the
  tailnet first. Choose one and document it.
- With no host online the election keeps the last one. Always combine "serving" with
  "online".
- `HANodes` and `NodeNeedsPeerRecompute` must include Service hosts.
- `tailscale serve drain` keeps the Service in the list with `Active: false`. Leave it in
  `service-host` and in the filter until it is cleared or loses its approval, because
  removing it cuts open connections. Test this with a real client.
- Add a property test, `TestRapid...`: at most one host serves a VIP, and it is approved.

### S8. Services page in Headplane

Create, approve and drain, with a diagram: who may connect, the Service, its hosts. See
`.agents/plans/connectors.md` in the Headplane fork.

## Security tests that must exist

- An unapproved, untagged or expired machine cannot get a certificate for a Service.
- A subnet router approved for the whole range cannot take a VIP.
- Withdrawing approval takes effect at once. A certificate already issued stays valid until
  it expires, so document that.
- Access to a Service does not open the rest of its host, and hosting one gives the host no
  new access.

All of them exist. S4: the second, the last, and the third for the traffic are in
`hscontrol/servertest/services_access_test.go`, `services_real_test.go` beside it, and
`hscontrol/policy/v2/service_vips_test.go`. S6: the first, and the third for certificates, are in
`services_certs_test.go` beside them.

## Limits to document

- TCP only. `tailscale serve --tun` is out of scope.
- Linux clients older than 1.94 need `--accept-routes`, according to Tailscale's docs.
- Every host orders its own certificate, and Let's Encrypt allows 5 for the same name in 7
  days.
- The Tailscale client refuses Funnel on a Service.

## Domain move

**Not a step of this plan.** The owner's tailnet already uses a domain they own, with HTTPS
working. These instructions are for a server that still needs the move.

The tailnet gets a subdomain such as `ts.example.com`, not a whole registered domain. The
nameserver's own name must sit outside the tailnet's domain, and many registrars want two
nameservers for a whole domain, while Headscale is only one.

1. Add `ts.example.com NS ns1.example.com` and `ns1.example.com A <Headscale's public IP>`,
   with no DS record. If the DNS is at Cloudflare, set `ns1` to "DNS only".
2. Back up Headscale. Save `tailscale serve status --json` from each machine that serves
   something.
3. Change `dns.base_domain` and `dns.challenge.provider.nameserver`, run
   `headscale check all`, then restart.
4. From outside the tailnet, `dig +short NS ts.example.com @9.9.9.9` must return
   `ns1.example.com.`
5. Set up `tailscale serve` again on those machines. The client stores its configuration
   under the old full name, so the old setup **stops working**.
6. Update bookmarks, SSH known hosts, and policy or DNS records that use old names.

To undo it, restore the old settings, restart, and set up `serve` again. Let's Encrypt
allows 50 new certificates for one registered domain in 7 days.

## When upstream ships its own version

Upstream tracks Services in issue 2845, in the milestone "Serve and Cert", planned for
0.33.

1. Check the issue and the milestone when you merge from upstream.
2. Run this fork's tests against upstream's version: names, IPs, approvals, policy,
   certificates and Headplane.
3. If they pass, switch. Copy the Services into upstream's storage at startup with the same
   names, IPs and approvals, and keep the old file as a backup.
4. If something the owner uses is missing, keep both, with a setting to choose.

A short reconnect cannot be hidden, and command names may differ. Keep the old names
working.

## Unknown

- What Tailscale sends to a standby host, and to viewers when no host is online.
- When Tailscale adds a Service's name to `CertDomains`.
- Whether a `*` destination alone gives access to a Service on Tailscale.
- How strictly Tailscale compares the ports a host reports with the defined ones.

A new recording with HTTPS on, two hosts, a drain and a restricted policy would answer most
of these.

An older design from June 2026 is on the branch `claude/tailscale-services-design`. Most of
its details are out of date; prefer this file.
