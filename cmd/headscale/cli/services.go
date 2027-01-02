package cli

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/cmd/headscale/cli/command"
	"github.com/juanfont/headscale/cmdline/table"
	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
)

var servicesGroup = command.Group{
	Name:  "services",
	Short: "Manage Tailscale Services",
	Commands: []command.Node{
		servicesList,
		servicesGet,
		servicesCreate,
		servicesSet,
		servicesApprove,
		servicesWithdraw,
		servicesDelete,
	},
}

var serviceColumns = table.Columns[clientv0.Service]{
	{
		Name:    "name",
		Field:   "name",
		Default: true,
		Help:    "Name, with svc:",
	},
	{
		Name:    "ip",
		Field:   "addresses",
		Default: true,
		Help:    "Tailnet IP addresses; they never change",
	},
	{
		Name:    "ports",
		Field:   "ports",
		Default: true,
		Help:    "TCP ports an admin noted for it",
	},
	{
		Name:    "hosts",
		Field:   "hosts",
		Default: true,
		List:    table.Cut,
		Help:    "Nodes that offer it or are approved for it; services get says what each does",
	},
	{
		Name:    "served-by",
		Field:   "servedBy.name",
		Default: true,
		Help:    "Node that new visitors go to; none when no host is there",
	},
	{
		Name:  "dns-name",
		Field: "dnsName",
		Help:  "Name in MagicDNS",
	},
	{
		Name:  "name-holder",
		Field: "nameHolder.name",
		Help:  "Node or DNS record that has its name; nothing serves it meanwhile",
	},
	{
		Name:  "display-name",
		Field: "displayName",
		Help:  "Display name, as an API client set it",
	},
	{
		Name:  "comment",
		Field: "comment",
		Help:  "Comment, as an API client set it",
	},
	//nolint:goconst // a column is named as its field
	{
		Name:    "created",
		Field:   "created",
		Default: true,
		Help:    "When it was created",
	},
}

// hostColumns are the columns of the hosts in services get.
var hostColumns = table.Columns[clientv0.ServiceHost]{
	{Name: "id", Field: "id"},
	{Name: "name", Field: "name"},
	{Name: "approval", Field: "approval"},
	{Name: "offer", Field: "offer"},
	{Name: "state", Field: "state"},
	{Name: "online", Field: "connectedToControl"},
	{Name: "ports", Field: "ports"},
}

// service names a Service in a message.
func service(s clientv0.Service) string { return table.Entity("service", s.Name, s.Name) }

func serviceHost(
	h clientv0.ServiceHost,
) string {
	return table.Entity("node", h.Id, h.Name)
}

type servicesListIn struct {
	Undefined bool `flag:"undefined" help:"The Services that nodes offer and nobody created, and no other"`
}

var servicesList = command.NewList(command.ListSpec[servicesListIn, clientv0.Service]{
	Name:  "list",
	Short: "List the Services",
	Long: `List every Tailscale Service an admin created.

HOSTS are the nodes that offer the Service, approved or not, and those
approved for it. HOSTS is truncated to fit your terminal. SERVED BY is the one
that new visitors go to. For all hosts of a Service, and what each of them
does or lacks:

  headscale services get grafana

--undefined lists the Services that nodes offer and nobody created. They
have no address and no name: services create makes one of them real.

The list is empty while services.enabled is not set in the configuration.

With -o json the command prints an array of the Services as the API gives
them.`,
	Example: []string{
		"headscale services list",
		"headscale services list --undefined",
		"headscale services ls --columns +dns-name",
		"headscale services list --filter hosts=builder -o json",
	},
	Aliases: []string{"ls"},
	Columns: serviceColumns,
	NoRows:  "No Services.",
	Run: func(c command.Ctx, in servicesListIn) ([]clientv0.Service, error) {
		return c.API.ListServicesAll(c, &clientv0.ListServicesParams{
			PageSize:  c.API.PageSize,
			Undefined: new(in.Undefined),
		})
	},
})

type serviceIn struct {
	Service clientv0.Service `arg:"service" help:"<service> is the name of a Service, with or without svc:."`
}

var servicesGet = command.New(command.Spec[serviceIn, clientv0.Service]{
	Name:  "get",
	Short: "Show one Service with its hosts",
	Long: `Show one Service, with every column of services list, and its hosts.

A host is a node that offers the Service or is approved for it. APPROVAL is
approved:manual by an admin, approved:auto by autoApprovers.services of the
policy, or not-approved. OFFER is active, draining (it keeps its connections
and wants no new ones), none, or unknown until the node answers.

STATE is what the node is to the Service now:

  serving       new visitors go to it; one node at a time serves
  standby       it takes over when the one that serves goes away or drains
  draining      another node serves, and this one keeps its visitors
  notAnswering  it is connected and did not answer the last check
  offline       it is not connected
  notReady      it lacks an approval, the offer or something else

Below the hosts stands why each that does not serve does not.

With -o json the command prints the Service as the API gives it.`,
	Example: []string{
		"headscale services get grafana",
		"headscale services get svc:grafana -o json",
	},
	Run: func(_ command.Ctx, in serviceIn) (clientv0.Service, error) {
		return in.Service, nil
	},
	Done: func(_ serviceIn, out clientv0.Service, now time.Time) string {
		return serviceSheet(out, now)
	},
})

// serviceSheet is the sheet of s, a table of its hosts, and what to do for
// those that do not serve.
func serviceSheet(s clientv0.Service, now time.Time) string {
	var b strings.Builder

	// Writes to a Builder do not fail.
	_ = table.Sheet(
		&b,
		s,
		slices.DeleteFunc(
			slices.Clone(serviceColumns),
			func(c table.Column[clientv0.Service]) bool { return c.Name == "hosts" },
		),
		nil,
		now,
		false,
	)

	if holder := nameHolder(s); holder != "" {
		b.WriteString("\nNothing serves it: " + holder + "\n")
	}

	if len(s.Hosts) == 0 {
		b.WriteString("\nNo node offers it. On a node with a tag, run:\n  " +
			serveCommand(s) + "\n")

		return b.String()
	}

	var hosts strings.Builder

	_ = table.Render(&hosts, s.Hosts, hostColumns, now, nil)

	b.WriteString("\nHosts:\n")

	for line := range strings.Lines(hosts.String()) {
		b.WriteString("  " + line)
	}

	for _, h := range s.Hosts {
		missing := lacks(s, h)

		if h.Approval == clientv0.ServiceHostApprovalNotApproved {
			wait := "It waits for approval"
			if h.Withdrawn {
				wait = "An admin withdrew it"
			}

			missing = append(
				[]string{
					wait + ": headscale services approve " + bareName(s.Name) + " " +
						table.Visible(h.Id, ""),
				},
				missing...,
			)
		}

		if text := waits(s, h); text != "" {
			missing = append(missing, text)
		}

		if len(missing) > 0 && !h.Serving {
			b.WriteString("\n" + serviceHost(h) + ":\n  " +
				strings.Join(missing, "\n  ") + "\n")
		}
	}

	if s.ServedBy.IsNull() && s.NameHolder.IsNull() {
		b.WriteString("\nNo node serves it now.\n")
	}

	return b.String()
}

// serveCommand is what a node runs to offer s. tailscale serve uses HTTPS
// unless it is told otherwise, so the ports of s say what to tell it.
func serveCommand(s clientv0.Service) string {
	has := func(port string) bool { return slices.Contains(s.Ports, "tcp:"+port) }
	flag := ""

	switch {
	case has("443"), len(s.Ports) == 0:
	case has("80"):
		flag = " --http=80"
	default:
		// The first of a range will do as an example.
		port, _, _ := strings.Cut(strings.TrimPrefix(s.Ports[0], "tcp:"), "-")
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			flag = " --tcp=" + port
		}
	}

	return "tailscale serve --service=" + table.Visible(s.Name, "") + flag + " <port>"
}

// bareName is the name of a Service as a line of the CLI takes it.
func bareName(name string) string {
	return table.Visible(strings.TrimPrefix(name, command.ServicePrefix), "")
}

// lacks are the sentences on what keeps h from serving s, its approval
// apart.
func lacks(s clientv0.Service, h clientv0.ServiceHost) []string {
	var out []string

	for _, o := range h.Obstacles {
		switch o {
		case clientv0.ServiceHostObstaclesUntagged:
			out = append(
				out,
				"It has no tag, and only a node with a tag can serve: headscale nodes tags set "+
					table.Visible(
						h.Id,
						"",
					)+" <tags>",
			)
		case clientv0.ServiceHostObstaclesExpired:
			out = append(out, "Its key is expired: it must log in again.")
		case clientv0.ServiceHostObstaclesDeviceNotApproved:
			out = append(
				out,
				"Its device is not approved: headscale nodes approve "+table.Visible(
					h.Id,
					"",
				),
			)
		default:
			out = append(out, "The server says: "+table.Visible(string(o), ""))
		}
	}

	name := table.Visible(s.Name, "")

	switch h.Offer {
	case clientv0.ServiceHostOfferActive:
	case clientv0.ServiceHostOfferDraining:
		out = append(
			out,
			"It drains the Service. To end that, on it: tailscale serve advertise "+name,
		)
	case clientv0.ServiceHostOfferNone:
		out = append(
			out,
			"It does not offer the Service. On it: "+serveCommand(s),
		)
	case clientv0.ServiceHostOfferUnknown:
		out = append(out, "It has not said yet whether it offers the Service.")
	}

	if h.State == clientv0.ServiceHostStateOffline {
		out = append(out, "It is offline.")
	}

	if h.State == clientv0.ServiceHostStateNotAnswering {
		out = append(out, "It is connected, but did not answer the last check.")
	}

	return out
}

// waits says what h does while another node serves s; "" for a node that
// could not serve it.
func waits(s clientv0.Service, h clientv0.ServiceHost) string {
	if h.State == clientv0.ServiceHostStateStandby {
		return "It stands by, and takes over when the node that serves it goes away."
	}

	if h.State != clientv0.ServiceHostStateDraining {
		return ""
	}

	if h.Visitors == 0 {
		return "No node goes to it any more."
	}

	visitors := "1 node still goes"
	if h.Visitors > 1 {
		visitors = strconv.FormatInt(h.Visitors, 10) + " nodes still go"
	}

	return visitors + " to it. To move them at once, on it: tailscale serve clear " +
		table.Visible(s.Name, "")
}

// nameHolder says what has the name of s instead of it; "" for nothing.
func nameHolder(s clientv0.Service) string {
	o, err := s.NameHolder.Get()
	if err != nil {
		return ""
	}

	holder := "a DNS record"
	if o.Kind == clientv0.ServiceNameHolderKindNode {
		holder = table.Entity("node", o.Id, o.Name)
	}

	return holder + " has the name " + table.Visible(s.DnsName, "") + "."
}

type servicesCreateIn struct {
	Name  string   `arg:"name"   help:"<name> is a DNS label in lower case, with or without svc:."`
	Ports []string `flag:"ports" help:"The TCP ports it has, comma separated, such as tcp:80 or tcp:8000-8010"`
}

var servicesCreate = command.New(command.Spec[servicesCreateIn, clientv0.Service]{
	Name:  "create", //nolint:goconst // a command is named by its word
	Short: "Create a Service",
	Long: `Create a Tailscale Service. It gets its own addresses, which never
change, and its name, which no node can have then.

Nothing serves it yet. A node with a tag must offer it, with tailscale serve
--service, and be approved, with services approve or by
autoApprovers.services of the policy. The policy says who may reach it.

--ports tells people and tools which ports the Service has. It opens and
closes none: a host serves the ports it was told to serve.

With -o json the command prints the new Service.`,
	Example: []string{
		"headscale services create grafana --ports tcp:80,tcp:443",
		"headscale services create svc:metrics",
	},
	Run: func(c command.Ctx, in servicesCreateIn) (clientv0.Service, error) {
		return clientv0.Got(c.API.CreateServiceWithResponse(
			c,
			clientv0.CreateServiceBody{
				Name:  command.ServiceName(in.Name),
				Ports: append([]string{}, in.Ports...),
			},
		))
	},
	Done: func(_ servicesCreateIn, out clientv0.Service, _ time.Time) string {
		var text strings.Builder

		text.WriteString(service(out) + " created: " + visibleList(out.Addresses) + ".")

		for _, h := range out.Hosts {
			if !h.Serving {
				text.WriteString(
					"\n" + serviceHost(h) + " offers it: headscale services get " +
						bareName(out.Name),
				)
			}
		}

		return text.String()
	},
})

type servicesSetIn struct {
	Service clientv0.Service    `arg:"service" help:"<service> is the name of a Service, with or without svc:."`
	Ports   command.Opt[string] `flag:"ports"  help:"The new TCP ports, comma separated; they replace the old ones, and \"\" removes them all"`
}

var servicesSet = command.New(command.Spec[servicesSetIn, clientv0.Service]{
	Name:  "set",
	Short: "Change the ports of a Service",
	Long: `Replace the ports of a Service with the given list. A port left out is
gone. The ports tell people and tools what the Service has; they open and
close none.

The name and the addresses of a Service never change. For another name,
create another Service.

With -o json the command prints the Service after the change.`,
	Example: []string{
		"headscale services set grafana --ports tcp:80,tcp:443",
		`headscale services set grafana --ports ""`,
	},
	NeedsChange: true,
	Run: func(c command.Ctx, in servicesSetIn) (clientv0.Service, error) {
		// A list flag would refuse "", which removes them all.
		ports := []string{}

		if text, _ := in.Ports.Get(); text != "" {
			for port := range strings.SplitSeq(text, ",") {
				ports = append(ports, strings.TrimSpace(port))
			}
		}

		return clientv0.Got(
			c.API.UpdateServiceWithApplicationMergePatchPlusJSONBodyWithResponse(
				c,
				in.Service.Name,
				clientv0.UpdateServiceBody{Ports: &ports},
			),
		)
	},
	Done: func(_ servicesSetIn, out clientv0.Service, _ time.Time) string {
		if len(out.Ports) == 0 {
			return service(out) + " has no ports now."
		}

		return service(out) + " ports: " + visibleList(out.Ports) + "."
	},
})

type serviceHostIn struct {
	Service clientv0.Service `arg:"service" help:"<service> is the name of a Service, with or without svc:."`
	Node    clientv0.Node    `arg:"node"    help:"<node> is an ID, a tailnet IP, a name or a hostname."`
}

var servicesApprove = command.New(command.Spec[serviceHostIn, clientv0.Service]{
	Name:  "approve",
	Short: "Let a node host a Service",
	Long: `Approve a node as a host of a Service. Of the approved nodes that offer
the Service, one serves it.

An approval is kept for a node that cannot serve yet, such as one with no
tag, and the command says what the node lacks. It stays until services
withdraw, also when the node stops offering the Service.
autoApprovers.services of the policy approves without this command.

With -o json the command prints the Service after the change.`,
	Example: []string{"headscale services approve grafana builder"},
	Run: func(c command.Ctx, in serviceHostIn) (clientv0.Service, error) {
		return setServiceApproval(c, in, true)
	},
	Done: func(in serviceHostIn, out clientv0.Service, _ time.Time) string {
		text := node(in.Node) + " approved for " + service(out) + "."

		i := slices.IndexFunc(
			out.Hosts,
			func(h clientv0.ServiceHost) bool { return h.Id == in.Node.Id },
		)
		if i < 0 {
			return text
		}

		h := out.Hosts[i]
		if h.Serving {
			return text + " It serves it now."
		}

		if missing := lacks(out, h); len(missing) > 0 {
			return text + " It cannot serve it yet:\n  " + strings.Join(missing, "\n  ")
		}

		if holder := nameHolder(out); holder != "" {
			return text + " Nothing serves it yet: " + holder
		}

		return text + serving(out)
	},
})

// serving says which node serves s.
func serving(s clientv0.Service) string {
	for _, h := range s.Hosts {
		if h.Serving {
			return " " + serviceHost(h) + " serves it now."
		}
	}

	return " No node serves it now."
}

var servicesWithdraw = command.New(command.Spec[serviceHostIn, clientv0.Service]{
	Name:  "withdraw",
	Short: "Take back the approval of a host",
	Long: `Take back the approval of a node for a Service, also one the policy
gave. Another approved node that offers the Service takes over; with none,
nobody reaches it.

The policy does not approve the node again until it stops offering the
Service and offers it anew. services approve does at any time. The command
asks first; --force does not ask.

With -o json the command prints the Service after the change.`,
	Example: []string{
		"headscale services withdraw grafana builder",
		"headscale services withdraw grafana 13 --force",
	},
	Confirm: func(_ command.Ctx, in serviceHostIn) (command.Prompt, error) {
		return command.Prompt{
			Question: "Withdraw " + node(in.Node) + " from " + service(in.Service) +
				"? Connections to the Service through it end.",
			Action: "withdraw " + node(in.Node) + " from " + service(in.Service),
		}, nil
	},
	Run: func(c command.Ctx, in serviceHostIn) (clientv0.Service, error) {
		return setServiceApproval(c, in, false)
	},
	Done: func(in serviceHostIn, out clientv0.Service, _ time.Time) string {
		return node(in.Node) + " withdrawn from " + service(out) + "." + serving(out)
	},
})

func setServiceApproval(
	c command.Ctx,
	in serviceHostIn,
	approved bool,
) (clientv0.Service, error) {
	return clientv0.Got(c.API.SetServiceApprovalWithResponse(
		c,
		in.Service.Name,
		in.Node.Id,
		clientv0.SetServiceApprovalBody{Approved: approved},
	))
}

var servicesDelete = command.New(command.Spec[serviceIn, command.NoOutput]{
	Name:  "delete",
	Short: "Delete a Service",
	Long: `Delete a Service with its approvals. Its name and its addresses are
free again, and a new Service of the same name may get others. The command
asks first; --force does not ask.

With -o json the command prints nothing; the exit code says it worked.`,
	Example: []string{
		"headscale services delete grafana",
		"headscale services delete grafana --force",
	},
	Aliases: []string{"rm"},
	Confirm: func(_ command.Ctx, in serviceIn) (command.Prompt, error) {
		return command.Prompt{
			Question: "Delete " + service(in.Service) +
				"? It loses its name and its addresses, and connections to it end.",
			Action: "delete " + service(in.Service),
		}, nil
	},
	Run: func(c command.Ctx, in serviceIn) (command.NoOutput, error) {
		return command.NoOutput{}, clientv0.Done(
			c.API.DeleteServiceWithResponse(c, in.Service.Name),
		)
	},
	Done: func(in serviceIn, _ command.NoOutput, _ time.Time) string {
		return service(in.Service) + " deleted."
	},
})
