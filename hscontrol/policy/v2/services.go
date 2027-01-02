package v2

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/tailscale/hujson"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// Tailscale Services in the policy: `svc:name` as a destination of an ACL, a
// grant and a policy test, and `autoApprovers.services`. The policy knows a
// Service by name only. Which Services exist, and their addresses, is an
// input beside users and nodes, see [PolicyManager.SetServices]; one that
// does not exist resolves to nothing.

const servicePrefix = "svc:"

var (
	ErrServiceInvalid = errors.New("invalid name of a Service")
	// ErrServiceNotAllowed is a Service anywhere but as a destination.
	ErrServiceNotAllowed = errors.New(
		"a Service can only be a destination: in dst of acls, in dst of grants without via, and in accept and deny of tests",
	)
	ErrServiceApproverTag = errors.New(
		"a tag in place of the Service's name is not supported; name each Service, as in svc:web",
	)
	ErrServiceApproverKey = errors.New(
		"must be the name of a Service, as in svc:web",
	)
	ErrServiceApproverTwice = errors.New(
		"names a Service that is already listed: upper and lower case are the same",
	)

	errTestServiceUnknown = errors.New(
		"there is no such Service, or Services are turned off",
	)
)

// Services are the Services that exist with their addresses, by name in
// lower case.
type Services map[tailcfg.ServiceName][]netip.Addr

// Service is a Tailscale Service as an alias, in lower case. It stands for
// the addresses of the Service itself, never for its hosts.
type Service string

func isService(str string) bool {
	return strings.HasPrefix(str, servicePrefix)
}

func parseService(str string) (*Service, error) {
	s := Service(strings.ToLower(str))

	err := s.Validate()
	if err != nil {
		return nil, err
	}

	return &s, nil
}

func (s *Service) Validate() error {
	err := tailcfg.ServiceName(*s).Validate()
	if err != nil {
		return fmt.Errorf("%w %q: %w", ErrServiceInvalid, string(*s), err)
	}

	return nil
}

func (s *Service) UnmarshalJSON(b []byte) error {
	parsed, err := unmarshalPointer(b, parseService)
	if err != nil {
		return err
	}

	*s = *parsed

	return nil
}

func (s *Service) String() string { return string(*s) }

// Resolve returns the addresses of the Service, and none, without an error,
// when it does not exist: a policy may name a Service before it is created
// and after it is deleted.
func (s *Service) Resolve(
	pol *Policy,
	users types.Users,
	nodes views.Slice[types.NodeView],
) (ResolvedAddresses, error) {
	return newNodeAddresses(s.resolve(pol, users, nodes))
}

func (s *Service) resolve(
	pol *Policy,
	_ types.Users,
	_ views.Slice[types.NodeView],
) (*netipx.IPSet, error) {
	var ips netipx.IPSetBuilder

	if pol != nil {
		for _, ip := range pol.services[tailcfg.ServiceName(*s)] {
			ips.Add(ip)
		}
	}

	return ips.IPSet()
}

// withServices returns a copy of pol whose Services resolve to services; as
// for [Policy.withNodesByTag], pol itself stays what is hashed.
func (pol *Policy) withServices(services Services) *Policy {
	if pol == nil || len(services) == 0 {
		return pol
	}

	cp := *pol
	cp.services = services

	return &cp
}

// NamesServices reports whether pol names a Service as a destination.
func (pol *Policy) NamesServices() bool { return len(pol.namedServices()) > 0 }

// withoutMissingServices returns dsts without the Services that have no
// address: a grant of capabilities gets a rule for each of its destinations,
// also for one that resolves to nothing.
func (pol *Policy) withoutMissingServices(dsts Aliases) Aliases {
	missing := func(a Alias) bool {
		s, ok := a.(*Service)

		return ok && len(pol.services[tailcfg.ServiceName(*s)]) == 0
	}

	if !slices.ContainsFunc(dsts, missing) {
		return dsts
	}

	return slices.DeleteFunc(slices.Clone(dsts), missing)
}

// namedServices returns every Service pol names as a destination, tests
// included.
func (pol *Policy) namedServices() []tailcfg.ServiceName {
	if pol == nil {
		return nil
	}

	var names []tailcfg.ServiceName

	pol.walkNames(func(v any) {
		if s, ok := v.(*Service); ok {
			names = append(names, tailcfg.ServiceName(*s))
		}
	})

	slices.Sort(names)

	return slices.Compact(names)
}

// Option sets an optional input of [NewPolicyManager].
type Option func(*PolicyManager)

// WithServices sets the Services that exist. Without it there are none.
func WithServices(services Services) Option {
	return func(pm *PolicyManager) { pm.services = services }
}

// SetServices replaces the Services that exist, and reports whether that
// changed what the policy compiles to. It compiles the policy again only if
// it names a Service whose addresses differ. On an error the Services before
// it stay. The caller must not change services afterwards.
func (pm *PolicyManager) SetServices(services Services) (bool, error) {
	if pm == nil {
		return false, nil
	}

	pm.mu.Lock()
	defer pm.mu.Unlock()

	prev := pm.services
	pm.services = services

	if !slices.ContainsFunc(pm.pol.namedServices(), func(n tailcfg.ServiceName) bool {
		return !slices.Equal(prev[n], services[n])
	}) {
		return false, nil
	}

	changed, err := pm.updateLocked()
	if err != nil {
		pm.services = prev

		return false, err
	}

	return changed, nil
}

// NodeCanHostService reports whether autoApprovers.services lets node host
// the Service called name, in any case, without an approval by hand. Only a
// tagged node can: a user, a group and autogroup:member match none, as a
// tagged node has no user. It says nothing of the node's expiry or approval.
func (pm *PolicyManager) NodeCanHostService(
	node types.NodeView,
	name tailcfg.ServiceName,
) bool {
	if pm == nil || !node.Valid() || !node.IsTagged() {
		return false
	}

	pm.mu.RLock()
	defer pm.mu.RUnlock()

	if pm.pol == nil {
		return false
	}

	return slices.ContainsFunc(
		pm.pol.AutoApprovers.Services[Service(strings.ToLower(string(name)))],
		func(a AutoApprover) bool {
			switch a := a.(type) {
			case *Tag:
				return node.HasTag(string(*a))
			case *AutoGroup:
				return a.Is(AutoGroupTagged)
			default:
				return false
			}
		},
	)
}

// ServiceApprovers are the auto approvers of each Service.
type ServiceApprovers map[Service]AutoApprovers

func (sa *ServiceApprovers) UnmarshalJSON(b []byte) error {
	var raw map[string][]string

	err := json.Unmarshal(b, &raw, policyJSONOpts...)
	if err != nil {
		return err
	}

	*sa = make(ServiceApprovers, len(raw))

	for _, key := range slices.Sorted(maps.Keys(raw)) {
		at := fmt.Sprintf("autoApprovers.services[%q]", key)

		switch {
		case isTag(key):
			return fmt.Errorf("%s: %w", at, ErrServiceApproverTag)
		case !isService(key):
			return fmt.Errorf("%s: %w", at, ErrServiceApproverKey)
		}

		svc, err := parseService(key)
		if err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}

		if _, ok := (*sa)[*svc]; ok {
			return fmt.Errorf("%s: %w", at, ErrServiceApproverTwice)
		}

		approvers := make(AutoApprovers, len(raw[key]))
		for i, s := range raw[key] {
			approvers[i], err = parseServiceApprover(s)
			if err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
		}

		(*sa)[*svc] = approvers
	}

	return nil
}

// parseServiceApprover takes what Tailscale documents for an auto approver,
// which is the autogroups too; those of a role do not exist here.
func parseServiceApprover(s string) (AutoApprover, error) {
	if !isAutoGroup(s) {
		return parseAutoApprover(s)
	}

	ag := AutoGroup(s)

	err := ag.Validate()
	if err != nil {
		return nil, err
	}

	if !ag.CanBeAutoApprover() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidAutoApprover, s)
	}

	return &ag, nil
}

// CanBeAutoApprover is for autoApprovers.services only.
func (ag *AutoGroup) CanBeAutoApprover() bool {
	return ag.Is(AutoGroupMember) || ag.Is(AutoGroupTagged)
}

// validateServices refuses a Service everywhere but as a destination, and an
// approver of a Service that is not defined. What the decoder refuses before
// a policy gets here is [misplacedService]'s, and the source of a policy test
// is [resolveTestSource]'s, so that it stops no server from starting.
func (pol *Policy) validateServices() []error {
	var errs []error

	refuse := func(a Alias, format string, args ...any) {
		if _, ok := a.(*Service); ok {
			path := strings.Split(fmt.Sprintf(format, args...), "/")
			errs = append(errs, serviceNotAllowed(a.String(), path))
		}
	}

	for i, acl := range pol.ACLs {
		for j, a := range acl.Sources {
			refuse(a, "acls/%d/src/%d", i, j)
		}
	}

	for i, g := range pol.Grants {
		for j, a := range g.Sources {
			refuse(a, "grants/%d/src/%d", i, j)
		}

		// Via steers traffic to a node that routes it; a Service has hosts.
		if len(g.Via) > 0 {
			for j, a := range g.Destinations {
				refuse(a, "grants/%d/dst/%d", i, j)
			}
		}
	}

	for i, na := range pol.NodeAttrs {
		for j, a := range na.Targets {
			refuse(a, "nodeAttrs/%d/target/%d", i, j)
		}
	}

	for i, ssh := range pol.SSHs {
		for j, a := range ssh.Sources {
			refuse(a, "ssh/%d/src/%d", i, j)
		}

		for j, a := range ssh.Destinations {
			refuse(a, "ssh/%d/dst/%d", i, j)
		}
	}

	for i, t := range pol.SSHTests {
		refuse(t.Src, "sshTests/%d/src", i)

		for j, a := range t.Dst {
			refuse(a, "sshTests/%d/dst/%d", i, j)
		}
	}

	for _, svc := range slices.Sorted(maps.Keys(pol.AutoApprovers.Services)) {
		for _, a := range pol.AutoApprovers.Services[svc] {
			var err error

			switch a := a.(type) {
			case *Group:
				err = pol.Groups.Contains(a)
			case *Tag:
				err = pol.TagOwners.Contains(a)
			}

			if err != nil {
				errs = append(errs, err)
			}
		}
	}

	return errs
}

// serviceNotAllowed is the refusal of entry at path in the policy's text.
func serviceNotAllowed(entry string, path []string) *placedError {
	var place strings.Builder

	for i, step := range path {
		_, err := strconv.Atoi(step)

		switch {
		case i == 0:
			place.WriteString(step)
		case err == nil:
			place.WriteString("[" + step + "]")
		default:
			place.WriteString("." + step)
		}
	}

	return &placedError{
		err:     fmt.Errorf("%s: %q: %w", place.String(), entry, ErrServiceNotAllowed),
		message: fmt.Sprintf("%s: %q: %v", place.String(), entry, ErrServiceNotAllowed),
		pointer: "/" + strings.Join(path, "/"),
	}
}

// Where the decoder reads a name that is no alias, and refuses a Service with
// words that do not say what it is: as a value, and as a name of a member.
var (
	noServiceValues = []string{
		"groups/*/*",
		"hosts/*",
		"tagOwners/*/*",
		"grants/*/via/*",
		"autoApprovers/routes/*/*",
		"autoApprovers/exitNode/*",
		"autoApprovers/services/*/*",
	}
	noServiceNames = []string{
		"groups/*",
		"hosts/*",
		"tagOwners/*",
		"autoApprovers/routes/*",
	}
)

// misplacedService explains a decode error of the policy b that a Service in
// a wrong place leads to; nil when none is in one.
func misplacedService(b []byte) error {
	at := func(path []string, refs []string) bool {
		return slices.ContainsFunc(
			refs,
			func(ref string) bool { return pathIs(path, ref) },
		)
	}

	text := readPolicyText(b)

	for _, tv := range text.values {
		var entry string

		if lit, ok := tv.v.Value.(hujson.Literal); ok && lit.Kind() == '"' &&
			at(tv.path, noServiceValues) {
			entry = strings.TrimSpace(lit.String())
		}

		// A user's name may hold any prefix.
		if !isService(entry) || isUser(entry) {
			entry = ""

			if at(tv.path, noServiceNames) {
				entry = tv.path[len(tv.path)-1]
			}
		}

		if !isService(entry) {
			continue
		}

		// By its line: a pointer would have to spell each name as b does.
		placed := serviceNotAllowed(entry, tv.path)
		placed.pointer = ""
		placed.line, placed.column = lineColumn(b, tv.v.StartOffset)

		return placed
	}

	return nil
}

// standInServices returns every Service pol names, each with addresses that
// neither pol nor one of nodes has, for [CheckPolicy].
func standInServices(pol *Policy, nodes types.Nodes) Services {
	free4, free6 := freeStandIns(pol)

	for _, n := range nodes {
		for _, ip := range n.IPs() {
			free4.Remove(ip)
			free6.Remove(ip)
		}
	}

	// The builders hold only valid prefixes, so they cannot fail.
	set4, _ := free4.IPSet()
	set6, _ := free6.IPSet()
	next4, next6 := standInAddrs(set4), standInAddrs(set6)
	services := make(Services)

	for _, name := range pol.namedServices() {
		for _, ip := range []*netip.Addr{next4(), next6()} {
			if ip != nil {
				services[name] = append(services[name], *ip)
			}
		}
	}

	return services
}
