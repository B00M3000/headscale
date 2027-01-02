package state

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/util/set"
)

var (
	// ErrServicesDisabled is a write while services.enabled is not set.
	ErrServicesDisabled = errors.New("services are not enabled")
	ErrServiceNotFound  = errors.New("service not found")
	ErrServiceExists    = errors.New("service already exists")
	ErrServiceInvalid   = errors.New("invalid service")
	// ErrServiceNameTaken is a name that a node or an extra DNS record has.
	ErrServiceNameTaken = errors.New("name is in use but is not a service")
	// ErrServiceHostInvalid is a node that cannot be approved as a host.
	ErrServiceHostInvalid = errors.New("node cannot be identified by a machine key")
)

var (
	errPortNotTCP         = errors.New("has a port that is not TCP")
	errDisplayNameTooLong = errors.New("has a display name longer than 64 characters")
	errTextHasNUL         = errors.New("has a NUL character in its text")
)

// ServiceNameTakenError is [ErrServiceNameTaken] by a node.
type ServiceNameTakenError struct {
	error

	Node types.NodeID
}

func (e *ServiceNameTakenError) Unwrap() error { return e.error }

// logService is the log field of a Service's name.
const logService = "service.name"

// Service is a Tailscale Service that is defined. The caller owns it.
type Service struct {
	types.Service

	// NameHolder is who has the Service's name instead of it, such as "node
	// 7", and "" when the Service has it. A Service without its name must not
	// be sent to nodes or get a certificate: the name leads to the holder.
	// The Service has it back as soon as the holder gives it up.
	NameHolder string

	// Hosts are the nodes approved to host the Service, in order. An
	// approval says nothing of the node's tags or expiry.
	Hosts []types.NodeID

	// AutoHosts are those of Hosts that autoApprovers.services approved; an
	// admin approved the others.
	AutoHosts []types.NodeID
}

// CreateService is [State.DefineService] for a Service of a name and ports.
func (s *State) CreateService(
	name tailcfg.ServiceName,
	ports []tailcfg.ProtoPortRange,
) (Service, error) {
	return s.DefineService(types.Service{Name: name, Ports: ports})
}

// DefineService defines a Service, with an address of each configured family
// and its name reserved. The ID, addresses and times of def do not count.
// Other errors than those of saving are [ErrServicesDisabled],
// [ErrServiceInvalid], [ErrServiceExists], [ErrServiceNameTaken] and
// [hsdb.ErrCouldNotAllocateIP].
func (s *State) DefineService(def types.Service) (Service, error) {
	svc, err := s.serviceStore.create(def)
	if err != nil {
		return Service{}, err
	}

	// Nodes may have offered it already.
	s.autoApproveServices()
	s.serviceAddressesChanged(svc.IPs())

	if now, ok := s.GetService(svc.Name); ok && now.ID == svc.ID {
		svc = now
	}

	return svc, nil
}

// GetService returns the Service called name, in any case.
func (s *State) GetService(name tailcfg.ServiceName) (Service, bool) {
	return s.serviceStore.get(name)
}

// ListServices returns every Service, by name.
func (s *State) ListServices() []Service {
	return s.serviceStore.list()
}

// UpdateService replaces the ports of a Service.
func (s *State) UpdateService(
	name tailcfg.ServiceName,
	ports []tailcfg.ProtoPortRange,
) (Service, error) {
	return s.EditService(name, func(svc *types.Service) error {
		svc.Ports, svc.PortsUnchecked = ports, false

		return nil
	})
}

// EditService changes a Service as edit does, which gets a copy of it. No
// other write comes between, and an error of edit is returned and changes
// nothing. The ID, name, addresses and times of a Service never change.
func (s *State) EditService(
	name tailcfg.ServiceName,
	edit func(*types.Service) error,
) (Service, error) {
	svc, err := s.serviceStore.update(name, edit)
	if err != nil {
		return Service{}, err
	}

	s.servicesChanged()

	return svc, nil
}

// DeleteService removes a Service and its approvals, and frees its name and
// addresses.
func (s *State) DeleteService(name tailcfg.ServiceName) error {
	svc, holder, err := s.serviceStore.remove(name)
	if err != nil {
		return err
	}

	// A node with the name of a Service may not have a certificate for it.
	// Now it may, and its own DNS config says so.
	if holder != 0 {
		s.selfRefreshMu.Lock()
		s.selfRefresh = append(s.selfRefresh, holder)
		s.selfRefreshMu.Unlock()
	}

	s.serviceAddressesChanged(svc.IPs())

	return nil
}

// ApproveServiceHost lets the node host the Service, as an admin decides:
// also when autoApprovers approved it before.
func (s *State) ApproveServiceHost(name tailcfg.ServiceName, id types.NodeID) error {
	err := s.serviceStore.approve(name, id)
	if err != nil {
		return err
	}

	s.servicesChanged()

	return nil
}

// WithdrawServiceHost ends an approval, by an admin or automatic. Nothing
// approves the node for the Service again until an admin does, or the node
// stops offering the Service and offers it anew. It is no error when the node
// was not approved.
func (s *State) WithdrawServiceHost(name tailcfg.ServiceName, id types.NodeID) error {
	err := s.serviceStore.withdraw(name, id)
	if err != nil {
		return err
	}

	// A node that does not offer the Service now has stopped already.
	s.settleServiceOffers(id)
	s.servicesChanged()

	return nil
}

// forgetServiceNodes drops what Services know of deleted nodes. Call it after
// they left the NodeStore.
func (s *State) forgetServiceNodes(ids ...types.NodeID) {
	s.services.forget(ids...)
	s.serviceStore.forget(ids...)
}

// isExtraRecord reports whether label is the name of an extra DNS record.
func isExtraRecord(cfg *types.Config, label string) bool {
	return cfg.DNSConfig.BaseDomain != "" &&
		cfg.HasExtraRecord(label+"."+cfg.DNSConfig.BaseDomain)
}

// serviceStore holds the Services that are defined: in the database of
// Services, and in memory for every read. A nil serviceStore, as with
// services.enabled off, holds none and refuses writes.
//
// A name is reserved by the NodeStore's writer goroutine, which also gives
// nodes their names, so a name never has two owners. The allocator does the
// same for addresses.
type serviceStore struct {
	cfg     *types.Config
	db      *hsdb.ServicesDB
	ipAlloc *hsdb.IPAllocator
	nodes   *NodeStore
	// polMan compiles rules to the addresses of Services.
	polMan policy.PolicyManager

	// lists is what nodes offer, and hosts who serves each Service, by its
	// ID; see [serviceStore.serve]. Only the NodeStore's writer uses hosts.
	lists *serviceLists
	hosts map[uint64]hostHistory

	// failover is what the choice of a host needs beside that.
	failover

	// heldLabels are the labels of Services that a node has instead, as
	// [serviceStore.place] last found them.
	heldLabels atomic.Pointer[map[string]bool]

	// writeMu makes each write one step, from its checks to memory.
	writeMu sync.Mutex

	// mu guards the fields below. The NodeStore's writer takes it, so never
	// wait for a NodeStore write with it held.
	mu sync.RWMutex
	// labels are the DNS labels no node may take: those of byLabel, and that
	// of a Service being created.
	labels  set.Set[string]
	byLabel map[string]*storedService
}

type storedService struct {
	types.Service

	// approvals is what was decided about each node, withdrawals included.
	approvals map[types.NodeID]types.ServiceApproval
}

func newStoredService(svc types.Service) *storedService {
	return &storedService{
		Service:   svc,
		approvals: make(map[types.NodeID]types.ServiceApproval),
	}
}

// openServiceStore loads the Services of cfg, if they are enabled, and
// reserves their addresses. nodes is every node. Nodes may have joined while
// Services were off: a node keeps an address it took from a Service, which
// gets another one.
func openServiceStore(
	cfg *types.Config,
	db *hsdb.HSDatabase,
	ipAlloc *hsdb.IPAllocator,
	nodes types.Nodes,
) (_ *serviceStore, err error) {
	if !cfg.Services.Enabled {
		return nil, nil //nolint:nilnil // a nil serviceStore is one that is off
	}

	sdb, err := hsdb.OpenServicesDB(cfg, db)
	if err != nil {
		return nil, err
	}

	defer func() {
		if err != nil {
			_ = sdb.Close()
		}
	}()

	services, approvals, err := sdb.Load()
	if err != nil {
		return nil, err
	}

	err = settleAddresses(sdb, ipAlloc, services, nodes)
	if err != nil {
		return nil, err
	}

	approvals, err = settleApprovals(sdb, approvals, nodes)
	if err != nil {
		return nil, err
	}

	l := &serviceStore{
		cfg:     cfg,
		db:      sdb,
		ipAlloc: ipAlloc,
		labels:  make(set.Set[string], len(services)),
		byLabel: make(map[string]*storedService, len(services)),
	}

	for _, svc := range services {
		label := svc.Name.WithoutPrefix()
		stored := newStoredService(svc)

		for _, a := range approvals {
			if a.ServiceID == svc.ID {
				stored.approvals[a.NodeID] = a
			}
		}

		l.labels.Add(label)
		l.byLabel[label] = stored
	}

	return l, nil
}

// settleAddresses reserves the addresses of services. It replaces one that a
// node has, and adds one of a family that was configured since. Any other
// stays, also when it is outside the configured ranges now, as a node's does.
func settleAddresses(
	db *hsdb.ServicesDB,
	ipAlloc *hsdb.IPAllocator,
	services []types.Service,
	nodes types.Nodes,
) error {
	holders := make(map[netip.Addr]types.NodeID, 2*len(nodes))

	for _, node := range nodes {
		for _, ip := range node.IPs() {
			holders[ip] = node.ID
		}
	}

	stored := make([][]netip.Addr, len(services))

	// Every address that stays is reserved before the first new one is
	// allocated.
	for i := range services {
		svc := &services[i]
		stored[i] = svc.IPs()

		for _, ip := range []**netip.Addr{&svc.IPv4, &svc.IPv6} {
			if *ip == nil {
				continue
			}

			id, taken := holders[**ip]
			if !taken {
				ipAlloc.Reserve(**ip)

				continue
			}

			log.Warn().
				Str(logService, svc.Name.String()).
				Stringer(zf.Address, **ip).
				Uint64(zf.NodeID, id.Uint64()).
				Msg("a node has the address of a service, which gets another one")

			*ip = nil
		}
	}

	var changed []*types.Service

	for i := range services {
		svc := &services[i]

		err := ipAlloc.Fill(svc)
		if err != nil {
			// No reason to keep every node from connecting. The next start
			// tries again.
			log.Error().
				Err(err).
				Str(logService, svc.Name.String()).
				Msg("service stays without an address")
		}

		if slices.Equal(stored[i], svc.IPs()) {
			continue
		}

		changed = append(changed, svc)

		log.Info().
			Str(logService, svc.Name.String()).
			Any("old.addresses", stored[i]).
			Any("new.addresses", svc.IPs()).
			Msg("addresses of a service changed")
	}

	if len(changed) == 0 {
		return nil
	}

	err := db.Update(changed...)
	if err != nil {
		return fmt.Errorf("saving new addresses of services: %w", err)
	}

	return nil
}

// settleApprovals removes the approvals of nodes that are gone, or whose ID
// is another machine's now, and returns the others.
func settleApprovals(
	db *hsdb.ServicesDB,
	approvals []types.ServiceApproval,
	nodes types.Nodes,
) ([]types.ServiceApproval, error) {
	machines := make(map[types.NodeID]key.MachinePublic, len(nodes))
	for _, node := range nodes {
		machines[node.ID] = node.MachineKey
	}

	kept := make([]types.ServiceApproval, 0, len(approvals))

	for _, a := range approvals {
		machine, exists := machines[a.NodeID]
		if exists && machine == a.MachineKey {
			kept = append(kept, a)

			continue
		}

		err := db.DeleteApproval(a.ServiceID, a.NodeID)
		if err != nil {
			return nil, fmt.Errorf("removing an approval of a service: %w", err)
		}

		log.Warn().
			Uint64("service.id", a.ServiceID).
			Uint64(zf.NodeID, a.NodeID.Uint64()).
			Bool("node.exists", exists).
			Msg("removed the approval to host a service: it was given to another machine")
	}

	return kept, nil
}

// use sets the NodeStore and the policy manager, once, before the State is
// shared. The policy manager has the Services already.
func (l *serviceStore) use(nodes *NodeStore, polMan policy.PolicyManager) {
	if l == nil {
		return
	}

	l.nodes, l.polMan = nodes, polMan
	l.cfg.SetServiceLabels(l.reserves)
	l.cfg.SetHostableServices(l.hostable)
}

func (l *serviceStore) close() error {
	if l == nil {
		return nil
	}

	// A write that runs finishes first.
	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	return l.db.Close()
}

// reserves reports whether label belongs to a Service, so that no node may
// take it. A node that has it already, from when Services were off, keeps it.
func (l *serviceStore) reserves(label string) bool {
	if l == nil {
		return false
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	return l.labels.Contains(strings.ToLower(label))
}

// serviceLabel checks a name and returns its DNS label, in lower case.
func (l *serviceStore) serviceLabel(name tailcfg.ServiceName) (string, error) {
	err := name.Validate()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrServiceInvalid, err)
	}

	label := strings.ToLower(name.WithoutPrefix())

	// As for a node, the full name must fit too.
	err = types.ValidateGivenName(label, l.cfg.DNSConfig.BaseDomain)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrServiceInvalid, err)
	}

	return label, nil
}

func (l *serviceStore) create(def types.Service) (_ Service, err error) {
	if l == nil {
		return Service{}, ErrServicesDisabled
	}

	name := def.Name

	label, err := l.serviceLabel(name)
	if err != nil {
		return Service{}, err
	}

	err = validateDefinition(def)
	if err != nil {
		return Service{}, fmt.Errorf("%w: %s %w", ErrServiceInvalid, name, err)
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	err = l.claim(label)
	if err != nil {
		return Service{}, fmt.Errorf("%s: %w", name, err)
	}

	svc := definition(def)
	svc.Name = tailcfg.ServiceName("svc:" + label)

	defer func() {
		if err != nil {
			l.release(label)
			l.ipAlloc.FreeIPs(svc.IPs())
		}
	}()

	svc.IPv4, svc.IPv6, err = l.ipAlloc.Next()
	if err != nil {
		return Service{}, fmt.Errorf("allocating addresses for %s: %w", svc.Name, err)
	}

	err = l.db.Create(&svc)
	if err != nil {
		return Service{}, fmt.Errorf("saving %s: %w", svc.Name, err)
	}

	l.mu.Lock()
	l.byLabel[label] = newStoredService(svc)
	l.mu.Unlock()

	// On an error, which is logged, rules go without the Service: that gives
	// less access than the policy says, never more.
	_ = l.updatePolicy()

	// The name was free when it was claimed.
	return Service{Service: svc.Clone()}, nil
}

// definition is a copy of the fields of def that an admin sets. Its ports are
// never nil, which would be stored as NULL.
func definition(def types.Service) types.Service {
	return types.Service{
		Ports:          append([]tailcfg.ProtoPortRange{}, def.Ports...),
		PortsUnchecked: def.PortsUnchecked,
		DisplayName:    def.DisplayName,
		Comment:        def.Comment,
		Annotations:    maps.Clone(def.Annotations),
	}
}

// validateDefinition checks the fields of def that an admin sets, but its
// name.
func validateDefinition(def types.Service) error {
	err := validatePorts(def.Ports)
	if err != nil {
		return err
	}

	for _, p := range def.Ports {
		if p.Proto != int(ipproto.TCP) {
			return errPortNotTCP
		}
	}

	if utf8.RuneCountInString(def.DisplayName) > types.MaxServiceDisplayName {
		return errDisplayNameTooLong
	}

	// PostgreSQL stores no text with one. Annotations are stored as JSON,
	// which escapes it.
	if strings.ContainsRune(def.DisplayName+def.Comment, 0) {
		return errTextHasNUL
	}

	return nil
}

// claim reserves label for a Service, in the NodeStore's writer, so that no
// node takes it between the check and the reservation.
func (l *serviceStore) claim(label string) error {
	var taken error

	err := l.nodes.inWriter(func(nodes map[types.NodeID]types.Node) {
		if l.reserves(label) {
			taken = ErrServiceExists

			return
		}

		if isExtraRecord(l.cfg, label) {
			taken = fmt.Errorf("%w: it is an extra DNS record", ErrServiceNameTaken)

			return
		}

		for id, node := range nodes {
			if strings.EqualFold(node.GivenName, label) {
				taken = &ServiceNameTakenError{
					error: fmt.Errorf("%w: node %d has it", ErrServiceNameTaken, id),
					Node:  id,
				}

				return
			}
		}

		l.mu.Lock()
		l.labels.Add(label)
		l.mu.Unlock()
	})

	return cmp.Or(err, taken)
}

// release undoes claim.
func (l *serviceStore) release(label string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.labels.Delete(label)
	delete(l.byLabel, label)
}

// lookup returns the Service called name, if there is one. Only a caller that
// holds writeMu may use it after another write.
func (l *serviceStore) lookup(name tailcfg.ServiceName) (*storedService, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	svc, ok := l.byLabel[strings.ToLower(name.WithoutPrefix())]

	return svc, ok
}

// find is [serviceStore.lookup] for an admin, who is told when there is none.
func (l *serviceStore) find(name tailcfg.ServiceName) (*storedService, error) {
	svc, ok := l.lookup(name)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServiceNotFound, name)
	}

	return svc, nil
}

func (l *serviceStore) get(name tailcfg.ServiceName) (Service, bool) {
	if l == nil {
		return Service{}, false
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	svc, ok := l.byLabel[strings.ToLower(name.WithoutPrefix())]
	if !ok {
		return Service{}, false
	}

	return l.describe(svc, l.nodeNames()), true
}

func (l *serviceStore) list() []Service {
	if l == nil {
		return nil
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	names := l.nodeNames()
	services := make([]Service, 0, len(l.byLabel))

	for _, label := range slices.Sorted(maps.Keys(l.byLabel)) {
		services = append(services, l.describe(l.byLabel[label], names))
	}

	return services
}

// nodeNames returns the node that has each name.
func (l *serviceStore) nodeNames() map[string]types.NodeID {
	nodes := l.nodes.ListNodes()
	names := make(map[string]types.NodeID, nodes.Len())

	for _, node := range nodes.All() {
		names[strings.ToLower(node.GivenName())] = node.ID()
	}

	return names
}

// describe returns a copy of svc for a caller, under mu.
func (l *serviceStore) describe(
	svc *storedService,
	nodeNames map[string]types.NodeID,
) Service {
	out := Service{Service: svc.Clone()}
	label := svc.Name.WithoutPrefix()

	if id, ok := nodeNames[label]; ok {
		out.NameHolder = fmt.Sprintf("node %d", id)
	} else if isExtraRecord(l.cfg, label) {
		out.NameHolder = "an extra DNS record"
	}

	for id, a := range svc.approvals {
		// The check of the key is what keeps an approval from a node that
		// has the ID of the one it was given to.
		node, ok := l.nodes.GetNode(id)
		if !ok || node.MachineKey() != a.MachineKey || a.Withdrawn {
			continue
		}

		out.Hosts = append(out.Hosts, id)
		if a.Auto {
			out.AutoHosts = append(out.AutoHosts, id)
		}
	}

	slices.Sort(out.Hosts)
	slices.Sort(out.AutoHosts)

	return out
}

func (l *serviceStore) update(
	name tailcfg.ServiceName,
	edit func(*types.Service) error,
) (Service, error) {
	if l == nil {
		return Service{}, ErrServicesDisabled
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	svc, err := l.find(name)
	if err != nil {
		return Service{}, err
	}

	edited := svc.Clone()

	err = edit(&edited)
	if err != nil {
		return Service{}, err
	}

	err = validateDefinition(edited)
	if err != nil {
		return Service{}, fmt.Errorf("%w: %s %w", ErrServiceInvalid, svc.Name, err)
	}

	updated := definition(edited)
	updated.ID, updated.Name = svc.ID, svc.Name
	updated.IPv4, updated.IPv6 = svc.IPv4, svc.IPv6
	updated.CreatedAt = svc.CreatedAt

	err = l.db.Update(&updated)
	if err != nil {
		return Service{}, fmt.Errorf("saving %s: %w", svc.Name, err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	svc.Service = updated

	return l.describe(svc, l.nodeNames()), nil
}

// remove returns the Service it removed, and the node that had its name
// instead of it, or 0.
func (l *serviceStore) remove(
	name tailcfg.ServiceName,
) (types.Service, types.NodeID, error) {
	if l == nil {
		return types.Service{}, 0, ErrServicesDisabled
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	svc, err := l.find(name)
	if err != nil {
		return types.Service{}, 0, err
	}

	err = l.db.Delete(svc.ID)
	if err != nil {
		return types.Service{}, 0, fmt.Errorf("deleting %s: %w", svc.Name, err)
	}

	label := svc.Name.WithoutPrefix()
	l.release(label)

	// Freed only once no rule and no host has them: the next node could get
	// one.
	err = l.updatePolicy()
	l.settleHosts()

	if err == nil {
		l.ipAlloc.FreeIPs(svc.IPs())
	}

	return svc.Service, l.nodeNames()[label], nil
}

func (l *serviceStore) approve(name tailcfg.ServiceName, id types.NodeID) error {
	if l == nil {
		return ErrServicesDisabled
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	svc, err := l.find(name)
	if err != nil {
		return err
	}

	// A delete of the node that comes after this check waits in forget for
	// writeMu, and then removes the approval.
	node, ok := l.nodes.GetNode(id)
	if !ok {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	machine := node.MachineKey()
	if machine.IsZero() {
		return fmt.Errorf("%w: %d", ErrServiceHostInvalid, id)
	}

	return l.saveApproval(svc, types.ServiceApproval{NodeID: id, MachineKey: machine})
}

// saveApproval stores a for svc. The caller holds writeMu.
func (l *serviceStore) saveApproval(svc *storedService, a types.ServiceApproval) error {
	a.ServiceID = svc.ID

	err := l.db.SaveApproval(&a)
	if err != nil {
		return fmt.Errorf(
			"saving the approval of node %d for %s: %w",
			a.NodeID,
			svc.Name,
			err,
		)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	svc.approvals[a.NodeID] = a

	return nil
}

func (l *serviceStore) withdraw(name tailcfg.ServiceName, id types.NodeID) error {
	if l == nil {
		return ErrServicesDisabled
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	svc, err := l.find(name)
	if err != nil {
		return err
	}

	// A node that is gone hosts nothing.
	node, ok := l.nodes.GetNode(id)
	if !ok || node.MachineKey().IsZero() {
		return nil
	}

	// Without an approval too: an expired node, say, would get an automatic
	// one later.
	machine := node.MachineKey()
	if a := svc.approvals[id]; a.Withdrawn && a.MachineKey == machine {
		return nil
	}

	return l.saveApproval(
		svc,
		types.ServiceApproval{NodeID: id, MachineKey: machine, Withdrawn: true},
	)
}

// forget removes the approvals of deleted nodes.
func (l *serviceStore) forget(ids ...types.NodeID) {
	if l == nil {
		return
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	l.mu.Lock()

	var approved []types.NodeID

	for _, id := range ids {
		found := false

		for _, svc := range l.byLabel {
			_, ok := svc.approvals[id]
			found = found || ok

			delete(svc.approvals, id)
		}

		if found {
			approved = append(approved, id)
		}
	}

	l.mu.Unlock()

	// Most nodes host nothing, and a delete should not wait for a write then.
	if len(approved) == 0 {
		return
	}

	err := l.db.ForgetNodes(approved...)
	if err != nil {
		// The nodes are gone, and no other node gets their IDs. The next start
		// removes the rows.
		log.Error().
			Err(err).
			Any("node.ids", approved).
			Msg("removing the approvals of deleted nodes to host services")
	}
}

// warnLostNames logs the Services whose name something else has: a node that
// took it while Services were off, or an extra DNS record that was added
// since. Only an admin can tell which of the two should have it.
func (l *serviceStore) warnLostNames() {
	for _, svc := range l.list() {
		if svc.NameHolder == "" {
			continue
		}

		log.Warn().
			Str(logService, svc.Name.String()).
			Str("holder", svc.NameHolder).
			Msg("service is without its name until the holder gives it up; rename or remove one of them")
	}
}

// inWriter runs fn in the writer goroutine, where no node gets or changes its
// name meanwhile. nodes includes the writes before it; fn must not change it.
func (s *NodeStore) inWriter(fn func(nodes map[types.NodeID]types.Node)) error {
	w := work{op: runInWriter, run: fn, result: make(chan struct{})}

	nodeStoreQueueDepth.Inc()
	defer nodeStoreQueueDepth.Dec()

	select {
	case s.writeQueue <- w:
	case <-s.stopped:
		return ErrNodeStoreStopped
	}

	<-w.result

	return nil
}
