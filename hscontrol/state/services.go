package state

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
	"tailscale.com/util/set"
)

const (
	// maxServiceAsks bounds how many nodes are asked for their Services at
	// once; the others wait their turn.
	maxServiceAsks = 16

	// maxServiceTries bounds the requests one event, a connect or a new
	// hash, leads to when the node gives no usable answer.
	maxServiceTries = 3

	// serviceRetryDelay is the wait before the second try; it doubles.
	serviceRetryDelay = time.Second

	// maxNodeServices and maxServicePorts bound the Services of a node and
	// the port ranges of a Service. The answer as a whole is bounded too, by
	// the handler that receives it.
	maxNodeServices = 256
	maxServicePorts = 64
)

var (
	errServicesInvalid = errors.New("invalid list of services")
	errTooManyPorts    = errors.New("has more port ranges than the limit")
	errEmptyPortRange  = errors.New("has an empty port range")
	errServicesStale   = errors.New("list of services is not the one the node reports")
	// errServicesNotAsked is a node that there is no reason to ask now: it
	// is gone, offline, or reports no Services. Its next report asks again.
	errServicesNotAsked = errors.New("node is offline or reports no services")
)

// ServiceList is the Tailscale Services a node offers, as it answered them.
// The node controls every field; they are checked for form only.
type ServiceList struct {
	// Hash is the [tailcfg.Hostinfo.ServicesHash] the list belongs to. While
	// the node is asked for a newer list, it differs from the node's.
	Hash     string
	Services []*tailcfg.VIPService
}

// NodeServices returns the list of Services the node last answered, and
// whether there is one. The caller owns it.
func (s *State) NodeServices(id types.NodeID) (ServiceList, bool) {
	return s.services.get(id)
}

// RequestNodeServices asks the node for its Services in the background, or
// forgets them if it reports none. Call it once the node has a map stream
// that can carry the request.
func (s *State) RequestNodeServices(id types.NodeID) {
	s.services.request(id)
}

// StartServiceLists lets nodes be asked for their Services until the returned
// stop, which ends the requests in flight and waits for them. connected is
// whether a node has a live map stream, and send delivers a change to it. It
// does nothing unless services.enabled is set.
func (s *State) StartServiceLists(
	connected func(types.NodeID) bool,
	send func(...change.Change),
) func() {
	s.sendServices.Store(&send)

	stopFailover := s.startServiceFailover()
	stopLists := s.services.start(
		connected,
		func(ctx context.Context, id types.NodeID) (ServiceList, error) {
			raw, req, err := s.sendC2N(ctx, id, http.MethodGet, "/vip-services", send)
			if err != nil {
				return ServiceList{}, err
			}

			return parseServiceList(raw, req)
		},
	)

	return func() {
		// First: the nodes that now leave one by one say nothing of who
		// serves after the restart.
		stopFailover()
		stopLists()
	}
}

// serviceLists asks nodes which Services they offer and keeps the answers, in
// memory only. A nil serviceLists, as with services.enabled off, does nothing.
//
// A node is asked by one goroutine at a time. It keeps an answer only if its
// hash is the newest the node reported, which it checks under mu. A report
// reaches the NodeStore before [serviceLists.request] takes mu, so a list that
// a later report cleared or outdated cannot come back.
type serviceLists struct {
	// reported returns the newest hash the node reported, and false if there
	// is no such node.
	reported func(types.NodeID) (string, bool)

	// connected and fetch are set by start.
	connected func(types.NodeID) bool
	fetch     func(context.Context, types.NodeID) (ServiceList, error)

	// settled is called, on a goroutine of its own and without mu, when a node
	// answered its newest list, or reported that it offers nothing.
	settled func(types.NodeID)

	// slots holds one entry for each request in flight.
	slots chan struct{}
	wg    sync.WaitGroup

	mu sync.Mutex
	// ctx is nil until start, and done after stop.
	ctx   context.Context //nolint:containedctx // the lifetime of the goroutines
	lists map[types.NodeID]ServiceList
	// heard holds the nodes that reported since the start to offer nothing,
	// which leaves no list.
	heard set.Set[types.NodeID]
	// asking holds the nodes that have a goroutine. Its channel tells the
	// goroutine that the node reported again.
	asking map[types.NodeID]chan struct{}
}

func newServiceLists(
	cfg types.ServicesConfig,
	reported func(types.NodeID) (string, bool),
) *serviceLists {
	if !cfg.Enabled {
		return nil
	}

	return &serviceLists{
		reported: reported,
		settled:  func(types.NodeID) {},
		slots:    make(chan struct{}, maxServiceAsks),
		lists:    make(map[types.NodeID]ServiceList),
		heard:    make(set.Set[types.NodeID]),
		asking:   make(map[types.NodeID]chan struct{}),
	}
}

// onSettled sets settled, once, before start.
func (l *serviceLists) onSettled(settled func(types.NodeID)) {
	if l != nil {
		l.settled = settled
	}
}

// offered returns the Services the node offers by its newest report, in lower
// case, each with whether it is active: a host that drains a Service still
// lists it. ok is false when that is not known, as before the node answered.
// A node that is offline offers what it last did.
func (l *serviceLists) offered(id types.NodeID) (map[tailcfg.ServiceName]bool, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	hash, ok := l.reported(id)
	if !ok {
		return nil, false
	}

	if hash == "" {
		return nil, true
	}

	list, ok := l.lists[id]
	if !ok || list.Hash != hash {
		return nil, false
	}

	offered := make(map[tailcfg.ServiceName]bool, len(list.Services))
	for _, svc := range list.Services {
		offered[tailcfg.ServiceName(strings.ToLower(string(svc.Name)))] = svc.Active
	}

	return offered, true
}

func (l *serviceLists) start(
	connected func(types.NodeID) bool,
	fetch func(context.Context, types.NodeID) (ServiceList, error),
) func() {
	if l == nil {
		return func() {}
	}

	ctx, cancel := context.WithCancel(context.Background())

	l.mu.Lock()
	l.ctx, l.connected, l.fetch = ctx, connected, fetch
	l.mu.Unlock()

	return func() {
		// Under mu, so no request adds to wg once Wait runs.
		l.mu.Lock()
		cancel()
		l.mu.Unlock()

		l.wg.Wait()
	}
}

func (l *serviceLists) get(id types.NodeID) (ServiceList, bool) {
	if l == nil {
		return ServiceList{}, false
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	list, ok := l.lists[id]
	if !ok {
		return ServiceList{}, false
	}

	services := make([]*tailcfg.VIPService, len(list.Services))
	for i, svc := range list.Services {
		services[i] = svc.Clone()
	}

	return ServiceList{Hash: list.Hash, Services: services}, true
}

// forget drops the lists of deleted nodes. Call it after they left the
// NodeStore, so that an answer still on its way is dropped too.
func (l *serviceLists) forget(ids ...types.NodeID) {
	if l == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	for _, id := range ids {
		delete(l.lists, id)
		l.heard.Delete(id)
	}
}

// request is [State.RequestNodeServices].
//
//nolint:contextcheck // the goroutine outlives the map request that starts it
func (l *serviceLists) request(id types.NodeID) {
	if l == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	running := l.ctx != nil && l.ctx.Err() == nil

	hash, ok := l.reported(id)
	if !ok || hash == "" {
		delete(l.lists, id)
		l.heard.Add(id)

		// Not here: settled waits for other writes, and the caller may be
		// about to send the node its first map.
		if ok && running {
			l.wg.Go(func() { l.settled(id) })
		}

		return
	}

	if !running {
		return
	}

	if again, ok := l.asking[id]; ok {
		select {
		case again <- struct{}{}:
		default:
		}

		return
	}

	again := make(chan struct{}, 1)
	l.asking[id] = again

	ctx := l.ctx
	l.wg.Go(func() { l.ask(ctx, id, again) })
}

// ask asks the node until it gives a usable answer, there is no reason to ask
// any more, or it has had [maxServiceTries] since its last report.
func (l *serviceLists) ask(
	ctx context.Context,
	id types.NodeID,
	again <-chan struct{},
) {
	for try := 1; ; try++ {
		err := l.askOnce(ctx, id)
		if err == nil {
			l.settled(id)

			return
		}

		if l.giveUp(id, try, again, err) {
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-again:
			try = 0
		case <-time.After(serviceRetryDelay << (try - 1)):
		}
	}
}

// askOnce sends the node one request and keeps its answer. Without an error
// the node is no longer in asking.
func (l *serviceLists) askOnce(ctx context.Context, id types.NodeID) error {
	select {
	case l.slots <- struct{}{}:
		defer func() { <-l.slots }()
	case <-ctx.Done():
		return ctx.Err()
	}

	hash, ok := l.reported(id)
	if !ok || hash == "" || !l.connected(id) {
		return errServicesNotAsked
	}

	list, err := l.fetch(ctx, id)
	if err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// Not the hash from before the request: the node may have changed its
	// Services since.
	hash, ok = l.reported(id)
	if !ok || hash == "" {
		return errServicesNotAsked
	}

	if list.Hash != hash {
		return errServicesStale
	}

	l.lists[id] = list
	delete(l.asking, id)

	return nil
}

// giveUp reports whether to stop asking the node after err, and then takes it
// out of asking. A report that came meanwhile always gets its own tries.
func (l *serviceLists) giveUp(
	id types.NodeID,
	try int,
	again <-chan struct{},
	err error,
) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	over := try >= maxServiceTries || errors.Is(err, errServicesNotAsked)
	if !over || len(again) > 0 {
		return false
	}

	delete(l.asking, id)

	if !errors.Is(err, errServicesNotAsked) {
		log.Info().
			Uint64(zf.NodeID, id.Uint64()).
			Str(zf.Reason, cleanClientText(err.Error())).
			Msg("node gave no usable list of its services")
	}

	return true
}

// servicesHash returns the newest [tailcfg.Hostinfo.ServicesHash] of the node,
// and false if there is none: no such node, or one that reported nothing yet.
func (s *NodeStore) servicesHash(id types.NodeID) (string, bool) {
	node, ok := s.GetNode(id)
	if !ok || !node.Valid() {
		return "", false
	}

	if hi := node.Hostinfo(); hi.Valid() {
		return hi.ServicesHash(), true
	}

	// It has not reported anything.
	return "", false
}

// parseServiceList reads the node's raw answer to "GET /vip-services". A list
// with anything wrong in it is refused as a whole.
func parseServiceList(raw []byte, req *http.Request) (ServiceList, error) {
	res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req)
	if err != nil {
		return ServiceList{}, fmt.Errorf("%w: reading: %w", ErrC2NBadAnswer, err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return ServiceList{}, fmt.Errorf(
			"%w: status %d",
			ErrC2NBadAnswer,
			res.StatusCode,
		)
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return ServiceList{}, fmt.Errorf("%w: reading: %w", ErrC2NBadAnswer, err)
	}

	var answer tailcfg.C2NVIPServicesResponse

	err = json.Unmarshal(body, &answer)
	if err != nil {
		return ServiceList{}, fmt.Errorf("%w: decoding: %w", ErrC2NBadAnswer, err)
	}

	err = validateServices(answer.VIPServices)
	if err != nil {
		return ServiceList{}, err
	}

	return ServiceList{Hash: answer.ServicesHash, Services: answer.VIPServices}, nil
}

func validateServices(services []*tailcfg.VIPService) error {
	if len(services) > maxNodeServices {
		return fmt.Errorf(
			"%w: %d services, limit %d",
			errServicesInvalid,
			len(services),
			maxNodeServices,
		)
	}

	seen := make(set.Set[string], len(services))

	for _, svc := range services {
		if svc == nil {
			return fmt.Errorf("%w: null entry", errServicesInvalid)
		}

		err := svc.Name.Validate()
		if err != nil {
			return fmt.Errorf("%w: %w", errServicesInvalid, err)
		}

		// The name becomes a DNS name, where case does not count.
		name := strings.ToLower(svc.Name.String())
		if seen.Contains(name) {
			return fmt.Errorf("%w: %s is listed twice", errServicesInvalid, name)
		}

		seen.Add(name)

		err = validatePorts(svc.Ports)
		if err != nil {
			return fmt.Errorf("%w: %s %w", errServicesInvalid, name, err)
		}
	}

	return nil
}

func validatePorts(ports []tailcfg.ProtoPortRange) error {
	if len(ports) > maxServicePorts {
		return fmt.Errorf("%w %d: %d", errTooManyPorts, maxServicePorts, len(ports))
	}

	// A null in the JSON leaves a range that holds no port.
	for _, p := range ports {
		if p.Ports.Last == 0 || p.Ports.First > p.Ports.Last {
			return errEmptyPortRange
		}
	}

	return nil
}
