package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

var errTestFetch = errors.New("bad answer")

// fakeNodes plays the nodes [serviceLists] asks: what they report, whether
// they are connected, and how they answer.
type fakeNodes struct {
	mu      sync.Mutex
	hashes  map[types.NodeID]string
	offline map[types.NodeID]bool
	asked   map[types.NodeID]int
	busy    int
	maxBusy int

	// answer is called without mu held.
	answer func(ctx context.Context, id types.NodeID) (ServiceList, error)
}

// startFakeNodes starts a [serviceLists] against nodes that answer with the
// hash they report, unless the test replaces answer before the first request.
func startFakeNodes(t *testing.T) (*fakeNodes, *serviceLists, func()) {
	t.Helper()

	f := &fakeNodes{
		hashes:  make(map[types.NodeID]string),
		offline: make(map[types.NodeID]bool),
		asked:   make(map[types.NodeID]int),
	}
	f.answer = func(_ context.Context, id types.NodeID) (ServiceList, error) {
		hash, _ := f.reported(id)

		return listOf(hash), nil
	}

	l := newServiceLists(types.ServicesConfig{Enabled: true}, f.reported)
	stop := l.start(
		func(id types.NodeID) bool {
			f.mu.Lock()
			defer f.mu.Unlock()

			return !f.offline[id]
		},
		f.fetch,
	)
	t.Cleanup(stop)

	return f, l, stop
}

// listOf is a list with one Service named after hash.
func listOf(hash string) ServiceList {
	return ServiceList{
		Hash: hash,
		Services: []*tailcfg.VIPService{
			{Name: tailcfg.ServiceName("svc:" + hash), Active: true},
		},
	}
}

func (f *fakeNodes) reported(id types.NodeID) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	hash, ok := f.hashes[id]

	return hash, ok
}

func (f *fakeNodes) fetch(ctx context.Context, id types.NodeID) (ServiceList, error) {
	f.mu.Lock()
	f.asked[id]++
	f.busy++
	f.maxBusy = max(f.maxBusy, f.busy)
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.busy--
		f.mu.Unlock()
	}()

	return f.answer(ctx, id)
}

func (f *fakeNodes) report(id types.NodeID, hash string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.hashes[id] = hash
}

func (f *fakeNodes) remove(id types.NodeID) {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.hashes, id)
}

func (f *fakeNodes) timesAsked(id types.NodeID) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.asked[id]
}

// hang is a node that never answers: a request ends with its timeout.
func hang(ctx context.Context) (ServiceList, error) {
	select {
	case <-ctx.Done():
		return ServiceList{}, ctx.Err()
	case <-time.After(c2nTimeout):
		return ServiceList{}, ErrC2NNoAnswer
	}
}

func requireList(t *testing.T, l *serviceLists, id types.NodeID, hash string) {
	t.Helper()

	got, ok := l.get(id)
	require.True(t, ok, "no list for node %d", id)
	require.Equal(t, listOf(hash), got)
}

func requireIdle(t *testing.T, l *serviceLists) {
	t.Helper()

	l.mu.Lock()
	defer l.mu.Unlock()

	require.Empty(t, l.asking, "nodes still being asked")
}

func TestServiceListsAskAndClear(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, l, _ := startFakeNodes(t)

		f.report(1, "a")
		l.request(1)
		synctest.Wait()
		requireList(t, l, 1, "a")
		require.Equal(t, 1, f.timesAsked(1))

		// What a reader gets is its own.
		got, _ := l.get(1)
		got.Services[0].Name = "svc:changed"

		requireList(t, l, 1, "a")

		f.report(1, "b")
		l.request(1)
		synctest.Wait()
		requireList(t, l, 1, "b")
		require.Equal(t, 2, f.timesAsked(1))

		f.report(1, "")
		l.request(1)
		synctest.Wait()

		_, ok := l.get(1)
		require.False(t, ok, "an empty hash clears the list")
		require.Equal(t, 2, f.timesAsked(1), "without asking")
		requireIdle(t, l)
	})
}

func TestServiceListsNodeWithoutStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, l, _ := startFakeNodes(t)
		f.offline[1] = true
		f.report(1, "a")
		l.request(1)
		time.Sleep(time.Hour) //nolint:forbidigo // the bubble's clock
		require.Zero(t, f.timesAsked(1))
		requireIdle(t, l)
	})
}

// TestServiceListsChangeInFlight: the answer to a request from before a
// change is dropped, and the node is asked again without a wait.
func TestServiceListsChangeInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, l, _ := startFakeNodes(t)
		release := make(chan struct{})
		f.answer = func(_ context.Context, id types.NodeID) (ServiceList, error) {
			hash, _ := f.reported(id)

			<-release

			return listOf(hash), nil
		}

		f.report(1, "old")
		l.request(1)
		synctest.Wait()

		f.report(1, "new")
		l.request(1)

		release <- struct{}{}

		synctest.Wait()

		_, ok := l.get(1)
		require.False(t, ok, "the old answer is dropped")
		require.Equal(t, 2, f.timesAsked(1), "asked again")

		close(release)
		synctest.Wait()
		requireList(t, l, 1, "new")
		requireIdle(t, l)
	})
}

// TestServiceListsClearedInFlight: a list that was cleared, or whose node was
// deleted, does not come back with an answer that was on its way.
func TestServiceListsClearedInFlight(t *testing.T) {
	for name, clearList := range map[string]func(*fakeNodes, *serviceLists){
		"empty hash": func(f *fakeNodes, l *serviceLists) {
			f.report(1, "")
			l.request(1)
		},
		"deleted": func(f *fakeNodes, l *serviceLists) {
			f.remove(1)
			l.forget(1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, l, _ := startFakeNodes(t)

				f.report(1, "a")
				l.request(1)
				synctest.Wait()
				requireList(t, l, 1, "a")

				release := make(chan struct{})
				f.answer = func(context.Context, types.NodeID) (ServiceList, error) {
					<-release

					return listOf("b"), nil
				}

				f.report(1, "b")
				l.request(1)
				synctest.Wait()
				clearList(f, l)
				close(release)
				synctest.Wait()

				_, ok := l.get(1)
				require.False(t, ok)
				require.Equal(t, 2, f.timesAsked(1))
				requireIdle(t, l)
			})
		})
	}
}

// TestServiceListsGiveUp: a node that never gives a usable answer is asked a
// few times and then left alone, its list as it was, until it reports again.
func TestServiceListsGiveUp(t *testing.T) {
	for name, bad := range map[string]func(context.Context) (ServiceList, error){
		"wrong hash": func(context.Context) (ServiceList, error) {
			return listOf("wrong"), nil
		},
		"empty hash": func(context.Context) (ServiceList, error) {
			return ServiceList{}, nil
		},
		"bad answer": func(context.Context) (ServiceList, error) {
			return ServiceList{}, errTestFetch
		},
		"no answer": hang,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, l, _ := startFakeNodes(t)

				f.report(1, "a")
				l.request(1)
				synctest.Wait()

				good := f.answer
				f.answer = func(ctx context.Context, _ types.NodeID) (ServiceList, error) {
					return bad(ctx)
				}

				f.report(1, "b")
				l.request(1)
				time.Sleep(time.Hour) //nolint:forbidigo // the bubble's clock
				require.Equal(t, 1+maxServiceTries, f.timesAsked(1))
				requireList(t, l, 1, "a")
				requireIdle(t, l)

				f.answer = good

				l.request(1)
				synctest.Wait()
				requireList(t, l, 1, "b")
			})
		})
	}
}

// TestServiceListsRetry: one lost answer does not leave the list outdated.
func TestServiceListsRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, l, _ := startFakeNodes(t)
		f.answer = func(ctx context.Context, id types.NodeID) (ServiceList, error) {
			if f.timesAsked(id) == 1 {
				return hang(ctx)
			}

			return listOf("a"), nil
		}

		f.report(1, "a")
		l.request(1)
		//nolint:forbidigo // the bubble's clock
		time.Sleep(c2nTimeout + serviceRetryDelay)
		synctest.Wait()
		requireList(t, l, 1, "a")
		require.Equal(t, 2, f.timesAsked(1))
	})
}

// TestServiceListsLimit: more nodes than may be asked at once, the first of
// which never answer, all get their turn.
func TestServiceListsLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const nodes = 5 * maxServiceAsks

		f, l, _ := startFakeNodes(t)
		f.answer = func(ctx context.Context, id types.NodeID) (ServiceList, error) {
			if id <= maxServiceAsks {
				return hang(ctx)
			}

			time.Sleep(time.Millisecond) //nolint:forbidigo // the bubble's clock

			hash, _ := f.reported(id)

			return listOf(hash), nil
		}

		for id := types.NodeID(1); id <= nodes; id++ {
			f.report(id, fmt.Sprintf("n%d", id))
			l.request(id)

			if id == maxServiceAsks {
				synctest.Wait()
			}
		}

		//nolint:forbidigo // the bubble's clock
		time.Sleep(c2nTimeout + serviceRetryDelay)

		for id := types.NodeID(maxServiceAsks + 1); id <= nodes; id++ {
			requireList(t, l, id, fmt.Sprintf("n%d", id))
		}

		f.mu.Lock()
		defer f.mu.Unlock()

		require.Equal(t, maxServiceAsks, f.maxBusy)
	})
}

// TestServiceListsStop: stop ends requests in flight, waits and retries at
// once, and nothing is asked after it.
func TestServiceListsStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, l, stop := startFakeNodes(t)
		f.answer = func(ctx context.Context, id types.NodeID) (ServiceList, error) {
			if id%2 == 0 {
				return ServiceList{}, errTestFetch
			}

			return hang(ctx)
		}

		for id := types.NodeID(1); id <= 4*maxServiceAsks; id++ {
			f.report(id, "a")
			l.request(id)
		}

		synctest.Wait()

		before := time.Now()

		stop()
		require.Zero(t, time.Since(before))

		f.report(1000, "a")
		l.request(1000)
		synctest.Wait()
		require.Zero(t, f.timesAsked(1000))
	})
}

func TestServiceListsOff(t *testing.T) {
	l := newServiceLists(types.ServicesConfig{}, func(types.NodeID) (string, bool) {
		t.Error("read a hash")

		return "a", true
	})
	require.Nil(t, l)

	stop := l.start(nil, nil)

	l.request(1)
	l.forget(1)
	stop()

	_, ok := l.get(1)
	require.False(t, ok)
}

// serviceJSON is an answer with n Services of p ports each.
func serviceJSON(t *testing.T, n, p int) string {
	t.Helper()

	res := tailcfg.C2NVIPServicesResponse{ServicesHash: "a"}

	for i := range n {
		svc := &tailcfg.VIPService{
			Name: tailcfg.ServiceName(fmt.Sprintf("svc:s%d", i)),
		}

		for j := range p {
			port := uint16(j + 1) //nolint:gosec // small
			svc.Ports = append(svc.Ports, tailcfg.ProtoPortRange{
				Proto: 6,
				Ports: tailcfg.PortRange{First: port, Last: port},
			})
		}

		res.VIPServices = append(res.VIPServices, svc)
	}

	body, err := json.Marshal(res)
	require.NoError(t, err)

	return string(body)
}

func TestParseServiceList(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\n\r\n"

	one := func(service string) string {
		return ok + `{"VIPServices":[` + service + `],"ServicesHash":"a"}`
	}

	tests := []struct {
		name    string
		raw     string
		want    []*tailcfg.VIPService
		wantErr error
	}{
		{
			name: "as the client answers",
			raw: one(
				`{"Name":"svc:web","Ports":["tcp:443","tcp:8000-8001"],"Active":true},
				{"Name":"svc:new","Ports":null,"Active":true},
				{"Name":"svc:tun","Ports":["*"],"Active":false}`,
			),
			want: []*tailcfg.VIPService{
				{
					Name: "svc:web",
					Ports: []tailcfg.ProtoPortRange{
						{Proto: 6, Ports: tailcfg.PortRange{First: 443, Last: 443}},
						{Proto: 6, Ports: tailcfg.PortRange{First: 8000, Last: 8001}},
					},
					Active: true,
				},
				{
					Name:   "svc:new",
					Active: true,
				},
				{
					Name:  "svc:tun",
					Ports: []tailcfg.ProtoPortRange{{Ports: tailcfg.PortRangeAny}},
				},
			},
		},
		{
			name: "none",
			raw:  ok + `{"ServicesHash":"a"}`,
		},
		{
			name: "most services",
			raw:  ok + serviceJSON(t, maxNodeServices, 0),
		},
		{
			name: "most ports",
			raw:  ok + serviceJSON(t, 1, maxServicePorts),
		},

		{
			name:    "no answer",
			raw:     "",
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "not HTTP",
			raw:     "\x00\xff\r\n\r\n",
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "error status",
			raw:     "HTTP/1.1 404 Not Found\r\n\r\n" + `{"ServicesHash":"a"}`,
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "cut off",
			raw:     "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n" + `{"ServicesHash":"a"}`,
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "no JSON",
			raw:     ok,
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "broken JSON",
			raw:     ok + `{"VIPServices":[{`,
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "wrong type",
			raw:     ok + `{"VIPServices":{}}`,
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "broken port",
			raw:     one(`{"Name":"svc:web","Ports":["tcp:http"]}`),
			wantErr: ErrC2NBadAnswer,
		},
		{
			name:    "port out of range",
			raw:     one(`{"Name":"svc:web","Ports":["tcp:65536"]}`),
			wantErr: ErrC2NBadAnswer,
		},

		{
			name:    "null service",
			raw:     one(`null`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "null port",
			raw:     one(`{"Name":"svc:web","Ports":[null]}`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "no name",
			raw:     one(`{"Active":true}`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "no prefix",
			raw:     one(`{"Name":"web"}`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "two labels",
			raw:     one(`{"Name":"svc:web.example"}`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "long name",
			raw:     one(`{"Name":"svc:` + strings.Repeat("a", 64) + `"}`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "duplicate",
			raw:     one(`{"Name":"svc:web"},{"Name":"svc:web"}`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "duplicate in another case",
			raw:     one(`{"Name":"svc:web"},{"Name":"svc:Web"}`),
			wantErr: errServicesInvalid,
		},
		{
			name:    "too many services",
			raw:     ok + serviceJSON(t, maxNodeServices+1, 0),
			wantErr: errServicesInvalid,
		},
		{
			name:    "too many ports",
			raw:     ok + serviceJSON(t, 1, maxServicePorts+1),
			wantErr: errServicesInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				"http://headscale/vip-services",
				nil,
			)
			require.NoError(t, err)

			got, err := parseServiceList([]byte(tt.raw), req)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				require.Zero(t, got)

				return
			}

			require.NoError(t, err)
			require.Equal(t, "a", got.Hash)

			if tt.want != nil {
				require.Equal(t, tt.want, got.Services)
			}
		})
	}
}

func FuzzParseServiceList(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\n\r\n" +
		`{"VIPServices":[{"Name":"svc:web","Ports":["tcp:443"]}],"ServicesHash":"a"}`))
	f.Add([]byte("HTTP/1.1 200 OK\r\n\r\n" + `{"VIPServices":[null]}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := parseServiceList(raw, &http.Request{Method: http.MethodGet})
		if err != nil {
			assert.Zero(t, got)

			return
		}

		assert.NoError(t, validateServices(got.Services))
	})
}

func TestServicesHashChanged(t *testing.T) {
	hash := func(h string) *tailcfg.Hostinfo { return &tailcfg.Hostinfo{ServicesHash: h} }

	assert.False(t, servicesHashChanged(nil, nil))
	assert.False(t, servicesHashChanged(hash("a"), nil), "a request without a Hostinfo")
	assert.False(t, servicesHashChanged(nil, hash("")))
	assert.False(t, servicesHashChanged(hash("a"), hash("a")))
	assert.True(t, servicesHashChanged(nil, hash("a")))
	assert.True(t, servicesHashChanged(hash("a"), hash("b")))
	assert.True(t, servicesHashChanged(hash("a"), hash("")))
}

// TestStateForgetsServicesOfDeletedNodes covers each way a node is deleted.
func TestStateForgetsServicesOfDeletedNodes(t *testing.T) {
	for name, remove := range map[string]func(*State, types.NodeView) error{
		"DeleteNode": func(s *State, n types.NodeView) error {
			_, err := s.DeleteNode(n)

			return err
		},
		"DeleteNodeIf": func(s *State, n types.NodeView) error {
			_, err := s.DeleteNodeIf(n.ID(), "")

			return err
		},
		"DeleteUserIf": func(s *State, n types.NodeView) error {
			_, _, err := s.DeleteUserIf(n.TypedUserID(), true, false, "")

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			s.services = newServiceLists(
				types.ServicesConfig{Enabled: true},
				s.nodeStore.servicesHash,
			)
			s.services.lists[id] = listOf("a")

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)
			require.NoError(t, remove(s, node))

			_, ok = s.NodeServices(id)
			require.False(t, ok)
		})
	}
}

// TestRequestNodeServicesWire holds the request a node gets: a GET without a
// body, sent over c2n.
func TestRequestNodeServicesWire(t *testing.T) {
	_, s, id := persistTestSetup(t)
	s.services = newServiceLists(
		types.ServicesConfig{Enabled: true},
		s.nodeStore.servicesHash,
	)

	_, ok := s.nodeStore.UpdateNode(id, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{ServicesHash: "a"}
	})
	require.True(t, ok)

	sent := make(chan *tailcfg.PingRequest, 1)
	stop := s.StartServiceLists(
		func(types.NodeID) bool { return true },
		func(cs ...change.Change) { sent <- cs[0].PingRequest },
	)
	t.Cleanup(stop)

	s.RequestNodeServices(id)

	ping := <-sent
	require.Equal(t, "c2n", ping.Types)
	require.True(
		t,
		strings.HasPrefix(string(ping.Payload), "GET /vip-services HTTP/1.1\r\n"),
		"%s",
		ping.Payload,
	)

	u, err := url.Parse(ping.URL)
	require.NoError(t, err)
	require.True(t, s.CompleteC2N(
		u.Query().Get("id"),
		[]byte("HTTP/1.1 200 OK\r\n\r\n"+serviceJSON(t, 1, 1)),
	))
	require.Eventually(t, func() bool {
		list, ok := s.NodeServices(id)

		return ok && list.Hash == "a" && len(list.Services) == 1
	}, 5*time.Second, time.Millisecond)
}
