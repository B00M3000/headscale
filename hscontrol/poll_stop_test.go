package hscontrol

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// endingResponseWriter is a response whose write ends at the worst moment:
// when the session's stop is about to set the deadline. Every write after the
// first blocks until then.
type endingResponseWriter struct {
	header http.Header
	writes atomic.Int64

	blocked     chan struct{}
	blockedOnce sync.Once
	release     chan struct{}
	releaseOnce sync.Once

	// returned is closed when the handler has returned.
	returned chan struct{}

	deadlines, lateDeadlines atomic.Int64
	undecided                atomic.Bool
}

func (w *endingResponseWriter) Header() http.Header { return w.header }
func (w *endingResponseWriter) WriteHeader(int)     {}
func (w *endingResponseWriter) Flush()              {}

func (w *endingResponseWriter) Write(data []byte) (int, error) {
	if w.writes.Add(1) > 1 {
		w.blockedOnce.Do(func() { close(w.blocked) })
		<-w.release
	}

	return len(data), nil
}

// SetWriteDeadline lets the write end and the handler go as far as it can:
// until it has returned, where net/http would panic, or until it waits for
// the stop. Both are final, so the outcome does not depend on timing.
func (w *endingResponseWriter) SetWriteDeadline(time.Time) error {
	w.deadlines.Add(1)
	w.releaseOnce.Do(func() { close(w.release) })

	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()

	timeout := time.After(30 * time.Second)

	for {
		select {
		case <-w.returned:
			w.lateDeadlines.Add(1)

			return nil
		case <-timeout:
			w.undecided.Store(true)

			return nil
		case <-tick.C:
			if endingHandlerWaitsForStop() {
				return nil
			}
		}
	}
}

// serveEndingHandler is the handler's goroutine. Its name finds it among all
// goroutines.
func (w *endingResponseWriter) serveEndingHandler(session *mapSession) {
	defer close(w.returned)

	session.serveLongPoll()
}

// sessionLock matches a map session that waits for a lock it takes itself,
// not one inside something it calls.
var sessionLock = regexp.MustCompile(
	`(?m)^sync\.\(\*Mutex\)\.Lock\(.*\n.*\n.*\.\(\*mapSession\)\.`,
)

func endingHandlerWaitsForStop() bool {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]

			break
		}

		buf = make([]byte, 2*len(buf))
	}

	for stack := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(stack, "serveEndingHandler") &&
			sessionLock.MatchString(stack) {
			return true
		}
	}

	return false
}

// registerStopTestNode registers a new node, as a client would.
func registerStopTestNode(t *testing.T, app *Headscale, authKey string) types.NodeView {
	t.Helper()

	nodeKey := key.NewNode()

	_, err := app.handleRegister(
		t.Context(),
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
			NodeKey:  nodeKey.Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "poll-stop-node"},
			Expiry:   time.Now().Add(24 * time.Hour),
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	node, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok)

	return node
}

func stopTestAuthKey(t *testing.T, app *Headscale) string {
	t.Helper()

	user := app.state.CreateUserForTest("poll-stop-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	return pak.Key
}

func stopTestMapRequest(node types.NodeView) tailcfg.MapRequest {
	return tailcfg.MapRequest{
		NodeKey: node.NodeKey(),
		Stream:  true,
		Version: tailcfg.CapabilityVersion(100),
	}
}

// TestStopSetsNoDeadlineAfterHandlerReturned deletes a node while a write to
// it is in flight, and ends that write between the stop seeing it and the
// stop setting its deadline. The handler must not return before the deadline
// is set: net/http panics on a deadline for a response that has ended, and
// the stop runs outside any handler, where a panic ends the process.
func TestStopSetsNoDeadlineAfterHandlerReturned(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	app.cfg.Tuning.NodeMapSessionBufferedChanSize = 30

	node := registerStopTestNode(t, app, stopTestAuthKey(t, app))

	writer := &endingResponseWriter{
		header:   make(http.Header),
		blocked:  make(chan struct{}),
		release:  make(chan struct{}),
		returned: make(chan struct{}),
	}
	session := app.newMapSession(t.Context(), stopTestMapRequest(node), writer, node)

	go writer.serveEndingHandler(session)

	session.ch <- &tailcfg.MapResponse{KeepAlive: true}

	select {
	case <-writer.blocked:
	case <-time.After(10 * time.Second):
		t.Fatal("expected a write to block")
	}

	cs, err := app.state.DeleteNode(node)
	require.NoError(t, err)
	// Stops the session on this goroutine, with the node's batcher lock held.
	app.Change(cs...)

	select {
	case <-writer.returned:
	case <-time.After(10 * time.Second):
		t.Fatal("the stopped session must end")
	}

	require.False(t, writer.undecided.Load(), "the handler neither returned nor waited")
	assert.Equal(
		t,
		int64(1),
		writer.deadlines.Load(),
		"test sanity: the stop must see the write in flight",
	)
	assert.Zero(
		t,
		writer.lateDeadlines.Load(),
		"a deadline was set on a response whose handler had returned",
	)
}

// slowDeadlineResponseWriter gives the handler time to return between a stop's
// decision to set the deadline and net/http's own response being asked for it,
// where [http.ResponseController] unwraps the response. Without it the race is
// too rare for a test.
type slowDeadlineResponseWriter struct {
	http.ResponseWriter

	// ended is done once the handler has returned.
	ended context.Context //nolint:containedctx
}

func (w slowDeadlineResponseWriter) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w slowDeadlineResponseWriter) Unwrap() http.ResponseWriter {
	select {
	case <-w.ended.Done():
		// net/http lets go of the response right after this.
		for range 1000 {
			runtime.Gosched()
		}
	case <-time.After(10 * time.Millisecond):
	}

	return w.ResponseWriter
}

// TestDeleteNodeDuringHTTP2Write deletes nodes over HTTP/2, as the Noise
// server serves them, each while updates are being written to it, so that
// stops meet writes that are just ending. With -race it also catches a
// deadline set while net/http ends the response. Every client keeps reading,
// so every stream must end cleanly.
func TestDeleteNodeDuringHTTP2Write(t *testing.T) {
	t.Parallel()

	const (
		rounds  = 100
		updates = 16
	)

	app := createTestApp(t)
	app.cfg.Tuning.NodeMapSessionBufferedChanSize = 2 * updates

	authKey := stopTestAuthKey(t, app)

	type served struct {
		node    types.NodeView
		session chan *mapSession
	}

	next := make(chan served, 1)

	srv := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s := <-next

			session := app.newMapSession(
				r.Context(),
				stopTestMapRequest(s.node),
				slowDeadlineResponseWriter{w, r.Context()},
				s.node,
			)
			s.session <- session

			session.serveLongPoll()
		}),
	)
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)

	h2c := new(http.Protocols)
	h2c.SetUnencryptedHTTP2(true)

	transport := &http.Transport{Protocols: h2c}
	t.Cleanup(transport.CloseIdleConnections)

	client := &http.Client{Transport: transport}

	round := func() {
		// Ends the request if the round fails, or closing srv would wait for it.
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		s := served{
			node:    registerStopTestNode(t, app, authKey),
			session: make(chan *mapSession, 1),
		}
		next <- s

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, nil)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err)

		defer resp.Body.Close()

		require.Equal(t, 2, resp.ProtoMajor)

		var size [4]byte

		_, err = io.ReadFull(resp.Body, size[:])
		require.NoError(t, err, "expected the initial map")

		read := make(chan error, 1)

		go func(body io.Reader) {
			_, err := io.Copy(io.Discard, body)
			read <- err
		}(resp.Body)

		// The state forgets the node first, so that nothing slow is left
		// between the writes and the stop.
		cs, err := app.state.DeleteNode(s.node)
		require.NoError(t, err)

		session := <-s.session
		for range updates {
			session.ch <- &tailcfg.MapResponse{Domain: "example.com"}
		}

		// Stop the session as soon as a write is in flight.
		for !session.writing.Load() && len(session.ch) > 0 {
			runtime.Gosched()
		}

		app.Change(cs...)

		select {
		case err := <-read:
			require.NoError(t, err, "a clean stop must end the stream, not reset it")
		case <-time.After(30 * time.Second):
			t.Fatal("deleting a node must end its stream")
		}
	}

	for range rounds {
		round()
	}
}
