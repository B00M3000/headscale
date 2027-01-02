package dns

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/juanfont/headscale/hscontrol/dns/dnstest"
	"github.com/stretchr/testify/require"
)

// TestChallengesLimitWithServices: each Service a node may host adds one value
// to what it may have pending, whatever name it uses it for; a rename adds
// none, and a Service withdrawn takes its one back at once.
func TestChallengesLimitWithServices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		present := func(services int, name string) error {
			return c.PresentFor(
				context.Background(),
				Owner{ID: testOwner, Services: services},
				name,
				"value",
			)
		}
		service := func(i int) string {
			return fmt.Sprintf("_acme-challenge.svc-%d.ts.example.com.", i)
		}

		const services = 6

		// An order for each Service, and all a node has without them.
		for i := range services {
			require.NoError(t, present(services, service(i)))
		}

		for i := range maxChallengesPerNode - 1 {
			require.NoError(t, present(services, fmt.Sprintf("own-%d", i)))
		}

		// With one Service less the node is at its limit already.
		require.ErrorIs(t, present(services-1, testName), ErrTooManyChallenges)
		require.NoError(t, present(services, testName))

		// A name of its own choice brings nothing.
		require.ErrorIs(t, present(services, renamedName), ErrTooManyChallenges)
		require.ErrorIs(t, present(0, renamedName), ErrTooManyChallenges)

		// A retry of a pending order is none too many.
		require.NoError(t, present(services, service(0)))

		// Nor does another node pay for it.
		require.NoError(
			t,
			c.Present(context.Background(), testOwner+1, renamedName, "other"),
		)
	})
}

// TestChallengesWaitingWithServices: the calls of a host for all its Services
// may wait for the nameservers side by side.
func TestChallengesWaitingWithServices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const services = 6

		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		release := make(chan struct{})
		c.wait = func(context.Context, string, string) error {
			<-release

			return nil
		}

		owner := Owner{ID: testOwner, Services: services}
		done := make(chan error, services+maxChallengesPerNode)

		for i := range cap(done) {
			go func() {
				done <- c.PresentFor(
					context.Background(),
					owner,
					fmt.Sprintf("_acme-challenge.svc-%d.ts.example.com.", i),
					"value",
				)
			}()
		}

		synctest.Wait()
		require.ErrorIs(
			t,
			c.PresentFor(context.Background(), owner, testName, "value"),
			ErrTooManyChallenges,
		)
		close(release)

		for range cap(done) {
			require.NoError(t, <-done)
		}
	})
}
