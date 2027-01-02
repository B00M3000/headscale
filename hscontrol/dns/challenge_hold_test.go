package dns

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/dns/dnstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// maxHold is the longest a value may be held back.
	maxHold = ChallengeTTL + caLookupDelay
	// serviceName is a name that several nodes order a certificate for.
	serviceName = "_acme-challenge.web.ts.example.com."
)

// present publishes value for owner at serviceName and returns how long that
// took.
func present(t *testing.T, c *Challenges, owner uint64, value string) time.Duration {
	t.Helper()

	start := time.Now()

	err := c.Present(context.Background(), owner, serviceName, value)
	assert.NoError(t, err) //nolint:testifylint // also called from goroutines

	return time.Since(start)
}

// TestChallengesHostsOrderAtOnce: the holds of the hosts of one Service do
// not add up.
func TestChallengesHostsOrderAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		const hosts = 10

		took := make(chan time.Duration, hosts)

		for i := range uint64(hosts) {
			go func() {
				took <- present(t, c, i+1, fmt.Sprintf("value-%d", i))
			}()
		}

		for range hosts {
			assert.LessOrEqual(t, <-took, maxHold)
		}
	})
}

// TestChallengesResendAndCancel: a host that resends two values in turn, and
// goes away each time, does not hold another host back any longer.
func TestChallengesResendAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		present(t, c, testOwner, "value-0")

		for i := range 40 {
			ctx, cancel := context.WithTimeout(
				context.Background(),
				100*time.Millisecond,
			)
			_ = c.Present(ctx, testOwner, serviceName, fmt.Sprintf("value-%d", i%2))

			cancel()
		}

		assert.LessOrEqual(t, present(t, c, testOwner+1, "other"), maxHold)
	})
}

// TestChallengesRetryKeepsHold: a host that gave up while it was held back, and
// comes again, gets the hold it had, whatever was shown meanwhile.
func TestChallengesRetryKeepsHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		start := time.Now()

		present(t, c, testOwner, "value-1")

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		require.ErrorIs(
			t,
			c.Present(ctx, testOwner+1, serviceName, "value-2"),
			context.DeadlineExceeded,
		)

		present(t, c, testOwner, "value-1")
		present(t, c, testOwner+1, "value-2")
		assert.Equal(t, maxHold, time.Since(start))
	})
}

// TestChallengesResentValueStillHolds: a CA may have looked up a value that was
// shown a moment ago, also when it was resent since.
func TestChallengesResentValueStillHolds(t *testing.T) {
	for _, answered := range []bool{true, false} {
		t.Run(fmt.Sprintf("answered=%t", answered), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newTestChallenges(&dnstest.Provider{})
				defer c.Close(t.Context())

				shown := time.Now()

				present(t, c, testOwner, "value-1")
				time.Sleep(time.Second) //nolint:forbidigo // synctest fake clock

				wait := c.wait
				if !answered {
					c.wait = func(context.Context, string, string) error {
						return context.Canceled
					}
				}

				err := c.Present(
					context.Background(),
					testOwner,
					serviceName,
					"value-1",
				)
				assert.Equal(t, answered, err == nil)

				c.wait = wait

				present(t, c, testOwner+1, "value-2")
				assert.GreaterOrEqual(t, time.Since(shown), maxHold)
			})
		})
	}
}

// TestChallengesHoldsForUnansweredValue: a client that was cut off finds its
// value in the DNS later and asks the CA without another request, so its value
// counts like one that was shown just now.
func TestChallengesHoldsForUnansweredValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		present(t, c, testOwner, "value-1")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		require.ErrorIs(
			t,
			c.Present(ctx, testOwner+1, serviceName, "value-2"),
			context.DeadlineExceeded,
		)

		// Long after value-1 was last looked up.
		time.Sleep(5 * time.Minute) //nolint:forbidigo // synctest fake clock
		assert.Equal(t, maxHold, present(t, c, testOwner+2, "value-3"))
	})
}

// TestChallengesGoneClientIsUnanswered: a client that is gone was not answered,
// also when nothing held its value back.
func TestChallengesGoneClientIsUnanswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		for range 50 {
			require.ErrorIs(
				t,
				c.Present(ctx, testOwner, serviceName, "value-1"),
				context.Canceled,
			)
		}
	})
}

// TestChallengesHoldsForValueAboutToBeShown: of two hosts that order at once,
// the second is held although the first has no answer yet, and not the first.
func TestChallengesHoldsForValueAboutToBeShown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestChallenges(&dnstest.Provider{})
		defer c.Close(t.Context())

		c.wait = func(_ context.Context, _, value string) error {
			if value == "first" {
				time.Sleep(time.Second) //nolint:forbidigo // synctest fake clock
			}

			return nil
		}

		first := make(chan time.Duration)

		go func() { first <- present(t, c, testOwner, "first") }()

		synctest.Wait()

		second := make(chan time.Duration)

		go func() { second <- present(t, c, testOwner+1, "second") }()

		assert.Equal(t, time.Second, <-first)
		assert.Equal(t, maxHold, <-second)
	})
}

// TestChallengesHoldsForOlderClients: a client from 1.107 on waits before it
// asks the CA. An older client does not, so it can meet what the CA cached for
// the other at the end of that wait, however late it orders.
func TestChallengesHoldsForOlderClients(t *testing.T) {
	// The CA's last lookup for the first host, and the end of its cache.
	const (
		looked = clientSettle + caLookupDelay
		cached = looked + ChallengeTTL
	)

	for _, tt := range []struct {
		name  string
		owner uint64
		after time.Duration
		want  time.Duration
	}{
		{"before the lookup, which then finds it", testOwner + 1, time.Second, maxHold},
		{"just after the lookup", testOwner + 1, looked, cached - looked},
		{"before the cache ends", testOwner + 1, cached - time.Second, time.Second},
		{"after the cache ended", testOwner + 1, cached, 0},
		{"the same node, whose client waits again", testOwner, looked, maxHold - looked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newTestChallenges(&dnstest.Provider{})
				defer c.Close(t.Context())

				present(t, c, testOwner, "value-1")
				time.Sleep(tt.after) //nolint:forbidigo // synctest fake clock
				assert.Equal(t, tt.want, present(t, c, tt.owner, "value-2"))
			})
		})
	}
}
