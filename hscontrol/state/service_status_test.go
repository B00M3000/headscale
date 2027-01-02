package state

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// seen is the status of svc:web in one line for each host, such as
// "a: approved:auto active serving".
func (l *serviceLab) seen() []string {
	l.t.Helper()

	defined, _ := l.ServicesStatus()
	one, ok := l.ServiceStatus("svc:WEB")
	require.True(l.t, ok)

	at := slices.IndexFunc(defined, func(s ServiceStatus) bool {
		return s.Name == "svc:web"
	})
	require.Equal(l.t, describeHosts(defined[at]), describeHosts(one))

	serving := l.servedBy("svc:web")
	for _, h := range one.Hosts {
		if h.Serving() {
			require.Equal(l.t, serving, h.Node.ID())
			require.True(l.t, h.Node.Online())
		}
	}

	return describeHosts(one)
}

func describeHosts(svc ServiceStatus) []string {
	lines := make([]string, 0, len(svc.Hosts))

	for _, h := range svc.Hosts {
		line := []string{h.Node.GivenName() + ":", string(h.Approval), string(h.Offer)}
		if h.Withdrawn {
			line = append(line, "withdrawn")
		}

		for _, o := range h.Obstacles {
			line = append(line, string(o))
		}

		if h.Serving() {
			line = append(line, "serving")
		}

		lines = append(lines, strings.Join(line, " "))
	}

	return lines
}

func TestServicesStatus(t *testing.T) {
	l := newServiceLab(t)
	l.setPolicy(webApprover)
	l.create("svc:web")
	require.Empty(t, l.seen())

	a := l.joinTagged("a", "tag:web")
	b := l.joinTagged("b", "tag:other")
	c := l.join("c")
	l.connect(a, b, c)

	l.offer(a, "web")
	l.offer(b, "Web", "db")
	l.offer(c, "web", "-db")
	assert.Equal(
		t,
		[]string{
			"a: approved:auto active serving",
			"b: not-approved active",
			"c: not-approved active untagged",
		},
		l.seen(),
	)

	// What nobody created comes apart.
	_, undefined := l.ServicesStatus()
	require.Len(t, undefined, 1)
	assert.Equal(
		t,
		tailcfg.ServiceName("svc:db"),
		undefined[0].Name,
	)
	assert.Equal(
		t,
		[]string{
			"b: not-approved active",
			"c: not-approved draining untagged",
		},
		describeHosts(undefined[0]),
	)

	_, ok := l.ServiceStatus("svc:db")
	assert.False(t, ok)

	require.NoError(t, l.ApproveServiceHost("svc:web", b.ID()))
	require.NoError(t, l.ApproveServiceHost("svc:web", c.ID()))
	assert.Equal(
		t,
		[]string{
			"a: approved:auto active serving",
			"b: approved:manual active",
			"c: approved:manual active untagged",
		},
		l.seen(),
		"two qualify, and one serves",
	)

	l.offer(a, "-web")
	assert.Equal(
		t,
		[]string{
			"a: approved:auto draining",
			"b: approved:manual active serving",
			"c: approved:manual active untagged",
		},
		l.seen(),
	)

	require.NoError(t, l.WithdrawServiceHost("svc:web", a.ID()))
	assert.Equal(
		t,
		[]string{
			"a: not-approved draining withdrawn",
			"b: approved:manual active serving",
			"c: approved:manual active untagged",
		},
		l.seen(),
	)

	// An admin's approval stays without an offer, an automatic one does not.
	l.offer(a)
	l.offer(b)
	assert.Equal(
		t,
		[]string{
			"b: approved:manual none",
			"c: approved:manual active untagged",
		},
		l.seen(),
	)

	expired, _, err := l.SetNodeExpiry(b.ID(), new(time.Now().Add(-time.Minute)))
	require.NoError(t, err)
	require.True(t, expired.IsExpired())
	assert.Equal(t, "b: approved:manual none expired", l.seen()[0])

	// After a restart the lists are gone, and who offers nothing still says so.
	l.restart()
	assert.Equal(
		t,
		[]string{
			"b: approved:manual none expired",
			"c: approved:manual unknown untagged",
		},
		l.seen(),
	)

	_, _, err = l.SetNodeApproval(c.ID(), "", false)
	require.NoError(t, err)
	assert.Equal(
		t,
		"c: approved:manual unknown untagged deviceNotApproved",
		l.seen()[1],
	)
}

// TestServiceStatusObstacles: a machine that is approved and offers a Service
// serves it exactly when the status names no obstacle.
func TestServiceStatusObstacles(t *testing.T) {
	for _, tagged := range []bool{true, false} {
		for _, expired := range []bool{true, false} {
			for _, approved := range []bool{true, false} {
				l := newServiceLab(t)
				l.setPolicy()
				l.create("svc:web")

				node := l.join("a")
				if tagged {
					_, _, err := l.SetNodeTags(node.ID(), []string{"tag:web"})
					require.NoError(t, err)
				}

				l.connect(node)
				l.offer(node, "web")
				require.NoError(t, l.ApproveServiceHost("svc:web", node.ID()))

				if expired {
					_, _, err := l.SetNodeExpiry(
						node.ID(),
						new(time.Now().Add(-time.Minute)),
					)
					require.NoError(t, err)
				}

				_, _, err := l.SetNodeApproval(node.ID(), "", approved)
				require.NoError(t, err)

				svc, _ := l.ServiceStatus("svc:web")
				require.Len(t, svc.Hosts, 1)
				assert.Equal(
					t,
					tagged && !expired && approved,
					svc.Hosts[0].Serving(),
				)
				assert.Equal(
					t,
					svc.Hosts[0].Serving(),
					len(svc.Hosts[0].Obstacles) == 0,
					"%v",
					svc.Hosts[0].Obstacles,
				)
			}
		}
	}
}

// TestServiceStatusName: something else has the Service's name.
func TestServiceStatusName(t *testing.T) {
	l, nodes := newHostLab(t, "a")
	l.restart(func(cfg *types.Config) { cfg.StartDNS(nil) })
	l.connect(nodes[0])
	l.answer(nodes[0], "web")
	require.Equal(t, []string{"a: approved:auto active serving"}, l.seen())

	l.cfg.SetExtraRecords(
		[]tailcfg.DNSRecord{{Name: "web.headscale.test", Value: "100.64.0.9"}},
	)
	l.serviceStore.settleHosts()

	svc, _ := l.ServiceStatus("svc:web")
	assert.True(t, svc.NameIsRecord)
	assert.Equal(t, []string{"a: approved:auto active"}, l.seen())

	l.cfg.SetExtraRecords(nil)
	l.restart(servicesOff)

	holder := l.join("web")

	l.restart(servicesOn)
	l.answer(nodes[0], "web")

	svc, _ = l.ServiceStatus("svc:web")
	assert.Equal(t, holder.ID(), svc.NameHolder.ID())
	assert.False(t, svc.NameIsRecord)
	assert.Equal(t, []string{"a: approved:auto active"}, l.seen())

	// The holder may have a certificate once the Service is gone, and is told.
	_ = l.DrainSelfRefreshes()

	require.NoError(t, l.DeleteService("svc:web"))
	assert.Contains(t, l.DrainSelfRefreshes(), change.SelfUpdate(holder.ID()))
}

func TestServicesStatusOff(t *testing.T) {
	l := newServiceLab(t, servicesOff)
	defined, undefined := l.ServicesStatus()
	assert.Empty(t, defined)
	assert.Empty(t, undefined)

	_, ok := l.ServiceStatus("svc:web")
	assert.False(t, ok)

	_, err := l.EditService("svc:web", nil)
	require.ErrorIs(t, err, ErrServicesDisabled)
}

// TestServiceNotes: what is stored of a Service beside its ports, on both
// databases.
func TestServiceNotes(t *testing.T) {
	run := func(t *testing.T, change ...func(*types.Config)) {
		t.Helper()

		l := newServiceLab(t, change...)

		svc, err := l.DefineService(types.Service{
			Name:           "svc:web",
			Ports:          https,
			PortsUnchecked: true,
			DisplayName:    strings.Repeat("é", types.MaxServiceDisplayName),
			Comment:        "first\nsecond",
			Annotations:    map[string]string{"owner": "\x00 {}"},
		})
		require.NoError(t, err)

		same := func(want types.Service) {
			t.Helper()

			got := l.service("svc:web").Service
			got.CreatedAt, got.UpdatedAt = want.CreatedAt, want.UpdatedAt
			assert.Equal(t, want, got)
		}

		l.restart()
		same(svc.Service)

		for text, edit := range map[string]func(*types.Service){
			"display name": func(s *types.Service) { s.DisplayName += "e" },
			"NUL":          func(s *types.Service) { s.Comment = "\x00" },
			"not TCP":      func(s *types.Service) { s.Ports[0].Proto = 17 },
			"more port": func(s *types.Service) {
				s.Ports = make([]tailcfg.ProtoPortRange, maxServicePorts+1)
			},
		} {
			_, err = l.EditService("svc:web", func(s *types.Service) error {
				edit(s)

				return nil
			})
			require.ErrorIs(t, err, ErrServiceInvalid)
			require.ErrorContains(t, err, text)
		}

		_, err = l.EditService("svc:web", func(s *types.Service) error {
			s.Annotations["owner"] = "changed"

			return assert.AnError
		})
		require.ErrorIs(t, err, assert.AnError)
		same(svc.Service)

		// The identity of a Service is not an admin's to change.
		edited, err := l.EditService("svc:web", func(s *types.Service) error {
			*s = types.Service{Name: "svc:other", Comment: "only"}

			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, svc.ID, edited.ID)
		assert.Equal(t, svc.Name, edited.Name)
		assert.Equal(t, svc.IPs(), edited.IPs())

		l.restart()
		same(edited.Service)
		assert.Equal(t, "only", l.service("svc:web").Comment)
		assert.Empty(t, l.service("svc:web").Annotations)
	}

	t.Run("sqlite", func(t *testing.T) { run(t) })
	t.Run("postgres", func(t *testing.T) {
		cfg := postgresTestConfig(t)
		run(t, func(c *types.Config) { c.Database = cfg.Database })
	})
}
