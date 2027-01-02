package state

import (
	"slices"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

func certificatesOn(cfg *types.Config) {
	cfg.DNSConfig.Certificates.Enabled = true
	cfg.StartDNS(nil)
}

// certDomains are the names that the node may have now, without the domain.
func (l *serviceLab) certDomains(id types.NodeID) []string {
	l.t.Helper()

	node, ok := l.GetNodeByID(id)
	require.True(l.t, ok)

	domains := node.CertDomains(l.cfg)
	for i, domain := range domains {
		domains[i] = domain[:len(domain)-len(".headscale.test")]
	}

	return domains
}

// TestServiceCertChanges: each write that changes which names a node may have
// sends that node its DNS config, whether it offers the Service or not, and no
// other node anything.
func TestServiceCertChanges(t *testing.T) {
	l := newServiceLab(t, certificatesOn)
	l.setPolicy()
	l.create("svc:web")

	box, idle := l.joinTagged("box", "tag:web"), l.joinTagged("idle", "tag:web")
	id := box.ID()

	expire := func(in time.Duration) func() error {
		return func() error {
			_, _, err := l.SetNodeExpiry(id, new(time.Now().Add(in)))

			return err
		}
	}
	approve := func(approved bool) func() error {
		return func() error {
			_, _, err := l.SetNodeApproval(id, "", approved)

			return err
		}
	}

	for _, step := range []struct {
		name string
		do   func() error
		want []string
	}{
		{
			"approved for the Service",
			func() error { return l.ApproveServiceHost("svc:web", id) },
			[]string{"box", "web"},
		},
		{
			"a second Service",
			func() error {
				_, err := l.CreateService("svc:db", nil)

				return err
			},
			nil,
		},
		{
			"approved for that too",
			func() error { return l.ApproveServiceHost("svc:db", id) },
			[]string{"box", "db", "web"},
		},
		{
			"withdrawn",
			func() error { return l.WithdrawServiceHost("svc:web", id) },
			[]string{"box", "db"},
		},
		{
			"withdrawn again",
			func() error { return l.WithdrawServiceHost("svc:web", id) },
			nil,
		},
		{
			"expired",
			expire(-time.Minute),
			[]string{"box"},
		},
		{
			"valid again",
			expire(time.Hour),
			[]string{"box", "db"},
		},
		{
			"no device approval",
			approve(false),
			[]string{},
		},
		{
			"device approval",
			approve(true),
			[]string{"box", "db"},
		},
		{
			"untagged",
			func() error {
				l.nodeStore.UpdateNode(id, func(n *types.Node) {
					n.Tags, n.UserID, n.User = nil, &l.user.ID, l.user
				})

				return nil
			},
			[]string{"box"},
		},
		{
			"tagged",
			func() error {
				_, _, err := l.SetNodeTags(id, []string{"tag:web"})

				return err
			},
			[]string{"box", "db"},
		},
		{
			"the Service deleted",
			func() error { return l.DeleteService("svc:db") },
			[]string{"box"},
		},
	} {
		before := l.certDomains(id)
		sent := l.viewChanges(func() { require.NoError(t, step.do(), step.name) })

		want := step.want
		if want == nil {
			want = before

			assert.Empty(t, sent, step.name)
		} else {
			assert.Contains(t, sent[id], "dns self", step.name)
		}

		assert.ElementsMatch(t, want, l.certDomains(id), step.name)
		assert.Empty(t, sent[idle.ID()], step.name)
		assert.Equal(t, []string{"idle"}, l.certDomains(idle.ID()), step.name)
	}
}

// TestServiceCertByPolicy: an automatic approval gives the name as one by an
// admin does, and ends with the offer.
func TestServiceCertByPolicy(t *testing.T) {
	l := newServiceLab(t, certificatesOn)
	l.setPolicy(webApprover)
	l.create("svc:web")

	box := l.joinTagged("box", "tag:web")
	assert.Equal(t, []string{"box"}, l.certDomains(box.ID()))

	l.offer(box, "web")
	assert.Equal(t, []string{"box", "web"}, l.certDomains(box.ID()))

	l.offer(box)
	assert.Equal(t, []string{"box"}, l.certDomains(box.ID()))
}

// TestServiceCertNameTaken: no host gets a certificate for a name that leads
// to a node or an extra DNS record, and no approval of another machine with
// the same ID counts.
func TestServiceCertNameTaken(t *testing.T) {
	l := newServiceLab(t, certificatesOn)
	l.setPolicy()
	l.create("svc:web")
	box := l.joinTagged("box", "tag:web")
	require.NoError(t, l.ApproveServiceHost("svc:web", box.ID()))

	l.cfg.SetExtraRecords(
		[]tailcfg.DNSRecord{{Name: "WEB.headscale.test", Value: "100.64.0.9"}},
	)
	assert.Equal(t, []string{"box"}, l.certDomains(box.ID()))
	l.cfg.SetExtraRecords(nil)
	assert.Equal(t, []string{"box", "web"}, l.certDomains(box.ID()))

	// A machine joins under the name while Services are off.
	l.restart(servicesOff, certificatesOn)
	assert.Equal(t, []string{"box"}, l.certDomains(box.ID()))

	web := l.join("web")
	assert.Equal(t, []string{"web"}, l.certDomains(web.ID()))

	// Known from the start, before any node was written.
	l.restart(servicesOn, certificatesOn)
	assert.Equal(t, []string{"box"}, l.certDomains(box.ID()))
	assert.Empty(t, l.certDomains(web.ID()))

	sent := l.viewChanges(func() {
		_, _, err := l.RenameNode(web.ID(), "www")
		require.NoError(t, err)
	})
	assert.Contains(t, sent[box.ID()], "dns self")
	assert.Equal(t, []string{"box", "web"}, l.certDomains(box.ID()))
	assert.Equal(t, []string{"www"}, l.certDomains(web.ID()))

	// The ID is another machine's now.
	other := l.join("other")
	l.nodeStore.UpdateNode(box.ID(), func(n *types.Node) {
		n.MachineKey = other.MachineKey()
	})
	assert.Equal(t, []string{"box"}, l.certDomains(box.ID()))
}

// TestServiceCertWithoutOwnName: a host whose own name cannot have a
// certificate gets none for a Service either, and the log says what to do.
func TestServiceCertWithoutOwnName(t *testing.T) {
	l := newServiceLab(t, certificatesOn)
	l.setPolicy()
	l.create("svc:web")
	box := l.joinTagged("box", "tag:web")

	l.cfg.SetExtraRecords(
		[]tailcfg.DNSRecord{{Name: "box.headscale.test", Value: "100.64.0.9"}},
	)

	logged := captureLog(t)

	l.viewChanges(func() {
		require.NoError(t, l.ApproveServiceHost("svc:web", box.ID()))
	})
	assert.Empty(t, l.certDomains(box.ID()))
	assert.Contains(t, logged.String(), "rename the node")

	sent := l.viewChanges(func() {
		_, _, err := l.RenameNode(box.ID(), "crate")
		require.NoError(t, err)
	})
	assert.True(t, slices.Contains(sent[box.ID()], "dns self"))
	assert.Equal(t, []string{"crate", "web"}, l.certDomains(box.ID()))
}
