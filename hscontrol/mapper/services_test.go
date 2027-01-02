package mapper

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"tailscale.com/tailcfg"
)

// TestTakeServiceRemovals: a former host that is no peer any more leaves in a
// response of its own, as clients before v1.104 need; a removal the change
// asks for stays where it was.
func TestTakeServiceRemovals(t *testing.T) {
	for _, tt := range []struct {
		name                string
		removed, kept, took []tailcfg.NodeID
		asked               []types.NodeID
	}{
		{
			name: "none",
		},
		{
			name:    "asked only",
			removed: []tailcfg.NodeID{1},
			asked:   []types.NodeID{1},
			kept:    []tailcfg.NodeID{1},
		},
		{
			name:    "a former host",
			removed: []tailcfg.NodeID{2},
			took:    []tailcfg.NodeID{2},
		},
		{
			name:    "both",
			removed: []tailcfg.NodeID{2, 1},
			asked:   []types.NodeID{1},
			kept:    []tailcfg.NodeID{1},
			took:    []tailcfg.NodeID{2},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := &tailcfg.MapResponse{PeersRemoved: tt.removed}
			assert.Equal(t, tt.took, takeServiceRemovals(resp, tt.asked))
			assert.Equal(t, tt.kept, resp.PeersRemoved)
		})
	}

	assert.Nil(t, takeServiceRemovals(nil, nil))
}
