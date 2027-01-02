package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestServicesSQLitePath(t *testing.T) {
	for _, tt := range []struct{ main, services, want string }{
		{"/var/lib/hs/db.sqlite", "", "/var/lib/hs/services.sqlite"},
		{"db.sqlite", "", "/etc/hs/services.sqlite"},
		{"db.sqlite", "other/s.sqlite", "/etc/hs/other/s.sqlite"},
		{"db.sqlite", "/srv/s.sqlite", "/srv/s.sqlite"},
		{":memory:", "", ":memory:"},
		{"db.sqlite", ":memory:", ":memory:"},
	} {
		cfg := &Config{ConfigDir: "/etc/hs"}
		cfg.Database.Sqlite.Path = tt.main
		cfg.Services.SqlitePath = tt.services

		assert.Equal(t, tt.want, cfg.ServicesSQLitePath(), "%+v", tt)
	}
}
