package db

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-gormigrate/gormigrate/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func TestOpenServicesDBRefusesAFile(t *testing.T) {
	open := func(t *testing.T, main *HSDatabase, path string) error {
		t.Helper()

		cfg := *main.cfg
		cfg.Services = types.ServicesConfig{Enabled: true, SqlitePath: path}

		d, err := OpenServicesDB(&cfg, main)
		if err == nil {
			t.Cleanup(func() { _ = d.Close() })
		}

		return err
	}

	main, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	t.Run("the main database", func(t *testing.T) {
		require.ErrorIs(t, open(t, main, main.cfg.SQLitePath()), ErrServicesPath)

		link := filepath.Join(t.TempDir(), "link.sqlite")
		require.NoError(t, os.Symlink(main.cfg.SQLitePath(), link))
		require.ErrorIs(t, open(t, main, link), ErrServicesPath)
	})

	t.Run("of another server", func(t *testing.T) {
		other, err := newSQLiteTestDB(t)
		require.NoError(t, err)

		path := filepath.Join(t.TempDir(), "new", "services.sqlite")
		require.NoError(t, open(t, other, path))
		require.ErrorIs(t, open(t, main, path), ErrDatabaseInUse)
	})

	t.Run("of a newer version", func(t *testing.T) {
		cfg := *main.cfg
		cfg.Services.Enabled = true

		d, err := OpenServicesDB(&cfg, main)
		require.NoError(
			t,
			err,
		)
		require.NoError(
			t,
			d.db.Exec("INSERT INTO migrations (id) VALUES ('209901010000-later')").Error,
		)
		require.NoError(
			t,
			d.Close(),
		)

		require.ErrorIs(t, open(t, main, ""), gormigrate.ErrUnknownPastMigration)
	})
}
