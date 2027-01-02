package db

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-gormigrate/gormigrate/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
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

// TestServicesDBBeforeAutoApprovals opens a database of Services from before
// an approval could be automatic: every one it has is an admin's.
func TestServicesDBBeforeAutoApprovals(t *testing.T) {
	run := func(t *testing.T, main *HSDatabase) {
		t.Helper()

		cfg := *main.cfg
		cfg.Services.Enabled = true

		d, err := OpenServicesDB(&cfg, main)
		require.NoError(t, err)

		// Back to the first migration.
		require.NoError(t, d.tx(func(tx *gorm.DB) error {
			for _, stmt := range []string{
				"DROP TABLE service_approvals",
				"DROP TABLE services",
				"DELETE FROM migrations WHERE id <> 'SCHEMA_INIT'",
			} {
				err := tx.Exec(stmt).Error
				if err != nil {
					return err
				}
			}

			return gormigrate.New(
				tx,
				gormigrate.DefaultOptions,
				servicesMigrations()[:1],
			).Migrate()
		}))

		machine := key.NewMachine().Public()

		require.NoError(t, d.tx(func(tx *gorm.DB) error {
			err := tx.Exec(
				"INSERT INTO services (name, ports) VALUES ('svc:web', '[]')",
			).Error
			if err != nil {
				return err
			}

			return tx.Exec(
				"INSERT INTO service_approvals (service_id, node_id, machine_key) SELECT id, 7, ? FROM services",
				machine.String(),
			).Error
		}))
		require.NoError(t, d.Close())

		d, err = OpenServicesDB(&cfg, main)
		require.NoError(t, err)

		defer d.Close()

		services, approvals, err := d.Load()
		require.NoError(t, err)
		require.Len(t, services, 1)
		require.Empty(t, services[0].Annotations)
		require.False(t, services[0].PortsUnchecked)

		want := types.ServiceApproval{
			ServiceID: services[0].ID, NodeID: 7, MachineKey: machine,
		}
		require.Equal(t, []types.ServiceApproval{want}, approvals)

		want.Auto = true
		require.NoError(t, d.SaveApproval(&want))

		_, approvals, err = d.Load()
		require.NoError(t, err)
		require.Len(t, approvals, 1)
		require.True(t, approvals[0].Auto)

		// By hand again: a false is stored too.
		want.Auto = false
		require.NoError(t, d.SaveApproval(&want))

		_, approvals, err = d.Load()
		require.NoError(t, err)
		require.Len(t, approvals, 1)
		require.False(t, approvals[0].Auto)
	}

	t.Run("SQLite", func(t *testing.T) {
		main, err := newSQLiteTestDB(t)
		require.NoError(t, err)
		run(t, main)
	})

	t.Run("PostgreSQL", func(t *testing.T) {
		run(t, newPostgresTestDB(t))
	})
}

// TestReadServices reads the Services of a stopped server, and writes nothing.
func TestReadServices(t *testing.T) {
	for name, open := range map[string]func(t *testing.T) *HSDatabase{
		"SQLite": func(t *testing.T) *HSDatabase {
			t.Helper()

			main, err := newSQLiteTestDB(t)
			require.NoError(t, err)

			return main
		},
		"PostgreSQL": newPostgresTestDB,
	} {
		t.Run(name, func(t *testing.T) {
			main := open(t)
			cfg := *main.cfg
			cfg.Services.Enabled = true

			services, err := ReadServices(&cfg, main)
			require.NoError(t, err)
			require.Empty(t, services)
			require.NoFileExists(t, cfg.ServicesSQLitePath())

			d, err := OpenServicesDB(&cfg, main)
			require.NoError(t, err)

			svc := types.Service{Name: "svc:web", Ports: []tailcfg.ProtoPortRange{}}
			require.NoError(t, d.Create(&svc))
			require.NoError(t, d.Close())

			services, err = ReadServices(&cfg, main)
			require.NoError(t, err)
			require.Len(t, services, 1)
			require.Equal(t, svc.Name, services[0].Name)

			cfg.Services.Enabled = false
			services, err = ReadServices(&cfg, main)
			require.NoError(t, err)
			require.Empty(t, services)
		})
	}
}
