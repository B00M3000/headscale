package db

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/glebarez/sqlite"
	"github.com/go-gormigrate/gormigrate/v2"
	"github.com/juanfont/headscale/hscontrol/db/sqliteconfig"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

// servicesSchema holds the tables of [ServicesDB] on PostgreSQL.
const servicesSchema = "headscale_services"

// ErrServicesPath is a services.sqlite_path that names the main database,
// whose schema must stay upstream's.
var ErrServicesPath = errors.New(
	"services.sqlite_path names the main database; Services need a file of their own",
)

// ServicesDB stores Tailscale Services apart from the main database, which
// upstream Headscale refuses to open with a table it does not know: on SQLite
// in a file of its own, on PostgreSQL in the schema headscale_services.
//
// No foreign key crosses the two, so the caller removes the approvals of a
// node that is deleted.
type ServicesDB struct {
	db *gorm.DB

	// lock keeps another server off the SQLite file until Close.
	lock io.Closer
}

// OpenServicesDB opens the database of Services that belongs to main, creates
// it if there is none, and runs its migrations. Close it before main.
func OpenServicesDB(cfg *types.Config, main *HSDatabase) (_ *ServicesDB, err error) {
	d := &ServicesDB{db: main.DB}

	if cfg.Database.IsSQLite() {
		d.db, d.lock, err = openServicesFile(cfg)
		if err != nil {
			return nil, err
		}
	} else {
		err = createServicesSchema(main.DB)
		if err != nil {
			return nil, err
		}
	}

	defer func() {
		if err != nil {
			_ = d.Close()
		}
	}()

	// One transaction, so a failure leaves the database as it was.
	err = d.tx(func(tx *gorm.DB) error {
		opts := *gormigrate.DefaultOptions
		opts.ValidateUnknownMigrations = true

		return gormigrate.New(tx, &opts, servicesMigrations()).Migrate()
	})
	if errors.Is(err, gormigrate.ErrUnknownPastMigration) {
		return nil, fmt.Errorf(
			"the database of Services is of a newer version, or not one of Services: %w",
			err,
		)
	}

	if err != nil {
		return nil, fmt.Errorf("migrating the database of Services: %w", err)
	}

	return d, nil
}

func openServicesFile(cfg *types.Config) (*gorm.DB, io.Closer, error) {
	path := cfg.ServicesSQLitePath()
	if path == ":memory:" {
		db, err := openDB(cfg.Database, path)

		return db, nil, err
	}

	// The same file by another name, such as a link, is the main one too.
	own, err := os.Stat(path)
	if err == nil {
		main, err := os.Stat(cfg.SQLitePath())
		if err == nil && os.SameFile(own, main) {
			return nil, nil, fmt.Errorf("%w: %s", ErrServicesPath, path)
		}
	}

	err = util.EnsureDir(filepath.Dir(path))
	if err != nil {
		return nil, nil, fmt.Errorf("creating directory for sqlite: %w", err)
	}

	// The main database's lock is not enough: a server with another main
	// database can name this same file.
	lock, err := lockSQLite(path)
	if err != nil {
		return nil, nil, err
	}

	db, err := openDB(cfg.Database, path)
	if err != nil {
		closeLock(lock)

		return nil, nil, fmt.Errorf("opening the database of Services: %w", err)
	}

	return db, lock, nil
}

// createServicesSchema asks first: an admin can create the schema for a user
// that may not, and "IF NOT EXISTS" needs the right all the same.
func createServicesSchema(db *gorm.DB) error {
	var n int64

	err := db.Raw(
		"SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname = ?",
		servicesSchema,
	).Scan(&n).Error
	if err == nil && n == 0 {
		err = db.Exec("CREATE SCHEMA " + servicesSchema).Error
	}

	if err != nil {
		return fmt.Errorf("creating the PostgreSQL schema %s: %w", servicesSchema, err)
	}

	return nil
}

// ReadServices returns the Services stored beside main, which [OpenAsIs]
// opened, and writes nothing. There are none when Services are off or were
// never on.
func ReadServices(cfg *types.Config, main *HSDatabase) ([]types.Service, error) {
	if !cfg.Services.Enabled {
		return nil, nil
	}

	d := &ServicesDB{db: main.DB}

	if cfg.Database.IsSQLite() {
		path := cfg.ServicesSQLitePath()

		_, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}

		u, err := sqliteconfig.ReadOnly(path).ToURL()
		if err != nil {
			return nil, fmt.Errorf("building sqlite connection URL: %w", err)
		}

		d.db, err = gorm.Open(
			sqlite.Open(u),
			&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)},
		)
		if err != nil {
			return nil, fmt.Errorf("opening the database of Services: %w", err)
		}
		defer d.Close()
	}

	var services []types.Service

	err := d.tx(func(tx *gorm.DB) error {
		if !tx.Migrator().HasTable(&types.Service{}) {
			return nil
		}

		return tx.Order("id").Find(&services).Error
	})
	if err != nil {
		return nil, fmt.Errorf("loading Services: %w", err)
	}

	return services, nil
}

// servicesMigrations is every migration of the database of Services, in order.
// The rules of AGENTS.md hold here too: append, never edit, explicit DDL.
func servicesMigrations() []*gormigrate.Migration {
	return []*gormigrate.Migration{
		{
			ID: "202701021200-services",
			Migrate: func(tx *gorm.DB) error {
				id, ref, stamp := "bigserial PRIMARY KEY", "bigint", "timestamptz"
				if tx.Name() == sqlite.DriverName {
					// AUTOINCREMENT: an ID is never used again.
					id, ref, stamp = "integer PRIMARY KEY AUTOINCREMENT", "integer", "datetime"
				}

				for _, ddl := range []string{
					`CREATE TABLE services(
  id ` + id + `,
  name text NOT NULL UNIQUE CHECK (name = lower(name)),
  ipv4 text UNIQUE,
  ipv6 text UNIQUE,
  ports text NOT NULL,
  created_at ` + stamp + `,
  updated_at ` + stamp + `
)`,
					`CREATE TABLE service_approvals(
  service_id ` + ref + ` NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  node_id ` + ref + ` NOT NULL,
  machine_key text NOT NULL,
  created_at ` + stamp + `,
  PRIMARY KEY (service_id, node_id)
)`,
				} {
					err := tx.Exec(ddl).Error
					if err != nil {
						return err
					}
				}

				return nil
			},
		},
		{
			// Every approval so far is an admin's.
			ID: "202701021300-service-auto-approvals",
			Migrate: func(tx *gorm.DB) error {
				for _, column := range []string{"auto", "withdrawn"} {
					err := tx.Exec(
						"ALTER TABLE service_approvals ADD COLUMN " + column +
							" boolean NOT NULL DEFAULT false",
					).Error
					if err != nil {
						return err
					}
				}

				return nil
			},
		},
		{
			// What an admin or a tool notes about a Service.
			ID: "202701021400-service-notes",
			Migrate: func(tx *gorm.DB) error {
				for _, column := range []string{
					"ports_unchecked boolean NOT NULL DEFAULT false",
					"display_name text NOT NULL DEFAULT ''",
					"comment text NOT NULL DEFAULT ''",
					"annotations text", // NULL is none
				} {
					err := tx.Exec("ALTER TABLE services ADD COLUMN " + column).Error
					if err != nil {
						return err
					}
				}

				return nil
			},
		},
		{
			// Who served each Service last, for the next start.
			ID: "202701021500-service-last-host",
			Migrate: func(tx *gorm.DB) error {
				ref := "bigint"
				if tx.Name() == sqlite.DriverName {
					ref = "integer"
				}

				return tx.Exec(
					"ALTER TABLE services ADD COLUMN last_host_id " + ref +
						" NOT NULL DEFAULT 0",
				).Error
			},
		},
	}
}

// tx runs fn in a transaction that sees only the tables of Services.
func (d *ServicesDB) tx(fn func(tx *gorm.DB) error) error {
	return d.db.Transaction(func(tx *gorm.DB) error {
		if tx.Name() != sqlite.DriverName {
			// LOCAL: the connection goes back to the main database's pool.
			err := tx.Exec("SET LOCAL search_path TO " + servicesSchema).Error
			if err != nil {
				return err
			}
		}

		return fn(tx)
	})
}

// Close closes the SQLite file. PostgreSQL's connections are the main
// database's.
func (d *ServicesDB) Close() error {
	if d.db.Name() != sqlite.DriverName {
		return nil
	}

	defer closeLock(d.lock)

	sqlDB, err := d.db.DB()
	if err != nil {
		return err
	}

	return sqlDB.Close()
}

// Load returns every Service and every approval, in the order of their IDs.
func (d *ServicesDB) Load() ([]types.Service, []types.ServiceApproval, error) {
	var (
		services  []types.Service
		approvals []types.ServiceApproval
	)

	err := d.tx(func(tx *gorm.DB) error {
		err := tx.Order("id").Find(&services).Error
		if err != nil {
			return err
		}

		return tx.Order("service_id, node_id").Find(&approvals).Error
	})
	if err != nil {
		return nil, nil, fmt.Errorf("loading Services: %w", err)
	}

	return services, approvals, nil
}

// Create stores a new Service and sets its ID. The caller knows that its name
// and addresses are free, so a row that has one of them is replaced: it is from
// a Create that was stored although it returned an error, as when the
// connection is lost during the commit.
func (d *ServicesDB) Create(svc *types.Service) error {
	ips := make([]string, 0, 2)
	for _, ip := range svc.IPs() {
		ips = append(ips, ip.String())
	}

	return d.tx(func(tx *gorm.DB) error {
		err := tx.
			Where("name = ? OR ipv4 IN ? OR ipv6 IN ?", svc.Name, ips, ips).
			Delete(&types.Service{}).
			Error
		if err != nil {
			return err
		}

		return tx.Create(svc).Error
	})
}

// Update stores every field of Services that exist but their names, all or
// none.
func (d *ServicesDB) Update(services ...*types.Service) error {
	return d.tx(func(tx *gorm.DB) error {
		for _, svc := range services {
			// Select: an address can become nil.
			res := tx.Model(svc).
				Select(
					"ipv4",
					"ipv6",
					"ports",
					"ports_unchecked",
					"display_name",
					"comment",
					"annotations",
					"updated_at",
				).
				Updates(svc)
			if res.Error != nil {
				return res.Error
			}

			if res.RowsAffected == 0 {
				return fmt.Errorf("%s: %w", svc.Name, gorm.ErrRecordNotFound)
			}
		}

		return nil
	})
}

// SaveHosts stores which node served each Service last, by the ID of the
// Service. One that is gone is no error.
func (d *ServicesDB) SaveHosts(hosts map[uint64]types.NodeID) error {
	return d.tx(func(tx *gorm.DB) error {
		for id, host := range hosts {
			// UpdateColumn: an admin did not change the Service.
			err := tx.Model(&types.Service{ID: id}).
				UpdateColumn("last_host_id", host).
				Error
			if err != nil {
				return err
			}
		}

		return nil
	})
}

// Delete removes a Service and its approvals.
func (d *ServicesDB) Delete(id uint64) error {
	return d.tx(func(tx *gorm.DB) error {
		return tx.Delete(&types.Service{}, id).Error
	})
}

// SaveApproval stores what was decided about a node and a Service, over what
// was decided before.
func (d *ServicesDB) SaveApproval(approval *types.ServiceApproval) error {
	return d.tx(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(approval).Error
	})
}

// DeleteApproval removes what was decided about a node and a Service.
func (d *ServicesDB) DeleteApproval(serviceID uint64, node types.NodeID) error {
	return d.tx(func(tx *gorm.DB) error {
		return tx.
			Where("service_id = ? AND node_id = ?", serviceID, node).
			Delete(&types.ServiceApproval{}).
			Error
	})
}

// ForgetNodes removes every approval of the nodes.
func (d *ServicesDB) ForgetNodes(nodes ...types.NodeID) error {
	return d.tx(func(tx *gorm.DB) error {
		return tx.Where("node_id IN ?", nodes).Delete(&types.ServiceApproval{}).Error
	})
}
