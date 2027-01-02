package hscontrol

// S0 PROTOTYPE of Tailscale Services. Scratch code: never merge.

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/juanfont/headscale/hscontrol/db/sqliteconfig"
	"github.com/juanfont/headscale/hscontrol/types"
)

// s0OpenServicesDB writes the hard-coded Service to services.sqlite_path, a second
// file beside the main database, which it never touches.
func s0OpenServicesDB(ctx context.Context, cfg *types.Config) error {
	if !cfg.Services.Enabled || cfg.Services.SqlitePath == "" {
		return nil
	}

	url, err := sqliteconfig.Default(cfg.AbsPath(cfg.Services.SqlitePath)).ToURL()
	if err != nil {
		return fmt.Errorf("s0 services database: %w", err)
	}

	db, err := sql.Open("sqlite", url)
	if err != nil {
		return fmt.Errorf("s0 services database: %w", err)
	}
	defer db.Close()

	_, err = db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS services (name TEXT PRIMARY KEY, ipv4 TEXT, ipv6 TEXT);
CREATE TABLE IF NOT EXISTS starts (at TEXT DEFAULT CURRENT_TIMESTAMP);
INSERT INTO starts DEFAULT VALUES;`)
	if err != nil {
		return fmt.Errorf("s0 services database: %w", err)
	}

	_, err = db.ExecContext(
		ctx,
		`INSERT OR REPLACE INTO services VALUES (?, ?, ?)`,
		types.S0ServiceName.String(),
		types.S0VIPs[0].String(),
		types.S0VIPs[1].String(),
	)
	if err != nil {
		return fmt.Errorf("s0 services database: %w", err)
	}

	return nil
}
