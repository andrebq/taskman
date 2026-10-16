// Package sqldb opens the sqlite databases of the taskman server with
// modernc.org/sqlite, which does not need cgo.
package sqldb

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"

	_ "modernc.org/sqlite"
)

// Open opens the sqlite database at path, and creates it if it does not
// exist. A new file gets mode 0600, and the -wal and -shm files copy that
// mode.
//
// The connections use WAL mode, a busy timeout of 5 seconds, foreign keys,
// and BEGIN IMMEDIATE for transactions. A transaction therefore takes the
// write lock when it starts, and two transactions cannot both read a row and
// then write it.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	if path == "" || path == ":memory:" || strings.ContainsRune(path, '?') || strings.HasPrefix(path, "file:") {
		return nil, fmt.Errorf("sqldb: path %q must be a plain file path", path)
	}
	// Create the file first, so that sqlite does not create it with the
	// umask default.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("sqldb: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("sqldb: %w", err)
	}
	q := url.Values{
		"_pragma": {
			"busy_timeout(5000)",
			"journal_mode(WAL)",
			"synchronous(NORMAL)",
			"foreign_keys(1)",
		},
		"_txlock": {"immediate"},
	}
	db, err := sql.Open("sqlite", path+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("sqldb: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqldb: %w", err)
	}
	return db, nil
}
