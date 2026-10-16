package auth

import (
	"context"
	"time"

	"github.com/andrebq/taskman/internal/sqldb"
)

// clients has the methods that manage the "clients" bucket. Store and
// Registry both have them.
type clients struct {
	kv  *sqldb.KV
	now func() time.Time
}

// Registry manages the registered clients without the signing key. Use it in
// tools that add or remove clients. It uses the same database file as Store,
// and the server can run at the same time.
//
// Registry does not need the seed, so it cannot rotate the signing key by
// mistake.
type Registry struct {
	clients
}

// OpenRegistry opens the database at path, and creates it if it does not
// exist.
func OpenRegistry(ctx context.Context, path string) (*Registry, error) {
	kv, err := sqldb.OpenKV(ctx, path, time.Now)
	if err != nil {
		return nil, err
	}
	return &Registry{clients: clients{kv: kv, now: time.Now}}, nil
}

// Close closes the database.
func (r *Registry) Close() error { return r.kv.Close() }
