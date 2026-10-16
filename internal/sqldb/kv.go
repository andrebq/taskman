package sqldb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrNotFound means the key does not exist in the bucket, or its expiry time
// is in the past.
var ErrNotFound = errors.New("kv: key not found")

const kvSchema = `
CREATE TABLE IF NOT EXISTS kv (
	bucket     TEXT    NOT NULL,
	key        BLOB    NOT NULL,
	value      BLOB    NOT NULL,
	expires_at INTEGER,
	PRIMARY KEY (bucket, key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS kv_expires_at ON kv (expires_at) WHERE expires_at IS NOT NULL;
`

// KV is a key-value store in one sqlite table. Each key is in a bucket. A key
// can have an expiry time. After that time, KV acts as if the key does not
// exist, and DeleteExpired removes it.
//
// KV is safe for concurrent use. Each method is one sqlite statement, so each
// method is atomic.
type KV struct {
	db  *sql.DB
	now func() time.Time
}

// Entry is a live key and its value.
type Entry struct {
	Key   []byte
	Value []byte
	// ExpiresAt is zero if the key does not expire.
	ExpiresAt time.Time
}

// OpenKV opens the sqlite database at path with Open, and creates the
// kv table if it does not exist. now is the clock for expiry. Nil uses
// time.Now.
func OpenKV(ctx context.Context, path string, now func() time.Time) (*KV, error) {
	db, err := Open(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("kv: %w", err)
	}
	if _, err := db.ExecContext(ctx, kvSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("kv: create schema: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	return &KV{db: db, now: now}, nil
}

// Close closes the database.
func (kv *KV) Close() error { return kv.db.Close() }

// DB returns the database under kv.
func (kv *KV) DB() *sql.DB { return kv.db }

// Get returns the value of key in bucket. It returns ErrNotFound if the key
// does not exist or is expired.
func (kv *KV) Get(ctx context.Context, bucket string, key []byte) ([]byte, error) {
	var value []byte
	err := kv.db.QueryRowContext(ctx,
		`SELECT value FROM kv WHERE bucket = ? AND key = ? AND (expires_at IS NULL OR expires_at > ?)`,
		bucket, key, kv.nowMillis(),
	).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("kv: get: %w", err)
	}
	return value, nil
}

// Put sets the value of key in bucket. The key does not expire.
func (kv *KV) Put(ctx context.Context, bucket string, key, value []byte) error {
	return kv.put(ctx, bucket, key, value, nil)
}

// PutTTL sets the value of key in bucket. The key expires after ttl. ttl
// must be positive.
func (kv *KV) PutTTL(ctx context.Context, bucket string, key, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("kv: ttl must be positive")
	}
	exp := kv.now().Add(ttl).UnixMilli()
	return kv.put(ctx, bucket, key, value, &exp)
}

func (kv *KV) put(ctx context.Context, bucket string, key, value []byte, expiresAt *int64) error {
	if value == nil {
		value = []byte{}
	}
	_, err := kv.db.ExecContext(ctx,
		`INSERT INTO kv (bucket, key, value, expires_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (bucket, key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at`,
		bucket, key, value, expiresAt,
	)
	if err != nil {
		return fmt.Errorf("kv: put: %w", err)
	}
	return nil
}

// Insert sets the value of key in bucket only if the key does not exist or
// is expired. It returns true if it set the value. Zero ttl means that the
// key does not expire. The check and the write are one statement, so two
// concurrent calls cannot both return true.
func (kv *KV) Insert(ctx context.Context, bucket string, key, value []byte, ttl time.Duration) (bool, error) {
	if ttl < 0 {
		return false, errors.New("kv: ttl must not be negative")
	}
	if value == nil {
		value = []byte{}
	}
	now := kv.now()
	var exp *int64
	if ttl > 0 {
		e := now.Add(ttl).UnixMilli()
		exp = &e
	}
	res, err := kv.db.ExecContext(ctx,
		`INSERT INTO kv (bucket, key, value, expires_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (bucket, key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
		 WHERE kv.expires_at IS NOT NULL AND kv.expires_at <= ?`,
		bucket, key, value, exp, now.UnixMilli(),
	)
	if err != nil {
		return false, fmt.Errorf("kv: insert: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("kv: insert: %w", err)
	}
	return n == 1, nil
}

// Expire sets the expiry time of a live key. It returns ErrNotFound if the
// key does not exist or is expired.
func (kv *KV) Expire(ctx context.Context, bucket string, key []byte, at time.Time) error {
	res, err := kv.db.ExecContext(ctx,
		`UPDATE kv SET expires_at = ? WHERE bucket = ? AND key = ? AND (expires_at IS NULL OR expires_at > ?)`,
		at.UnixMilli(), bucket, key, kv.nowMillis(),
	)
	if err != nil {
		return fmt.Errorf("kv: expire: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("kv: expire: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes key from bucket. It is not an error if the key does not
// exist.
func (kv *KV) Delete(ctx context.Context, bucket string, key []byte) error {
	if _, err := kv.db.ExecContext(ctx, `DELETE FROM kv WHERE bucket = ? AND key = ?`, bucket, key); err != nil {
		return fmt.Errorf("kv: delete: %w", err)
	}
	return nil
}

// List returns the live entries of bucket, sorted by key.
func (kv *KV) List(ctx context.Context, bucket string) ([]Entry, error) {
	rows, err := kv.db.QueryContext(ctx,
		`SELECT key, value, expires_at FROM kv
		 WHERE bucket = ? AND (expires_at IS NULL OR expires_at > ?)
		 ORDER BY key`,
		bucket, kv.nowMillis(),
	)
	if err != nil {
		return nil, fmt.Errorf("kv: list: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var (
			e   Entry
			exp sql.NullInt64
		)
		if err := rows.Scan(&e.Key, &e.Value, &exp); err != nil {
			return nil, fmt.Errorf("kv: list: %w", err)
		}
		if exp.Valid {
			e.ExpiresAt = time.UnixMilli(exp.Int64)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kv: list: %w", err)
	}
	return out, nil
}

// DeleteExpired removes the expired keys of all buckets. It returns the
// number of keys that it removed.
func (kv *KV) DeleteExpired(ctx context.Context) (int64, error) {
	res, err := kv.db.ExecContext(ctx,
		`DELETE FROM kv WHERE expires_at IS NOT NULL AND expires_at <= ?`, kv.nowMillis())
	if err != nil {
		return 0, fmt.Errorf("kv: delete expired: %w", err)
	}
	return res.RowsAffected()
}

func (kv *KV) nowMillis() int64 { return kv.now().UnixMilli() }
