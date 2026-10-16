package sqldb

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func openTestKV(t *testing.T, clk *clock) (*KV, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kv.db")
	kv, err := OpenKV(context.Background(), path, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kv.Close() })
	return kv, path
}

func TestKVPutGetDelete(t *testing.T) {
	ctx := context.Background()
	kv, _ := openTestKV(t, newClock())

	if _, err := kv.Get(ctx, "a", []byte("k")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing: got %v, want ErrNotFound", err)
	}
	if err := kv.Put(ctx, "a", []byte("k"), []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := kv.Put(ctx, "a", []byte("k"), []byte("v2")); err != nil {
		t.Fatal(err)
	}
	got, err := kv.Get(ctx, "a", []byte("k"))
	if err != nil || string(got) != "v2" {
		t.Fatalf("get: got %q, %v, want v2", got, err)
	}
	if _, err := kv.Get(ctx, "b", []byte("k")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other bucket: got %v, want ErrNotFound", err)
	}
	if err := kv.Put(ctx, "a", []byte("empty"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := kv.Get(ctx, "a", []byte("empty")); err != nil || len(got) != 0 {
		t.Fatalf("empty value: got %q, %v", got, err)
	}
	if err := kv.Delete(ctx, "a", []byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := kv.Delete(ctx, "a", []byte("k")); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if _, err := kv.Get(ctx, "a", []byte("k")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted: got %v, want ErrNotFound", err)
	}
}

func TestKVExpiry(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	kv, _ := openTestKV(t, clk)

	if err := kv.PutTTL(ctx, "a", []byte("k"), []byte("v"), 0); err == nil {
		t.Fatal("PutTTL with zero ttl: want error")
	}
	if err := kv.PutTTL(ctx, "a", []byte("short"), []byte("v"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := kv.Put(ctx, "a", []byte("forever"), []byte("v")); err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Get(ctx, "a", []byte("short")); err != nil {
		t.Fatalf("live key: %v", err)
	}
	entries, err := kv.List(ctx, "a")
	if err != nil || len(entries) != 2 {
		t.Fatalf("list: got %d entries, %v, want 2", len(entries), err)
	}
	if !bytes.Equal(entries[0].Key, []byte("forever")) || !entries[0].ExpiresAt.IsZero() {
		t.Fatalf("list[0]: got %+v", entries[0])
	}
	if !entries[1].ExpiresAt.Equal(clk.Now().Add(time.Minute)) {
		t.Fatalf("list[1] ExpiresAt: got %v", entries[1].ExpiresAt)
	}

	clk.Add(time.Minute)
	if _, err := kv.Get(ctx, "a", []byte("short")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired key: got %v, want ErrNotFound", err)
	}
	if entries, _ := kv.List(ctx, "a"); len(entries) != 1 {
		t.Fatalf("list after expiry: got %d entries, want 1", len(entries))
	}
	n, err := kv.DeleteExpired(ctx)
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpired: got %d, %v, want 1", n, err)
	}
}

func TestKVInsert(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	kv, _ := openTestKV(t, clk)

	insert := func(key string, ttl time.Duration) bool {
		t.Helper()
		ok, err := kv.Insert(ctx, "a", []byte(key), []byte("v"), ttl)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !insert("k", time.Minute) {
		t.Fatal("insert absent key: want true")
	}
	if insert("k", time.Minute) {
		t.Fatal("insert live key: want false")
	}
	clk.Add(time.Minute)
	if !insert("k", time.Minute) {
		t.Fatal("insert expired key: want true")
	}
	if !insert("p", 0) {
		t.Fatal("insert absent key without ttl: want true")
	}
	clk.Add(24 * time.Hour)
	if insert("p", 0) {
		t.Fatal("insert key without expiry: want false")
	}
	if _, err := kv.Insert(ctx, "a", []byte("n"), nil, -time.Second); err == nil {
		t.Fatal("negative ttl: want error")
	}
}

func TestKVInsertConcurrent(t *testing.T) {
	ctx := context.Background()
	kv, _ := openTestKV(t, newClock())
	var (
		wg   sync.WaitGroup
		wins atomic.Int32
	)
	for range 32 {
		wg.Go(func() {
			ok, err := kv.Insert(ctx, "a", []byte("k"), nil, time.Minute)
			if err != nil {
				t.Error(err)
			}
			if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("got %d successful inserts, want 1", got)
	}
}

func TestKVExpire(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	kv, _ := openTestKV(t, clk)

	if err := kv.Expire(ctx, "a", []byte("k"), clk.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expire missing: got %v, want ErrNotFound", err)
	}
	if err := kv.Put(ctx, "a", []byte("k"), []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := kv.Expire(ctx, "a", []byte("k"), clk.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	clk.Add(time.Hour)
	if _, err := kv.Get(ctx, "a", []byte("k")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after expire: got %v, want ErrNotFound", err)
	}
}

func TestKVPersistsAndFileMode(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	path := filepath.Join(t.TempDir(), "kv.db")
	kv, err := OpenKV(ctx, path, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := kv.Put(ctx, "a", []byte("k"), []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := kv.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("file mode: got %o, want 600", mode)
	}
	kv, err = OpenKV(ctx, path, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer kv.Close()
	if got, err := kv.Get(ctx, "a", []byte("k")); err != nil || string(got) != "v" {
		t.Fatalf("get after reopen: got %q, %v", got, err)
	}
}

func TestOpenKVRejectsBadPath(t *testing.T) {
	for _, p := range []string{"", ":memory:", "file:x.db", "x.db?mode=ro"} {
		if _, err := OpenKV(context.Background(), p, nil); err == nil {
			t.Errorf("path %q: want error", p)
		}
	}
}
