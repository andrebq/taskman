package auth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	iauth "github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/internal/sqldb"
)

const sweepInterval = time.Minute

// ErrNotFound means that the record does not exist. It is the same error as
// sqldb.ErrNotFound, so callers outside the module can check it.
var ErrNotFound = sqldb.ErrNotFound

var (
	_ iauth.KeyLookup             = (*Store)(nil)
	_ iauth.ReplayGuard           = (*Store)(nil)
	_ iauth.SignerLookup          = (*Store)(nil)
	_ iauth.VerificationKeyLookup = (*Store)(nil)
	_ iauth.ClaimsFilter          = (*Client)(nil)
)

// Options configures Open.
type Options struct {
	// Issuer is the "iss" claim of the access tokens. Use the same value
	// for auth.Server.AccessTokenIssuer. Required.
	Issuer string
	// SigningKey signs the access tokens. Its public key must be an
	// ed25519.PublicKey. Use KeyFromEnv to derive it from a seed. The
	// store keeps only the public key. Required.
	SigningKey crypto.Signer
	// KeyGrace is how long the public keys of previous signing keys still
	// verify tokens after the signing key changes. Use a value that is not
	// shorter than the longest access token TTL. Zero uses one hour.
	KeyGrace time.Duration
	// Now returns the current time. Nil uses time.Now.
	Now func() time.Time
	// Logger receives errors of background cleanup. Nil uses
	// slog.Default().
	Logger *slog.Logger
}

// Store keeps the clients, the used identity tokens and the access token
// signing keys in a sqlite database.
type Store struct {
	kv     *sqldb.KV
	issuer string
	now    func() time.Time

	signer    crypto.Signer
	publicKey ed25519.PublicKey
	keyID     string

	logger *slog.Logger

	lastSweep atomic.Int64
}

// Open opens the database at path, and creates it if it does not exist. It
// stores the public key of opts.SigningKey, and sets an expiry of
// opts.KeyGrace on the public keys of previous signing keys.
func Open(ctx context.Context, path string, opts Options) (*Store, error) {
	if opts.Issuer == "" {
		return nil, errors.New("auth: Options.Issuer is required")
	}
	pub, kid, err := signingKey(opts.SigningKey)
	if err != nil {
		return nil, err
	}
	if opts.KeyGrace < 0 {
		return nil, errors.New("auth: Options.KeyGrace must not be negative")
	}
	if opts.KeyGrace == 0 {
		opts.KeyGrace = defaultKeyGrace
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	kv, err := sqldb.OpenKV(ctx, path, opts.Now)
	if err != nil {
		return nil, err
	}
	s := &Store{
		kv:        kv,
		issuer:    opts.Issuer,
		now:       opts.Now,
		logger:    opts.Logger,
		signer:    opts.SigningKey,
		publicKey: pub,
		keyID:     kid,
	}
	s.lastSweep.Store(opts.Now().UnixNano())
	if err := s.registerSigningKey(ctx, opts.KeyGrace); err != nil {
		kv.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.kv.Close() }

// Issuer returns the "iss" claim of the access tokens.
func (s *Store) Issuer() string { return s.issuer }

// sweep removes expired keys, at most once per sweepInterval. The caller
// does not wait for errors: the expired keys stay until the next sweep.
func (s *Store) sweep(ctx context.Context) {
	now := s.now().UnixNano()
	last := s.lastSweep.Load()
	if time.Duration(now-last) < sweepInterval || !s.lastSweep.CompareAndSwap(last, now) {
		return
	}
	if _, err := s.kv.DeleteExpired(ctx); err != nil {
		s.logger.WarnContext(ctx, "auth: cannot delete expired keys", "error", err)
	}
}

func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("auth: %s: %w", op, err)
}
