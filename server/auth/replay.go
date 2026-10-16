package auth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	iauth "github.com/andrebq/taskman/internal/auth"
)

const bucketReplay = "replay"

// MarkUsed implements auth.ReplayGuard. It returns auth.ErrReplayed if the
// client already used tokenID, and the record has not expired. The record
// expires after ttl.
func (s *Store) MarkUsed(ctx context.Context, clientKey ed25519.PublicKey, tokenID string, ttl time.Duration) error {
	if len(clientKey) != ed25519.PublicKeySize {
		return errors.New("auth: client key must be an Ed25519 public key")
	}
	if tokenID == "" {
		return errors.New("auth: token ID is empty")
	}
	if ttl <= 0 {
		return errors.New("auth: replay ttl must be positive")
	}
	s.sweep(ctx)
	// The public key has a fixed size, so the key is not ambiguous.
	key := append(append(make([]byte, 0, len(clientKey)+len(tokenID)), clientKey...), tokenID...)
	ok, err := s.kv.Insert(ctx, bucketReplay, key, nil, ttl)
	if err != nil {
		return wrap("mark used", err)
	}
	if !ok {
		return iauth.ErrReplayed
	}
	return nil
}
