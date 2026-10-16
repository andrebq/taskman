package auth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	iauth "github.com/andrebq/taskman/internal/auth"
)

const (
	bucketVerificationKeys = "verification_keys"

	defaultKeyGrace = time.Hour
)

// verificationKeyRecord is the value in the verification_keys bucket. It
// holds only the public key.
type verificationKeyRecord struct {
	KeyID     string            `json:"kid"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	CreatedAt time.Time         `json:"created_at"`
}

// signingKey checks that key is an Ed25519 signer, and returns its public
// key and key ID.
func signingKey(key crypto.Signer) (ed25519.PublicKey, string, error) {
	if key == nil {
		return nil, "", errors.New("auth: Options.SigningKey is required")
	}
	// Public panics on an ed25519.PrivateKey with a bad size.
	if k, ok := key.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return nil, "", errors.New("auth: signing key has a bad size")
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("auth: signing key public key is %T, want ed25519.PublicKey", key.Public())
	}
	return pub, keyID(pub), nil
}

// keyID returns the key ID of pub: the first 16 bytes of its SHA-256 hash,
// base64url encoded. The same key always has the same key ID.
func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// registerSigningKey stores the public key of the signing key, without
// expiry. Every other public key expires after grace, so tokens that an old
// key signed stay valid until then.
func (s *Store) registerSigningKey(ctx context.Context, grace time.Duration) error {
	now := s.now()
	data, err := json.Marshal(&verificationKeyRecord{KeyID: s.keyID, PublicKey: s.publicKey, CreatedAt: now.UTC()})
	if err != nil {
		return err
	}
	// Put also removes the expiry, if the server uses an old seed again.
	if err := s.kv.Put(ctx, bucketVerificationKeys, []byte(s.keyID), data); err != nil {
		return wrap("register signing key", err)
	}
	entries, err := s.kv.List(ctx, bucketVerificationKeys)
	if err != nil {
		return wrap("register signing key", err)
	}
	until := now.Add(grace)
	for _, e := range entries {
		if string(e.Key) == s.keyID {
			continue
		}
		// Do not extend an expiry that a previous start set.
		if !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(until) {
			continue
		}
		err := s.kv.Expire(ctx, bucketVerificationKeys, e.Key, until)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return wrap("expire old key", err)
		}
	}
	return nil
}

// LookupSigner implements auth.SignerLookup. It returns the signing key from
// Options.SigningKey.
func (s *Store) LookupSigner(context.Context, *iauth.AccessClaims) (*iauth.SigningKey, error) {
	return &iauth.SigningKey{
		Issuer: s.issuer,
		KeyID:  s.keyID,
		Method: jwt.SigningMethodEdDSA,
		Key:    s.signer,
	}, nil
}

// LookupVerificationKey implements auth.VerificationKeyLookup. It returns the
// current public key, or an old public key that has not expired.
func (s *Store) LookupVerificationKey(ctx context.Context, issuer, keyID string) (*iauth.VerificationKey, error) {
	if issuer != s.issuer {
		return nil, fmt.Errorf("auth: unknown issuer %q", issuer)
	}
	if keyID == "" {
		return nil, errors.New("auth: token has no key ID")
	}
	if keyID == s.keyID {
		return &iauth.VerificationKey{Method: jwt.SigningMethodEdDSA, Key: s.publicKey}, nil
	}
	data, err := s.kv.Get(ctx, bucketVerificationKeys, []byte(keyID))
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("auth: unknown key ID %q", keyID)
	}
	if err != nil {
		return nil, wrap("get verification key", err)
	}
	var rec verificationKeyRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, wrap("decode verification key", err)
	}
	if len(rec.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("auth: verification key %q has a bad size", keyID)
	}
	return &iauth.VerificationKey{Method: jwt.SigningMethodEdDSA, Key: rec.PublicKey}, nil
}
