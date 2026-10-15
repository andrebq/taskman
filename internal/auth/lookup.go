package auth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type KeyLookup interface {
	LookupKey(ctx context.Context, clientKey ed25519.PublicKey, claims *IdentityClaims) (ClaimsFilter, error)
}

type KeyLookupFunc func(ctx context.Context, clientKey ed25519.PublicKey, claims *IdentityClaims) (ClaimsFilter, error)

func (f KeyLookupFunc) LookupKey(ctx context.Context, clientKey ed25519.PublicKey, claims *IdentityClaims) (ClaimsFilter, error) {
	return f(ctx, clientKey, claims)
}

type PermissionRequest struct {
	Now       time.Time
	Identity  *IdentityClaims
	Scopes    []string
	Audiences []string
}

type ClaimsFilter interface {
	CheckPermission(ctx context.Context, req *PermissionRequest) (*AccessClaims, error)
}

type ClaimsFilterFunc func(ctx context.Context, req *PermissionRequest) (*AccessClaims, error)

func (f ClaimsFilterFunc) CheckPermission(ctx context.Context, req *PermissionRequest) (*AccessClaims, error) {
	return f(ctx, req)
}

type SignerLookup interface {
	LookupSigner(ctx context.Context, claims *AccessClaims) (*SigningKey, error)
}

type SignerLookupFunc func(ctx context.Context, claims *AccessClaims) (*SigningKey, error)

func (f SignerLookupFunc) LookupSigner(ctx context.Context, claims *AccessClaims) (*SigningKey, error) {
	return f(ctx, claims)
}

// SigningKey signs access tokens. Method is any golang-jwt signing method,
// symmetric (HMAC) or asymmetric. The type of Key depends on Method, as
// golang-jwt documents: for example []byte for HMAC, and a crypto.Signer
// for EdDSA, RSA and ECDSA.
type SigningKey struct {
	Issuer string
	KeyID  string
	Method jwt.SigningMethod
	Key    any
}

func (k *SigningKey) LookupSigner(context.Context, *AccessClaims) (*SigningKey, error) { return k, nil }

func (k *SigningKey) Sign(claims *AccessClaims) (string, error) {
	if k == nil || k.Method == nil || k.Key == nil {
		return "", errors.New("auth: signing key is not set")
	}
	if k.Issuer == "" {
		return "", errors.New("auth: signing key has no issuer")
	}
	claims.Issuer = k.Issuer
	return signToken(k.Method, k.Key, typAccessToken, k.KeyID, claims)
}
