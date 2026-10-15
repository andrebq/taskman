package auth

import (
	"context"
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// VerificationKey verifies access tokens. Method is the only algorithm that
// the server accepts with Key. The type of Key depends on Method, as
// golang-jwt documents: for example []byte for HMAC, and the public key for
// EdDSA, RSA and ECDSA.
type VerificationKey struct {
	Method jwt.SigningMethod
	Key    any
}

type VerificationKeyLookup interface {
	LookupVerificationKey(ctx context.Context, issuer, keyID string) (*VerificationKey, error)
}

type VerificationKeyLookupFunc func(ctx context.Context, issuer, keyID string) (*VerificationKey, error)

func (f VerificationKeyLookupFunc) LookupVerificationKey(ctx context.Context, issuer, keyID string) (*VerificationKey, error) {
	return f(ctx, issuer, keyID)
}

func (s *Server) verifyAccessToken(ctx context.Context, token string) (*AccessClaims, error) {
	if s.AccessTokenIssuer == "" || s.AccessTokenAudience == "" || s.VerificationKeys == nil {
		return nil, errors.New("auth: server needs AccessTokenIssuer, AccessTokenAudience and VerificationKeys")
	}
	c := &AccessClaims{}
	err := verifyToken(token, c, func(t *jwt.Token) (jwt.SigningMethod, any, error) {
		if headerString(t, "typ") != typAccessToken {
			return nil, nil, errors.New("auth: token is not an access token")
		}
		vk, err := s.VerificationKeys.LookupVerificationKey(ctx, s.AccessTokenIssuer, headerString(t, "kid"))
		if err != nil {
			return nil, nil, err
		}
		if vk == nil {
			return nil, nil, errors.New("auth: VerificationKeyLookup returned a nil key")
		}
		return vk.Method, vk.Key, nil
	})
	if err != nil {
		return nil, err
	}
	err = validateClaims(c,
		jwt.WithIssuer(s.AccessTokenIssuer),
		jwt.WithAudience(s.AccessTokenAudience),
		jwt.WithLeeway(positiveOrDefault(s.Leeway, defaultLeeway)),
		jwt.WithTimeFunc(s.now),
	)
	if err != nil {
		return nil, err
	}
	return c, nil
}
