package auth

import (
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// typJWT is the header type of identity tokens.
	typJWT = "JWT"
	// typAccessToken is the header type of access tokens (RFC 9068).
	typAccessToken = "at+jwt"

	maxTokenSize = 8 << 10
)

// signToken signs c with method and key. The type of key depends on method,
// as golang-jwt documents.
func signToken(method jwt.SigningMethod, key any, typ, kid string, c jwt.Claims) (string, error) {
	if method == nil || key == nil {
		return "", errors.New("auth: signing method or key is not set")
	}
	t := jwt.NewWithClaims(method, c)
	t.Header["typ"] = typ
	if kid != "" {
		t.Header["kid"] = kid
	}
	return t.SignedString(key)
}

// keyFunc returns the signing method and the key that verify the token t.
type keyFunc func(t *jwt.Token) (jwt.SigningMethod, any, error)

// verifyToken checks the signature of token with the key from keyFn, and
// decodes the claims into c. The "alg" header must match the method that
// keyFn returns, so the token cannot choose the algorithm. It does not
// validate the claims. Call validateClaims before you trust them.
func verifyToken(token string, c jwt.Claims, keyFn keyFunc) error {
	if len(token) > maxTokenSize {
		return errors.New("auth: token is too large")
	}
	_, err := jwt.ParseWithClaims(token, c, func(t *jwt.Token) (any, error) {
		if _, ok := t.Header["crit"]; ok {
			return nil, errors.New("auth: crit header is not supported")
		}
		method, key, err := keyFn(t)
		if err != nil {
			return nil, err
		}
		if method == nil || t.Method == nil || t.Method.Alg() != method.Alg() {
			return nil, fmt.Errorf("auth: alg %q is not allowed for this key", t.Header["alg"])
		}
		return key, nil
	}, jwt.WithoutClaimsValidation())
	return err
}

// validateClaims checks the time claims of c, and the claims that opts
// require. The exp claim is always required.
func validateClaims(c jwt.Claims, opts ...jwt.ParserOption) error {
	opts = append([]jwt.ParserOption{jwt.WithExpirationRequired()}, opts...)
	return jwt.NewValidator(opts...).Validate(c)
}

func headerString(t *jwt.Token, name string) string {
	s, _ := t.Header[name].(string)
	return s
}
