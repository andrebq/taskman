package auth

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type IdentityClaims struct {
	jwt.RegisteredClaims
	Scope    string `json:"scope,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

type AccessClaims struct {
	jwt.RegisteredClaims
	Scope    string `json:"scope,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

func (c *AccessClaims) Scopes() []string { return strings.Fields(c.Scope) }

func (c *AccessClaims) HasScope(scope string) bool { return slices.Contains(c.Scopes(), scope) }

func JoinScopes(scopes []string) string { return strings.Join(scopes, " ") }

var scopePattern = regexp.MustCompile(`^[a-z0-9\-:.]+$`)

func ParseScope(scope string) ([]string, error) {
	scopes := strings.Split(scope, " ")
	out := scopes[:0]
	for _, s := range scopes {
		if s == "" {
			continue
		}
		if !scopePattern.MatchString(s) {
			return nil, fmt.Errorf("%w: bad character in %q", ErrInvalidScope, s)
		}
		out = append(out, s)
	}
	return out, nil
}
