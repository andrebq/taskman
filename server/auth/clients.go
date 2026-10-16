package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"

	iauth "github.com/andrebq/taskman/internal/auth"
)

const bucketClients = "clients"

// Client is a registered client. The client public key is the client
// identity. Client is also the ClaimsFilter that LookupKey returns for that
// key.
//
// The allow lists deny by default: an empty list allows nothing.
type Client struct {
	PublicKey ed25519.PublicKey `json:"public_key"`
	// Name is a label for operators. The server does not use it.
	Name string `json:"name,omitempty"`
	// Subjects are the "sub" claims that the client can put in its
	// identity tokens.
	Subjects []string `json:"subjects"`
	// Scopes are the scopes that the client can request.
	Scopes []string `json:"scopes"`
	// Audiences are the audiences that the client can request.
	Audiences []string `json:"audiences"`
	// DefaultAudiences are the audiences of the access token when the
	// request has no audience. Each must be in Audiences.
	DefaultAudiences []string `json:"default_audiences,omitempty"`
	// AccessTokenTTL is the lifetime of the access tokens of this client.
	// Zero uses auth.Server.AccessTokenTTL.
	AccessTokenTTL time.Duration `json:"access_token_ttl,omitempty"`
	// Disabled clients cannot get access tokens.
	Disabled bool `json:"disabled,omitempty"`
	// CreatedAt is set by PutClient if it is zero.
	CreatedAt time.Time `json:"created_at"`
}

// Validate checks that c can be stored.
func (c *Client) Validate() error {
	if len(c.PublicKey) != ed25519.PublicKeySize {
		return errors.New("auth: client public key must be an Ed25519 public key")
	}
	if slices.Contains(c.Subjects, "") {
		return errors.New("auth: client subject is empty")
	}
	for _, sc := range c.Scopes {
		if got, err := iauth.ParseScope(sc); err != nil || len(got) != 1 || got[0] != sc {
			return fmt.Errorf("auth: client scope %q is not valid", sc)
		}
	}
	if slices.Contains(c.Audiences, "") {
		return errors.New("auth: client audience is empty")
	}
	for _, a := range c.DefaultAudiences {
		if !slices.Contains(c.Audiences, a) {
			return fmt.Errorf("auth: default audience %q is not in Audiences", a)
		}
	}
	if c.AccessTokenTTL < 0 {
		return errors.New("auth: client access token TTL is negative")
	}
	return nil
}

// CheckPermission implements auth.ClaimsFilter. The request must have at
// least one scope, and every scope, audience and the subject must be in the
// allow lists of c.
func (c *Client) CheckPermission(_ context.Context, req *iauth.PermissionRequest) (*iauth.AccessClaims, error) {
	if c.Disabled {
		return nil, iauth.ErrUnknownClient
	}
	if !slices.Contains(c.Subjects, req.Identity.Subject) {
		return nil, fmt.Errorf("%w: subject %q", iauth.ErrAccessDenied, req.Identity.Subject)
	}
	if len(req.Scopes) == 0 {
		return nil, fmt.Errorf("%w: no scope requested", iauth.ErrInvalidScope)
	}
	for _, sc := range req.Scopes {
		if !slices.Contains(c.Scopes, sc) {
			return nil, fmt.Errorf("%w: %q", iauth.ErrInvalidScope, sc)
		}
	}
	auds := req.Audiences
	if len(auds) == 0 {
		auds = c.DefaultAudiences
	}
	if len(auds) == 0 {
		return nil, fmt.Errorf("%w: no audience requested and no default audience", iauth.ErrInvalidRequest)
	}
	for _, a := range auds {
		if !slices.Contains(c.Audiences, a) {
			return nil, fmt.Errorf("%w: audience %q", iauth.ErrInvalidRequest, a)
		}
	}
	claims := &iauth.AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:  req.Identity.Subject,
			Audience: slices.Clone(auds),
		},
		Scope: iauth.JoinScopes(req.Scopes),
	}
	if c.AccessTokenTTL > 0 {
		claims.ExpiresAt = jwt.NewNumericDate(req.Now.Add(c.AccessTokenTTL))
	}
	return claims, nil
}

// LookupKey implements auth.KeyLookup. It returns auth.ErrUnknownClient if
// the key is not registered or the client is disabled.
func (s *Store) LookupKey(ctx context.Context, clientKey ed25519.PublicKey, _ *iauth.IdentityClaims) (iauth.ClaimsFilter, error) {
	c, err := s.GetClient(ctx, clientKey)
	if errors.Is(err, ErrNotFound) {
		return nil, iauth.ErrUnknownClient
	}
	if err != nil {
		return nil, err
	}
	if c.Disabled {
		return nil, iauth.ErrUnknownClient
	}
	return c, nil
}

// PutClient adds the client, or replaces the client with the same public
// key.
func (s *clients) PutClient(ctx context.Context, c *Client) error {
	if err := c.Validate(); err != nil {
		return err
	}
	rec := *c
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	data, err := json.Marshal(&rec)
	if err != nil {
		return wrap("put client", err)
	}
	return wrap("put client", s.kv.Put(ctx, bucketClients, c.PublicKey, data))
}

// GetClient returns the client with the public key. It returns ErrNotFound
// if the key is not registered.
func (s *clients) GetClient(ctx context.Context, publicKey ed25519.PublicKey) (*Client, error) {
	data, err := s.kv.Get(ctx, bucketClients, publicKey)
	if err != nil {
		return nil, wrap("get client", err)
	}
	return decodeClient(data)
}

// DeleteClient removes the client with the public key. It is not an error if
// the key is not registered. Access tokens that the client already has stay
// valid until they expire.
func (s *clients) DeleteClient(ctx context.Context, publicKey ed25519.PublicKey) error {
	return wrap("delete client", s.kv.Delete(ctx, bucketClients, publicKey))
}

// ListClients returns all clients, sorted by public key.
func (s *clients) ListClients(ctx context.Context) ([]*Client, error) {
	entries, err := s.kv.List(ctx, bucketClients)
	if err != nil {
		return nil, wrap("list clients", err)
	}
	out := make([]*Client, 0, len(entries))
	for _, e := range entries {
		c, err := decodeClient(e.Value)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func decodeClient(data []byte) (*Client, error) {
	var c Client
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, wrap("decode client", err)
	}
	return &c, nil
}
