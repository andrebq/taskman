package auth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	defaultIdentityLifetime = time.Minute
	maxResponseSize         = 1 << 20
)

// Client signs identity tokens and exchanges them for access tokens.
type Client struct {
	// TokenURL is the URL of the token endpoint. Required.
	TokenURL string
	// Audience is the "aud" claim of the identity token. It must match
	// Server.Audience. Empty uses TokenURL.
	Audience string
	// Subject is the "sub" claim of the identity token. Required.
	Subject string
	// Key signs the identity token. Key.Public() must return an
	// ed25519.PublicKey, and that key identifies the client. An
	// ed25519.PrivateKey is valid. A KMS or HSM key that implements
	// crypto.Signer is also valid. Required.
	Key crypto.Signer
	// IdentityLifetime is exp - iat of the identity token. Zero uses one
	// minute. It must not be longer than Server.MaxIdentityExpiry.
	IdentityLifetime time.Duration
	// Transport sends the HTTP requests. Nil uses http.DefaultClient.
	Transport http.RoundTripper
	// Now returns the current time. Nil uses time.Now.
	Now func() time.Time
}

// publicKey returns the Ed25519 public key of c.Key. The server does not
// trust this key: it verifies the signature with the key in the "iss" claim.
func (c *Client) publicKey() (ed25519.PublicKey, error) {
	if c.Key == nil {
		return nil, errors.New("auth: client key is not set")
	}
	// Public panics on an ed25519.PrivateKey with a bad size.
	if k, ok := c.Key.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return nil, errors.New("auth: client key has a bad size")
	}
	pub, ok := c.Key.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("auth: client key public key is %T, want ed25519.PublicKey", c.Key.Public())
	}
	return pub, nil
}

// IdentityToken returns a new signed identity token.
func (c *Client) IdentityToken() (string, error) {
	pub, err := c.publicKey()
	if err != nil {
		return "", err
	}
	iss := issuerURI(pub)
	if c.Subject == "" {
		return "", errors.New("auth: client subject is not set")
	}
	aud := c.Audience
	if aud == "" {
		aud = c.TokenURL
	}
	if aud == "" {
		return "", errors.New("auth: client audience is not set")
	}
	jti, err := randomID()
	if err != nil {
		return "", err
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	lifetime := c.IdentityLifetime
	if lifetime <= 0 {
		lifetime = defaultIdentityLifetime
	}
	claims := &IdentityClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer:    iss,
		Subject:   c.Subject,
		Audience:  jwt.ClaimStrings{aud},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(lifetime)),
		ID:        jti,
	}}
	return signToken(jwt.SigningMethodEdDSA, c.Key, typJWT, "", claims)
}

// Token sends a client credentials request to TokenURL and returns the
// access token. It returns an error if the server rejects the request.
func (c *Client) Token(ctx context.Context, req *TokenRequest) (*TokenResponse, error) {
	if c.TokenURL == "" {
		return nil, errors.New("auth: client token URL is not set")
	}
	if req == nil {
		req = &TokenRequest{}
	}
	identity, err := c.IdentityToken()
	if err != nil {
		return nil, err
	}

	form := url.Values{"grant_type": {GrantTypeClientCredentials}}
	if len(req.Scopes) > 0 {
		form.Set("scope", JoinScopes(req.Scopes))
	}
	for _, a := range req.Audiences {
		form.Add("audience", a)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+identity)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		oe := &serverError{Status: resp.StatusCode}
		if err := json.Unmarshal(body, oe); err != nil || oe.Code == "" {
			return nil, fmt.Errorf("auth: token endpoint returned HTTP %d", resp.StatusCode)
		}
		return nil, oe
	}
	var tr TokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("auth: bad token response: %w", err)
	}
	if tr.AccessToken == "" || !strings.EqualFold(tr.TokenType, "Bearer") {
		return nil, errors.New("auth: token response has no bearer access token")
	}
	return &tr, nil
}

func (c *Client) httpClient() *http.Client {
	if c.Transport == nil {
		return http.DefaultClient
	}
	return &http.Client{Transport: c.Transport}
}
