package auth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/andrebq/taskman/internal/auth"
)

// clientStore is a KeyLookup. It maps a client public key to the scopes
// that the client can request. A real implementation reads a database.
type clientStore struct {
	scopes map[string][]string // key: string(public key)
}

func (s *clientStore) LookupKey(_ context.Context, clientKey ed25519.PublicKey, _ *auth.IdentityClaims) (auth.ClaimsFilter, error) {
	allowed, ok := s.scopes[string(clientKey)]
	if !ok {
		return nil, auth.ErrUnknownClient
	}
	return auth.ClaimsFilterFunc(func(_ context.Context, req *auth.PermissionRequest) (*auth.AccessClaims, error) {
		if len(req.Scopes) == 0 {
			return nil, auth.ErrInvalidScope
		}
		for _, scope := range req.Scopes {
			if !slices.Contains(allowed, scope) {
				return nil, auth.ErrInvalidScope
			}
		}
		return &auth.AccessClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:  req.Identity.Subject,
				Audience: jwt.ClaimStrings{"https://api.example.com"},
			},
			Scope: auth.JoinScopes(req.Scopes),
		}, nil
	}), nil
}

// replayStore is a ReplayGuard. MarkUsed fails if the token ID of the client
// is already recorded. A real implementation uses a shared store with
// expiry, for example Redis "SET key 1 NX PX ttl".
type replayStore struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (s *replayStore) MarkUsed(_ context.Context, clientKey ed25519.PublicKey, tokenID string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := string(clientKey) + "|" + tokenID
	if until, ok := s.used[key]; ok && time.Now().Before(until) {
		return auth.ErrReplayed
	}
	s.used[key] = time.Now().Add(ttl)
	return nil
}

// Example shows the full flow from outside the package: a client exchanges
// an identity token for an access token, and uses it on an endpoint that
// Server.Middleware protects.
func Example() {
	ctx := context.Background()

	// The client key pair. The server knows only the public key.
	clientPub, clientKey, _ := ed25519.GenerateKey(rand.Reader)

	// The server signs access tokens with an HMAC secret. Any golang-jwt
	// signing method works.
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	signingKey := &auth.SigningKey{
		Issuer: "https://auth.example.com",
		KeyID:  "2026-10",
		Method: jwt.SigningMethodHS256,
		Key:    secret,
	}

	srv := &auth.Server{
		Keys:    &clientStore{scopes: map[string][]string{string(clientPub): {"tasks:read"}}},
		Signers: signingKey,
		Replay:  &replayStore{used: map[string]time.Time{}},

		AccessTokenIssuer:   signingKey.Issuer,
		AccessTokenAudience: "https://api.example.com",
		VerificationKeys: auth.VerificationKeyLookupFunc(func(_ context.Context, _, keyID string) (*auth.VerificationKey, error) {
			if keyID != signingKey.KeyID {
				return nil, errors.New("unknown key ID")
			}
			return &auth.VerificationKey{Method: jwt.SigningMethodHS256, Key: secret}, nil
		}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", srv.Exchange)
	mux.Handle("GET /tasks", srv.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := auth.AccessClaimsFromContext(r.Context())
		fmt.Fprintf(w, "tasks for %s", claims.Subject)
	})))
	hs := httptest.NewServer(mux)
	defer hs.Close()
	srv.Audience = hs.URL + "/token"

	// The client needs only its private key and the token URL.
	client := &auth.Client{
		TokenURL: hs.URL + "/token",
		Subject:  "worker-1",
		Key:      clientKey,
	}
	token, err := client.Token(ctx, &auth.TokenRequest{Scopes: []string{"tasks:read"}})
	if err != nil {
		fmt.Println("token:", err)
		return
	}
	fmt.Println("scope:", token.Scope)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, hs.URL+"/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Println("tasks:", err)
		return
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	fmt.Println("endpoint called with valid access token:", resp.StatusCode, string(body))

	// A request without an access token does not reach the handler.
	resp, err = http.Get(hs.URL + "/tasks")
	if err != nil {
		fmt.Println("tasks:", err)
		return
	}
	resp.Body.Close()
	fmt.Println("status code for missing token?:", resp.StatusCode)

	// A client that the server does not know cannot get a token.
	_, strangerKey, _ := ed25519.GenerateKey(rand.Reader)
	stranger := &auth.Client{TokenURL: client.TokenURL, Subject: "stranger", Key: strangerKey}
	_, err = stranger.Token(ctx, &auth.TokenRequest{Scopes: []string{"tasks:read"}})
	fmt.Println("unknown clients return error?", err != nil)

	// Output:
	// scope: tasks:read
	// endpoint called with valid access token: 200 tasks for worker-1
	// status code for missing token?: 401
	// unknown clients return error? true
}
