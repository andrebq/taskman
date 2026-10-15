package auth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type fixture struct {
	srv        *Server
	httpSrv    *httptest.Server
	client     *Client
	signingKey *SigningKey
	// verificationKey is what the server's VerificationKeyLookup returns.
	verificationKey *VerificationKey
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// fakeReplay is a ReplayGuard for tests. It never removes a record.
type fakeReplay struct{ seen sync.Map }

func (f *fakeReplay) key(pub ed25519.PublicKey, id string) string { return string(pub) + "|" + id }

func (f *fakeReplay) MarkUsed(_ context.Context, pub ed25519.PublicKey, id string, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("ttl must be positive")
	}
	if _, loaded := f.seen.LoadOrStore(f.key(pub, id), ttl); loaded {
		return ErrReplayed
	}
	return nil
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	clientKey := newKey(t)
	client := &Client{Subject: "worker-1", Key: clientKey}
	serverKey := newKey(t)
	sk := &SigningKey{Issuer: "https://auth.taskman.test", KeyID: "k1", Method: jwt.SigningMethodEdDSA, Key: serverKey}
	vk := &VerificationKey{Method: jwt.SigningMethodEdDSA, Key: serverKey.Public()}
	registered := clientKey.Public().(ed25519.PublicKey)
	policy := &testPolicy{
		Subjects:         []string{"worker-1"},
		Scopes:           []string{"tasks:read", "tasks:write"},
		Audiences:        []string{"https://api.taskman.test"},
		DefaultAudiences: []string{"https://api.taskman.test"},
	}
	srv := &Server{
		Keys: KeyLookupFunc(func(_ context.Context, pub ed25519.PublicKey, _ *IdentityClaims) (ClaimsFilter, error) {
			if !registered.Equal(pub) {
				return nil, ErrUnknownClient
			}
			return policy, nil
		}),
		Signers: sk,
		Replay:  &fakeReplay{},

		AccessTokenIssuer:   sk.Issuer,
		AccessTokenAudience: "https://api.taskman.test",
		VerificationKeys: VerificationKeyLookupFunc(func(_ context.Context, _, kid string) (*VerificationKey, error) {
			if kid != sk.KeyID {
				return nil, errors.New("unknown key ID")
			}
			return vk, nil
		}),
	}
	hs := httptest.NewServer(http.HandlerFunc(srv.Exchange))
	t.Cleanup(hs.Close)
	srv.Audience = hs.URL + "/token"
	client.TokenURL = hs.URL + "/token"
	return &fixture{
		srv:        srv,
		httpSrv:    hs,
		client:     client,
		signingKey: sk,

		verificationKey: vk,
	}
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var oe *serverError
	if !errors.As(err, &oe) {
		t.Fatalf("got error %v, want OAuth error %q", err, code)
	}
	if oe.Code != code {
		t.Fatalf("got code %q (%s), want %q", oe.Code, oe.Description, code)
	}
}

func TestExchangeAndVerify(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	resp, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Scope != "tasks:read" || resp.ExpiresIn != int64(defaultAccessTokenTTL/time.Second) {
		t.Fatalf("bad response: %+v", resp)
	}
	claims, err := f.srv.verifyAccessToken(ctx, resp.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	iss := issuerURI(f.client.Key.Public().(ed25519.PublicKey))
	if claims.Subject != "worker-1" || claims.ClientID != iss || !claims.HasScope("tasks:read") {
		t.Fatalf("bad claims: %+v", claims)
	}
}

func TestRejections(t *testing.T) {
	ctx := context.Background()

	t.Run("scope not allowed", func(t *testing.T) {
		f := newFixture(t)
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"admin"}})
		wantCode(t, err, codeInvalidScope)
	})
	t.Run("no scope and no default", func(t *testing.T) {
		f := newFixture(t)
		_, err := f.client.Token(ctx, nil)
		wantCode(t, err, codeInvalidScope)
	})
	t.Run("audience not allowed", func(t *testing.T) {
		f := newFixture(t)
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}, Audiences: []string{"https://other"}})
		wantCode(t, err, codeInvalidRequest)
	})
	t.Run("subject not allowed", func(t *testing.T) {
		f := newFixture(t)
		f.client.Subject = "intruder"
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
		wantCode(t, err, codeUnauthorizedClient)
	})
	t.Run("unknown issuer", func(t *testing.T) {
		f := newFixture(t)
		f.client.Key = newKey(t)
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
		wantCode(t, err, codeInvalidClient)
	})
	t.Run("wrong identity audience", func(t *testing.T) {
		f := newFixture(t)
		f.client.Audience = "https://elsewhere/token"
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
		wantCode(t, err, codeInvalidClient)
	})
	t.Run("expired identity", func(t *testing.T) {
		f := newFixture(t)
		f.client.Now = func() time.Time { return time.Now().Add(-10 * time.Minute) }
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
		wantCode(t, err, codeInvalidClient)
	})
	t.Run("identity expires too late", func(t *testing.T) {
		f := newFixture(t)
		now := time.Unix(time.Now().Unix(), 0)
		f.srv.Now = func() time.Time { return now }
		f.client.Now = f.srv.Now

		f.client.IdentityLifetime = 2 * time.Minute
		if _, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}}); err != nil {
			t.Fatalf("exp at now+2m: %v", err)
		}
		f.client.IdentityLifetime = 2*time.Minute + time.Second
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
		wantCode(t, err, codeInvalidClient)
	})
	t.Run("issuer key of another client", func(t *testing.T) {
		f := newFixture(t)
		registered := f.client.Key.Public().(ed25519.PublicKey)
		claims := &IdentityClaims{RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuerURI(registered),
			Subject:   "worker-1",
			Audience:  jwt.ClaimStrings{f.srv.Audience},
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			ID:        "forged",
		}}
		forged, err := signToken(jwt.SigningMethodEdDSA, newKey(t), typJWT, "", claims)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.exchange(forged, &TokenRequest{Scopes: []string{"tasks:read"}})
		wantCode(t, err, codeInvalidClient)
	})
	t.Run("lookup failure is a server error", func(t *testing.T) {
		f := newFixture(t)
		f.srv.Keys = KeyLookupFunc(func(context.Context, ed25519.PublicKey, *IdentityClaims) (ClaimsFilter, error) {
			return nil, errors.New("database is down")
		})
		_, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
		wantCode(t, err, codeServerError)
		if strings.Contains(err.Error(), "database") {
			t.Fatalf("internal error text sent to the client: %v", err)
		}
	})
}

func TestReplayAndTampering(t *testing.T) {
	f := newFixture(t)
	req := &TokenRequest{Scopes: []string{"tasks:read"}}

	id, err := f.client.IdentityToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.exchange(id, req); err != nil {
		t.Fatal(err)
	}
	_, err = f.exchange(id, req)
	wantCode(t, err, codeInvalidClient)

	id, _ = f.client.IdentityToken()
	parts := strings.Split(id, ".")
	var c IdentityClaims
	raw, _ := b64.DecodeString(parts[1])
	_ = json.Unmarshal(raw, &c)
	c.Subject = "someone-else"
	raw, _ = json.Marshal(c)
	tampered := parts[0] + "." + b64.EncodeToString(raw) + "." + parts[2]
	_, err = f.exchange(tampered, req)
	wantCode(t, err, codeInvalidClient)

	none := b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."
	_, err = f.exchange(none, req)
	wantCode(t, err, codeInvalidClient)
}

func TestSignedTokenIsUsedBeforeClaimsCheck(t *testing.T) {
	f := newFixture(t)
	replay := f.srv.Replay.(*fakeReplay)
	pub := f.client.Key.Public().(ed25519.PublicKey)

	f.client.Audience = "https://elsewhere/token"
	id, _ := f.client.IdentityToken()
	_, err := f.exchange(id, &TokenRequest{Scopes: []string{"tasks:read"}})
	wantCode(t, err, codeInvalidClient)

	parts := strings.Split(id, ".")
	raw, _ := b64.DecodeString(parts[1])
	var c IdentityClaims
	_ = json.Unmarshal(raw, &c)
	ttl, ok := replay.seen.Load(replay.key(pub, c.ID))
	if !ok {
		t.Fatal("signed token with bad claims was not marked as used")
	}
	if max := positiveOrDefault(f.srv.MaxIdentityExpiry, defaultMaxIdentityExpiry) + positiveOrDefault(f.srv.Leeway, defaultLeeway); ttl.(time.Duration) > max {
		t.Fatalf("ttl %s is longer than %s", ttl, max)
	}

	f.client.Key = newKey(t)
	id, _ = f.client.IdentityToken()
	before := 0
	replay.seen.Range(func(any, any) bool { before++; return true })
	_, err = f.exchange(id, &TokenRequest{Scopes: []string{"tasks:read"}})
	wantCode(t, err, codeInvalidClient)
	after := 0
	replay.seen.Range(func(any, any) bool { after++; return true })
	if after != before {
		t.Fatal("token from an unknown client was marked as used")
	}
}

func TestAccessTokenIsNotAnIdentity(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	resp, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.exchange(resp.AccessToken, &TokenRequest{Scopes: []string{"tasks:read"}})
	wantCode(t, err, codeInvalidClient)

	id, _ := f.client.IdentityToken()
	if _, err := f.srv.verifyAccessToken(ctx, id); err == nil {
		t.Fatal("verifier accepted an identity token as an access token")
	}
}

func TestHTTPProtocol(t *testing.T) {
	f := newFixture(t)
	id, _ := f.client.IdentityToken()
	post := func(body string, auth string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, f.client.TokenURL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	form := url.Values{"grant_type": {"password"}}.Encode()
	if resp := post(form, "Bearer "+id); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsupported grant: got %d", resp.StatusCode)
	}
	form = url.Values{"grant_type": {GrantTypeClientCredentials}, "scope": {"tasks:read"}}.Encode()
	resp := post(form, "")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("missing auth: got %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing Cache-Control: no-store")
	}
}

type countingTransport struct{ n atomic.Int32 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}

func TestCustomTransport(t *testing.T) {
	f := newFixture(t)
	tr := &countingTransport{}
	f.client.Transport = tr
	if _, err := f.client.Token(context.Background(), &TokenRequest{Scopes: []string{"tasks:write"}}); err != nil {
		t.Fatal(err)
	}
	if tr.n.Load() != 1 {
		t.Fatalf("custom transport used %d times, want 1", tr.n.Load())
	}
}

func TestIssuerURI(t *testing.T) {
	pub := newKey(t).Public().(ed25519.PublicKey)
	got, err := publicKeyFromIssuer(issuerURI(pub))
	if err != nil || !pub.Equal(got) {
		t.Fatalf("got %v, %v", got, err)
	}
	enc := b64.EncodeToString(pub)
	for _, bad := range []string{
		"",
		enc,
		"https://clients.taskman.test/keys/" + enc,
		"urn:taskman:ed25519:short",
		issuerURI(pub) + "=",
		issuerURI(pub) + "?q=1",
	} {
		if _, err := publicKeyFromIssuer(bad); err == nil {
			t.Fatalf("issuer %q: want error", bad)
		}
	}
}

func TestParseScope(t *testing.T) {
	got, err := ParseScope("  tasks:read  api.v1:write-all 42 ")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"tasks:read", "api.v1:write-all", "42"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"Tasks:read", "tasks_read", "tasks/read", "tasks\tread", "tâsks", `"x"`} {
		if _, err := ParseScope(bad); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("scope %q: got %v, want ErrInvalidScope", bad, err)
		}
	}
}

// opaqueSigner hides the private key, like a KMS or HSM key. It reports pub
// as its public key and signs with key.
type opaqueSigner struct {
	pub ed25519.PublicKey
	key ed25519.PrivateKey
}

func (s opaqueSigner) Public() crypto.PublicKey { return s.pub }

func (s opaqueSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, msg, opts)
}

func TestClientSigner(t *testing.T) {
	ctx := context.Background()
	req := &TokenRequest{Scopes: []string{"tasks:read"}}

	f := newFixture(t)
	key := f.client.Key.(ed25519.PrivateKey)
	f.client.Key = opaqueSigner{pub: key.Public().(ed25519.PublicKey), key: key}
	if _, err := f.client.Token(ctx, req); err != nil {
		t.Fatalf("opaque signer: %v", err)
	}

	f = newFixture(t)
	registered := f.client.Key.Public().(ed25519.PublicKey)
	f.client.Key = opaqueSigner{pub: registered, key: newKey(t)}
	_, err := f.client.Token(ctx, req)
	wantCode(t, err, codeInvalidClient)

	for _, bad := range []crypto.Signer{nil, ed25519.PrivateKey{1, 2, 3}} {
		c := &Client{TokenURL: "https://x/token", Subject: "s", Key: bad}
		if _, err := c.IdentityToken(); err == nil {
			t.Fatalf("key %v: want error", bad)
		}
	}
}

// testPolicy is a static ClaimsFilter for tests.
type testPolicy struct {
	Subjects         []string
	Scopes           []string
	Audiences        []string
	DefaultAudiences []string
}

func (p *testPolicy) CheckPermission(_ context.Context, req *PermissionRequest) (*AccessClaims, error) {
	if !slices.Contains(p.Subjects, req.Identity.Subject) {
		return nil, ErrAccessDenied
	}
	if len(req.Scopes) == 0 {
		return nil, ErrInvalidScope
	}
	for _, s := range req.Scopes {
		if !slices.Contains(p.Scopes, s) {
			return nil, ErrInvalidScope
		}
	}
	auds := req.Audiences
	if len(auds) == 0 {
		auds = p.DefaultAudiences
	}
	for _, a := range auds {
		if !slices.Contains(p.Audiences, a) {
			return nil, ErrInvalidRequest
		}
	}
	return &AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{Subject: req.Identity.Subject, Audience: auds},
		Scope:            JoinScopes(req.Scopes),
	}, nil
}

func TestMiddleware(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var got *AccessClaims
	h := f.srv.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = AccessClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	call := func(auth string) *httptest.ResponseRecorder {
		got = nil
		req := httptest.NewRequest(http.MethodGet, "/tasks", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := call("")
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" || got != nil {
		t.Fatalf("no token: got %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	id, _ := f.client.IdentityToken()
	rec = call("Bearer " + id)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "invalid_token") || got != nil {
		t.Fatalf("identity token: got %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	resp, err := f.client.Token(ctx, &TokenRequest{Scopes: []string{"tasks:read"}})
	if err != nil {
		t.Fatal(err)
	}
	rec = call("Bearer " + resp.AccessToken)
	if rec.Code != http.StatusNoContent || got == nil || got.Subject != "worker-1" || !got.HasScope("tasks:read") {
		t.Fatalf("access token: got %d, claims %+v", rec.Code, got)
	}

	f.srv.AccessTokenAudience = "https://other.taskman.test"
	if rec = call("Bearer " + resp.AccessToken); rec.Code != http.StatusUnauthorized || got != nil {
		t.Fatalf("wrong audience: got %d", rec.Code)
	}
}

// exchange sends a token request with identityToken straight to the server,
// without the Client.
func (f *fixture) exchange(identityToken string, req *TokenRequest) (*TokenResponse, error) {
	form := url.Values{"grant_type": {GrantTypeClientCredentials}, "scope": {JoinScopes(req.Scopes)}}
	r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+identityToken)
	return f.srv.exchange(httptest.NewRecorder(), r)
}

func TestAccessTokenAlgorithms(t *testing.T) {
	ctx := context.Background()
	req := &TokenRequest{Scopes: []string{"tasks:read"}}

	t.Run("symmetric key", func(t *testing.T) {
		f := newFixture(t)
		secret := []byte("0123456789abcdef0123456789abcdef")
		*f.signingKey = SigningKey{Issuer: f.signingKey.Issuer, KeyID: "k1", Method: jwt.SigningMethodHS256, Key: secret}
		*f.verificationKey = VerificationKey{Method: jwt.SigningMethodHS256, Key: secret}
		resp, err := f.client.Token(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.srv.verifyAccessToken(ctx, resp.AccessToken); err != nil {
			t.Fatalf("HS256 access token: %v", err)
		}
	})

	t.Run("token cannot choose the algorithm", func(t *testing.T) {
		f := newFixture(t)
		// The attacker signs with HMAC, and uses the server public key as
		// the HMAC secret.
		pub := []byte(f.verificationKey.Key.(ed25519.PublicKey))
		claims := &AccessClaims{RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    f.signingKey.Issuer,
			Subject:   "worker-1",
			Audience:  jwt.ClaimStrings{f.srv.AccessTokenAudience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		}}
		forged, err := signToken(jwt.SigningMethodHS256, pub, typAccessToken, "k1", claims)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.srv.verifyAccessToken(ctx, forged); err == nil {
			t.Fatal("server accepted an HS256 token for an EdDSA key")
		}
	})

	t.Run("identity token must be EdDSA", func(t *testing.T) {
		f := newFixture(t)
		pub := f.client.Key.Public().(ed25519.PublicKey)
		claims := &IdentityClaims{RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuerURI(pub),
			Subject:   "worker-1",
			Audience:  jwt.ClaimStrings{f.srv.Audience},
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			ID:        "hs256",
		}}
		forged, err := signToken(jwt.SigningMethodHS256, []byte(pub), typJWT, "", claims)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.exchange(forged, req)
		wantCode(t, err, codeInvalidClient)
	})
}

func TestIdentityMaxAge(t *testing.T) {
	ctx := context.Background()
	req := &TokenRequest{Scopes: []string{"tasks:read"}}
	f := newFixture(t)
	now := time.Unix(time.Now().Unix(), 0)
	f.srv.Now = func() time.Time { return now }

	// exp stays at now+1m, inside the expiry limit. Only iat moves.
	f.client.Now = func() time.Time { return now.Add(-3 * time.Minute) }
	f.client.IdentityLifetime = 4 * time.Minute
	if _, err := f.client.Token(ctx, req); err != nil {
		t.Fatalf("iat at now-3m: %v", err)
	}

	f.client.Now = func() time.Time { return now.Add(-3*time.Minute - time.Second) }
	f.client.IdentityLifetime = 4*time.Minute + time.Second
	_, err := f.client.Token(ctx, req)
	wantCode(t, err, codeInvalidClient)
}
