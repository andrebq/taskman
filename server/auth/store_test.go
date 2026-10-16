package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	iauth "github.com/andrebq/taskman/internal/auth"
)

const (
	testIssuer   = "https://auth.taskman.test"
	testAudience = "https://api.taskman.test"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	clk      *clock
	path     string
	store    *Store
	srv      *iauth.Server
	hs       *httptest.Server
	client   *iauth.Client
	record   *Client
	signer   ed25519.PrivateKey
	tokenURL string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	clk := newClock()
	path := filepath.Join(t.TempDir(), "auth.db")
	signer := newSigner(t)
	store, err := Open(ctx, path, Options{Issuer: testIssuer, SigningKey: signer, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec := &Client{
		PublicKey:        pub,
		Name:             "worker one",
		Subjects:         []string{"worker-1"},
		Scopes:           []string{"tasks:read", "tasks:write"},
		Audiences:        []string{testAudience, "https://other.taskman.test"},
		DefaultAudiences: []string{testAudience},
	}
	if err := store.PutClient(ctx, rec); err != nil {
		t.Fatal(err)
	}

	srv := &iauth.Server{
		Keys:                store,
		Signers:             store,
		Replay:              store,
		AccessTokenIssuer:   store.Issuer(),
		AccessTokenAudience: testAudience,
		VerificationKeys:    store,
		Now:                 clk.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", srv.Exchange)
	mux.Handle("GET /tasks", srv.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := iauth.AccessClaimsFromContext(r.Context())
		io.WriteString(w, c.Subject)
	})))
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	tokenURL := hs.URL + "/token"
	srv.Audience = tokenURL

	return &env{
		clk:      clk,
		path:     path,
		store:    store,
		srv:      srv,
		hs:       hs,
		record:   rec,
		signer:   signer,
		tokenURL: tokenURL,
		client:   &iauth.Client{TokenURL: tokenURL, Subject: "worker-1", Key: priv, Now: clk.Now},
	}
}

func newSigner(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// restart closes the store, and opens it again with key, as a server
// restart with a new seed does.
func (e *env) restart(t *testing.T, key ed25519.PrivateKey, grace time.Duration) {
	t.Helper()
	if err := e.store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(context.Background(), e.path, Options{Issuer: testIssuer, SigningKey: key, KeyGrace: grace, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	e.store, e.signer = store, key
	e.srv.Keys, e.srv.Signers, e.srv.Replay, e.srv.VerificationKeys = store, store, store, store
}

func (e *env) token(t *testing.T, scopes ...string) string {
	t.Helper()
	resp, err := e.client.Token(context.Background(), &iauth.TokenRequest{Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	return resp.AccessToken
}

func (e *env) callTasks(t *testing.T, token string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.hs.URL+"/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func wantOAuthError(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "auth: "+code) {
		t.Fatalf("got error %v, want OAuth error %q", err, code)
	}
}

func kid(t *testing.T, token string) string {
	t.Helper()
	tok, _, err := jwt.NewParser().ParseUnverified(token, &jwt.RegisteredClaims{})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := tok.Header["kid"].(string)
	return k
}

func TestExchangeAndMiddleware(t *testing.T) {
	e := newEnv(t)
	resp, err := e.client.Token(context.Background(), &iauth.TokenRequest{Scopes: []string{"tasks:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Scope != "tasks:read" || resp.ExpiresIn != int64((15*time.Minute).Seconds()) {
		t.Fatalf("got response %+v", resp)
	}
	if code := e.callTasks(t, resp.AccessToken); code != http.StatusOK {
		t.Fatalf("protected call: got %d, want 200", code)
	}
	if code := e.callTasks(t, resp.AccessToken+"x"); code != http.StatusUnauthorized {
		t.Fatalf("bad signature: got %d, want 401", code)
	}
}

func TestUnknownAndDisabledClient(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	c := &iauth.Client{TokenURL: e.tokenURL, Subject: "worker-1", Key: stranger, Now: e.clk.Now}
	_, err := c.Token(ctx, &iauth.TokenRequest{Scopes: []string{"tasks:read"}})
	wantOAuthError(t, err, "invalid_client")

	e.record.Disabled = true
	if err := e.store.PutClient(ctx, e.record); err != nil {
		t.Fatal(err)
	}
	_, err = e.client.Token(ctx, &iauth.TokenRequest{Scopes: []string{"tasks:read"}})
	wantOAuthError(t, err, "invalid_client")

	if err := e.store.DeleteClient(ctx, e.record.PublicKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.GetClient(ctx, e.record.PublicKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted client: got %v, want ErrNotFound", err)
	}
}

func TestPermissionChecks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tests := []struct {
		name    string
		subject string
		req     *iauth.TokenRequest
		code    string
	}{
		{"no scope", "worker-1", &iauth.TokenRequest{}, "invalid_scope"},
		{"scope not allowed", "worker-1", &iauth.TokenRequest{Scopes: []string{"admin"}}, "invalid_scope"},
		{"subject not allowed", "worker-2", &iauth.TokenRequest{Scopes: []string{"tasks:read"}}, "unauthorized_client"},
		{"audience not allowed", "worker-1", &iauth.TokenRequest{Scopes: []string{"tasks:read"}, Audiences: []string{"https://evil.test"}}, "invalid_request"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := *e.client
			c.Subject = tt.subject
			_, err := c.Token(ctx, tt.req)
			wantOAuthError(t, err, tt.code)
		})
	}

	// An allowed audience that is not the default works, but the API
	// rejects the token because it is for another audience.
	resp, err := e.client.Token(ctx, &iauth.TokenRequest{Scopes: []string{"tasks:read"}, Audiences: []string{"https://other.taskman.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if code := e.callTasks(t, resp.AccessToken); code != http.StatusUnauthorized {
		t.Fatalf("token for other audience: got %d, want 401", code)
	}
}

func TestClientAccessTokenTTL(t *testing.T) {
	e := newEnv(t)
	e.record.AccessTokenTTL = time.Minute
	if err := e.store.PutClient(context.Background(), e.record); err != nil {
		t.Fatal(err)
	}
	resp, err := e.client.Token(context.Background(), &iauth.TokenRequest{Scopes: []string{"tasks:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ExpiresIn != 60 {
		t.Fatalf("ExpiresIn: got %d, want 60", resp.ExpiresIn)
	}
}

func TestReplayIsRejected(t *testing.T) {
	e := newEnv(t)
	identity, err := e.client.IdentityToken()
	if err != nil {
		t.Fatal(err)
	}
	exchange := func() (int, string) {
		form := url.Values{"grant_type": {iauth.GrantTypeClientCredentials}, "scope": {"tasks:read"}}
		req, _ := http.NewRequest(http.MethodPost, e.tokenURL, strings.NewReader(form.Encode()))
		req.Header.Set("Authorization", "Bearer "+identity)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, body := exchange(); code != http.StatusOK {
		t.Fatalf("first exchange: got %d %s", code, body)
	}
	if code, body := exchange(); code != http.StatusUnauthorized || !strings.Contains(body, "already used") {
		t.Fatalf("replayed exchange: got %d %s, want 401 already used", code, body)
	}
}

func TestReplaySweep(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	pub := e.record.PublicKey
	if err := e.store.MarkUsed(ctx, pub, "a", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := e.store.MarkUsed(ctx, pub, "a", time.Second); !errors.Is(err, iauth.ErrReplayed) {
		t.Fatalf("second MarkUsed: got %v, want ErrReplayed", err)
	}
	if err := e.store.MarkUsed(ctx, pub, "b", 0); err == nil {
		t.Fatal("zero ttl: want error")
	}
	e.clk.Add(2 * sweepInterval)
	if err := e.store.MarkUsed(ctx, pub, "b", time.Second); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.store.kv.DB().QueryRow(`SELECT count(*) FROM kv WHERE bucket = ?`, bucketReplay).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("replay rows after sweep: got %d, want 1", n)
	}
}

func TestLookupVerificationKeyErrors(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sk, _ := e.store.LookupSigner(ctx, nil)
	if _, err := e.store.LookupVerificationKey(ctx, "https://other", sk.KeyID); err == nil {
		t.Fatal("other issuer: want error")
	}
	if _, err := e.store.LookupVerificationKey(ctx, testIssuer, "nope"); err == nil {
		t.Fatal("unknown kid: want error")
	}
	if _, err := e.store.LookupVerificationKey(ctx, testIssuer, ""); err == nil {
		t.Fatal("empty kid: want error")
	}
	vk, err := e.store.LookupVerificationKey(ctx, testIssuer, sk.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if !vk.Key.(ed25519.PublicKey).Equal(sk.Key.(ed25519.PrivateKey).Public()) {
		t.Fatal("verification key does not match signing key")
	}
}

func TestClientValidate(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ok := func() *Client {
		return &Client{PublicKey: pub, Subjects: []string{"s"}, Scopes: []string{"tasks:read"}, Audiences: []string{"a"}, DefaultAudiences: []string{"a"}}
	}
	if err := ok().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(c *Client){
		"short key":           func(c *Client) { c.PublicKey = pub[:10] },
		"empty subject":       func(c *Client) { c.Subjects = []string{""} },
		"scope with space":    func(c *Client) { c.Scopes = []string{"tasks:read tasks:write"} },
		"scope uppercase":     func(c *Client) { c.Scopes = []string{"Tasks"} },
		"empty audience":      func(c *Client) { c.Audiences = []string{""} },
		"default not allowed": func(c *Client) { c.DefaultAudiences = []string{"b"} },
		"negative ttl":        func(c *Client) { c.AccessTokenTTL = -time.Second },
	}
	for name, mutate := range bad {
		c := ok()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestRotateBySeedChange(t *testing.T) {
	e := newEnv(t)
	old := e.token(t, "tasks:read")

	e.restart(t, newSigner(t), 5*time.Minute)
	fresh := e.token(t, "tasks:read")
	if kid(t, fresh) == kid(t, old) {
		t.Fatalf("kid did not change: %q", kid(t, fresh))
	}
	if kid(t, fresh) != keyID(e.signer.Public().(ed25519.PublicKey)) {
		t.Fatal("fresh token kid is not the kid of the new key")
	}
	if code := e.callTasks(t, old); code != http.StatusOK {
		t.Fatalf("old token in grace: got %d, want 200", code)
	}

	e.clk.Add(6 * time.Minute)
	if code := e.callTasks(t, old); code != http.StatusUnauthorized {
		t.Fatalf("old token after grace: got %d, want 401", code)
	}
	if code := e.callTasks(t, fresh); code != http.StatusOK {
		t.Fatalf("fresh token: got %d, want 200", code)
	}
}

func TestRestartDoesNotExtendExpiry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	first := keyID(e.signer.Public().(ed25519.PublicKey))
	e.restart(t, newSigner(t), time.Minute)
	e.clk.Add(time.Second)
	e.restart(t, newSigner(t), time.Hour)
	e.clk.Add(time.Minute)
	if _, err := e.store.LookupVerificationKey(ctx, testIssuer, first); err == nil {
		t.Fatal("first key: want expired after its first grace")
	}
}

func TestOldSeedAgainRemovesExpiry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.signer
	e.restart(t, newSigner(t), time.Minute)
	e.restart(t, a, time.Minute)
	e.clk.Add(time.Hour)
	// The store answers for the current key without a read. Restart with
	// a third key, so the lookup of key a reads the stored record.
	e.restart(t, newSigner(t), time.Minute)
	if _, err := e.store.LookupVerificationKey(ctx, testIssuer, keyID(a.Public().(ed25519.PublicKey))); err != nil {
		t.Fatalf("key a after it was current again: %v", err)
	}
}

func TestRestartSameKeyKeepsClients(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	before := e.token(t, "tasks:read")
	e.restart(t, e.signer, 0)
	if code := e.callTasks(t, before); code != http.StatusOK {
		t.Fatalf("token after restart with same key: got %d, want 200", code)
	}
	clients, err := e.store.ListClients(ctx)
	if err != nil || len(clients) != 1 || !clients[0].PublicKey.Equal(e.record.PublicKey) {
		t.Fatalf("clients after restart: got %v, %v", clients, err)
	}
	if clients[0].CreatedAt.IsZero() {
		t.Fatal("CreatedAt is not set")
	}
}

func TestPrivateKeyIsNotStored(t *testing.T) {
	e := newEnv(t)
	old := e.signer
	e.token(t, "tasks:read")
	e.restart(t, newSigner(t), time.Minute)
	e.token(t, "tasks:read")
	if err := e.store.Close(); err != nil {
		t.Fatal(err)
	}
	// Read every file of the database, including the WAL, and look for
	// the private key bytes.
	files, _ := filepath.Glob(e.path + "*")
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []ed25519.PrivateKey{old, e.signer} {
			for _, secret := range [][]byte{k.Seed(), k, []byte(base64.StdEncoding.EncodeToString(k.Seed())), []byte(base64.StdEncoding.EncodeToString(k))} {
				if bytes.Contains(data, secret) {
					t.Fatalf("%s contains private key material", filepath.Base(f))
				}
			}
		}
	}
}

func TestOpenValidatesOptions(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "x.db")
	k := newSigner(t)
	bad := map[string]Options{
		"no issuer":      {SigningKey: k},
		"no signing key": {Issuer: testIssuer},
		"bad key size":   {Issuer: testIssuer, SigningKey: k[:10]},
		"negative grace": {Issuer: testIssuer, SigningKey: k, KeyGrace: -time.Second},
	}
	for name, opts := range bad {
		if s, err := Open(ctx, path, opts); err == nil {
			s.Close()
			t.Errorf("%s: want error", name)
		}
	}
}

func TestKeyFromEnv(t *testing.T) {
	env := func(seed string) func(string) string {
		return func(k string) string {
			if k == EnvSeed {
				return seed
			}
			return ""
		}
	}
	pub := func(seed string) ed25519.PublicKey {
		t.Helper()
		k, err := KeyFromEnv(env(seed))
		if err != nil {
			t.Fatal(err)
		}
		return k.Public().(ed25519.PublicKey)
	}
	if !pub("seed-one").Equal(pub("seed-one")) {
		t.Fatal("same seed gave different keys")
	}
	if pub("seed-one").Equal(pub("seed-two")) {
		t.Fatal("different seeds gave the same key")
	}
	if _, err := KeyFromEnv(env("")); err == nil {
		t.Fatal("missing seed: want error")
	}
}
