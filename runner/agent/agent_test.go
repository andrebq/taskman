package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/andrebq/taskman/api"
	"github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/runner"
)

// taskStore is an api.TaskLister and api.OutputWriter for one client. It
// lists a task until the agent sends Done for it.
type taskStore struct {
	clientID string

	mu      sync.Mutex
	tasks   []runner.TaskDef
	outputs map[string][]*runner.TaskOutput
}

func (s *taskStore) ListTasks(_ context.Context, clientID string) ([]runner.TaskDef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if clientID != s.clientID {
		return nil, api.ErrForbidden
	}
	var open []runner.TaskDef
	for _, t := range s.tasks {
		if !s.doneLocked(t.ID) {
			open = append(open, t)
		}
	}
	return open, nil
}

func (s *taskStore) WriteOutput(_ context.Context, clientID string, out *runner.TaskOutput) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if clientID != s.clientID {
		return api.ErrForbidden
	}
	s.outputs[out.TaskID] = append(s.outputs[out.TaskID], out)
	return nil
}

func (s *taskStore) doneLocked(id string) bool {
	return slices.ContainsFunc(s.outputs[id], func(o *runner.TaskOutput) bool { return o.Done })
}

// result joins the batches of a task.
func (s *taskStore) result(id string) (stdout, stderr []string, final *runner.TaskOutput) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.outputs[id] {
		for _, l := range o.Stdout {
			stdout = append(stdout, l.Content)
		}
		for _, l := range o.Stderr {
			stderr = append(stderr, l.Content)
		}
		if o.Done {
			final = o
		}
	}
	return stdout, stderr, final
}

func (s *taskStore) allDone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tasks {
		if !s.doneLocked(t.ID) {
			return false
		}
	}
	return true
}

// noReplay accepts every identity token. The agent gets few tokens in the
// test, and replays are not part of the test.
type noReplay struct{}

func (noReplay) MarkUsed(context.Context, ed25519.PublicKey, string, time.Duration) error { return nil }

// newTestServer starts the auth and API servers. It accepts only key.
func newTestServer(t *testing.T, key ed25519.PublicKey, store *taskStore) *httptest.Server {
	t.Helper()
	secret := []byte("0123456789abcdef0123456789abcdef")
	signing := &auth.SigningKey{Issuer: "urn:test", KeyID: "k1", Method: jwt.SigningMethodHS256, Key: secret}
	authSrv := &auth.Server{
		Keys: auth.KeyLookupFunc(func(_ context.Context, clientKey ed25519.PublicKey, _ *auth.IdentityClaims) (auth.ClaimsFilter, error) {
			if !clientKey.Equal(key) {
				return nil, auth.ErrUnknownClient
			}
			return auth.ClaimsFilterFunc(func(_ context.Context, req *auth.PermissionRequest) (*auth.AccessClaims, error) {
				return &auth.AccessClaims{RegisteredClaims: jwt.RegisteredClaims{
					Subject:  req.Identity.Subject,
					Audience: jwt.ClaimStrings{"urn:test-api"},
				}}, nil
			}), nil
		}),
		Signers:             signing,
		Replay:              noReplay{},
		AccessTokenIssuer:   signing.Issuer,
		AccessTokenAudience: "urn:test-api",
		VerificationKeys: auth.VerificationKeyLookupFunc(func(context.Context, string, string) (*auth.VerificationKey, error) {
			return &auth.VerificationKey{Method: jwt.SigningMethodHS256, Key: secret}, nil
		}),
	}
	apiMux := http.NewServeMux()
	(&api.Handler{Tasks: store, Outputs: store, Logger: discardLogger()}).Register(apiMux)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", authSrv.Exchange)
	mux.Handle("/tasks", authSrv.Middleware(apiMux))
	mux.Handle("/tasks/", authSrv.Middleware(apiMux))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	authSrv.Audience = srv.URL + "/token"
	return srv
}

func TestAgentRunsTasks(t *testing.T) {
	t.Setenv("TASKMAN_LEAK_CHECK", "must-not-leak")
	key, err := KeyFromEnv(envMap(map[string]string{EnvSeed: "integration-test-seed"}))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)

	var many []string
	for i := range 25 {
		many = append(many, "line"+string(rune('a'+i)))
	}
	store := &taskStore{
		clientID: "urn:taskman:ed25519:" + base64.RawURLEncoding.EncodeToString(pub),
		outputs:  map[string][]*runner.TaskOutput{},
		tasks: []runner.TaskDef{
			{ID: "echo", Driver: DriverRawExec, Arguments: []string{"/bin/sh", "-c", "cat; echo oops >&2"}, Input: strings.Join(many, "\n") + "\n"},
			{ID: "env", Driver: DriverRawExec, Arguments: []string{"/usr/bin/env"}},
			{ID: "exit", Driver: DriverRawExec, Arguments: []string{"/bin/sh", "-c", "exit 3"}},
			{ID: "missing", Driver: DriverRawExec, Arguments: []string{"/does/not/exist"}},
			{ID: "unknown", Driver: "docker"},
		},
	}
	srv := newTestServer(t, pub, store)

	ctx, cancel := context.WithCancel(t.Context())
	a := &Agent{
		BaseURL:       srv.URL + "/",
		Key:           key,
		PollInterval:  20 * time.Millisecond,
		MaxConcurrent: 2,
		Drivers:       map[string]Driver{DriverRawExec: RawExec{}},
		Logger:        discardLogger(),
	}
	errc := make(chan error, 1)
	go func() { errc <- a.Run(ctx) }()
	waitFor(t, 10*time.Second, store.allDone)
	cancel()
	if err := <-errc; err != context.Canceled {
		t.Fatalf("Run returned %v, want context.Canceled", err)
	}

	stdout, stderr, final := store.result("echo")
	if !slices.Equal(stdout, many) || !slices.Equal(stderr, []string{"oops"}) || final.ExitCode != 0 || final.Error != "" {
		t.Fatalf("echo: stdout = %q, stderr = %q, final = %+v", stdout, stderr, final)
	}

	stdout, _, _ = store.result("env")
	if !slices.Contains(stdout, "PATH="+os.Getenv("PATH")) {
		t.Fatalf("env: program did not get PATH: %q", stdout)
	}
	if slices.ContainsFunc(stdout, func(s string) bool { return strings.HasPrefix(s, "TASKMAN_LEAK_CHECK=") }) {
		t.Fatalf("env: program got a variable that is not in DefaultPassEnv: %q", stdout)
	}

	if _, _, final = store.result("exit"); final.ExitCode != 3 || final.Error != "" {
		t.Fatalf("exit: final = %+v", final)
	}
	if _, _, final = store.result("missing"); final.Error == "" {
		t.Fatalf("missing: final = %+v, want an error", final)
	}
	if _, _, final = store.result("unknown"); !strings.Contains(final.Error, "unknown driver") {
		t.Fatalf("unknown: final = %+v", final)
	}
}
