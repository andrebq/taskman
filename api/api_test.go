package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/runner"
	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer   = "urn:taskman:test-issuer"
	testAudience = "urn:taskman:test-api"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

// fakeStore keeps the tasks of each client. A client can write output only
// for its own tasks.
type fakeStore struct {
	tasks   map[string][]runner.TaskDef
	outputs []*runner.TaskOutput
	fail    error
}

func (s *fakeStore) ListTasks(_ context.Context, clientID string) ([]runner.TaskDef, error) {
	if s.fail != nil {
		return nil, s.fail
	}
	return s.tasks[clientID], nil
}

func (s *fakeStore) WriteOutput(_ context.Context, clientID string, out *runner.TaskOutput) error {
	if s.fail != nil {
		return s.fail
	}
	for owner, tasks := range s.tasks {
		for _, t := range tasks {
			if t.ID != out.TaskID {
				continue
			}
			if owner != clientID {
				return fmt.Errorf("task %q: %w", out.TaskID, ErrForbidden)
			}
			s.outputs = append(s.outputs, out)
			return nil
		}
	}
	return ErrNotFound
}

func newServer(t *testing.T, store *fakeStore) *httptest.Server {
	t.Helper()
	authSrv := &auth.Server{
		AccessTokenIssuer:   testIssuer,
		AccessTokenAudience: testAudience,
		VerificationKeys: auth.VerificationKeyLookupFunc(func(context.Context, string, string) (*auth.VerificationKey, error) {
			return &auth.VerificationKey{Method: jwt.SigningMethodHS256, Key: testKey}, nil
		}),
	}
	mux := http.NewServeMux()
	(&Handler{Tasks: store, Outputs: store, MaxOutputSize: 1024}).Register(mux)
	srv := httptest.NewServer(authSrv.Middleware(mux))
	t.Cleanup(srv.Close)
	return srv
}

func accessToken(t *testing.T, clientID string) string {
	t.Helper()
	now := time.Now()
	claims := &auth.AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   clientID,
			Audience:  jwt.ClaimStrings{testAudience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
			ID:        "jti-" + clientID,
		},
		ClientID: clientID,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func do(t *testing.T, srv *httptest.Server, method, path, clientID, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken(t, clientID))
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, data
}

func newStore() *fakeStore {
	return &fakeStore{tasks: map[string][]runner.TaskDef{
		"client-a": {{ID: "t1", Driver: "shell", Arguments: []string{"echo", "hi"}}},
		"client-b": {{ID: "t2", Driver: "shell"}},
	}}
}

func TestListTasks(t *testing.T) {
	srv := newServer(t, newStore())

	resp, body := do(t, srv, http.MethodGet, "/tasks", "client-a", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	var list TaskList
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Tasks) != 1 || list.Tasks[0].ID != "t1" {
		t.Fatalf("tasks = %+v, want only t1", list.Tasks)
	}

	resp, body = do(t, srv, http.MethodGet, "/tasks", "client-unknown", "")
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"tasks":[]}` {
		t.Fatalf("status = %d, body = %s, want an empty list", resp.StatusCode, body)
	}
}

func TestUploadOutput(t *testing.T) {
	store := newStore()
	srv := newServer(t, store)

	tests := []struct {
		name     string
		clientID string
		path     string
		body     string
		status   int
	}{
		{"owner", "client-a", "/tasks/t1/output", `{"id":"t1","partialStdout":[{"i":0,"c":"hi"}],"done":true}`, http.StatusNoContent},
		{"id from url", "client-a", "/tasks/t1/output", `{"partialStdout":[{"i":1,"c":"x"}]}`, http.StatusNoContent},
		{"other client", "client-b", "/tasks/t1/output", `{"id":"t1"}`, http.StatusForbidden},
		{"unknown task", "client-a", "/tasks/nope/output", `{}`, http.StatusNotFound},
		{"id mismatch", "client-a", "/tasks/t1/output", `{"id":"t2"}`, http.StatusBadRequest},
		{"bad json", "client-a", "/tasks/t1/output", `{"id":`, http.StatusBadRequest},
		{"two values", "client-a", "/tasks/t1/output", `{} {}`, http.StatusBadRequest},
		{"too large", "client-a", "/tasks/t1/output", `{"error":"` + strings.Repeat("x", 2048) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := do(t, srv, http.MethodPost, tc.path, tc.clientID, tc.body)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d, body = %s", resp.StatusCode, tc.status, body)
			}
		})
	}
	if len(store.outputs) != 2 {
		t.Fatalf("stored %d outputs, want 2", len(store.outputs))
	}
	if store.outputs[1].TaskID != "t1" {
		t.Fatalf("TaskID = %q, want t1 from url", store.outputs[1].TaskID)
	}
}

func TestServerErrorHidesCause(t *testing.T) {
	store := newStore()
	store.fail = errors.New("db password is hunter2")
	srv := newServer(t, store)

	resp, body := do(t, srv, http.MethodGet, "/tasks", "client-a", "")
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if strings.Contains(string(body), "hunter2") {
		t.Fatalf("body leaks error: %s", body)
	}
}

func TestMissingClientID(t *testing.T) {
	srv := newServer(t, newStore())
	resp, body := do(t, srv, http.MethodGet, "/tasks", "", "")
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
}

func TestNotBehindMiddleware(t *testing.T) {
	store := newStore()
	var logs bytes.Buffer
	h := &Handler{Tasks: store, Outputs: store, Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	rec := httptest.NewRecorder()
	h.ListTasks(rec, httptest.NewRequest(http.MethodGet, "/tasks", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if body := strings.TrimSpace(rec.Body.String()); body != `{"error":"server_error"}` {
		t.Fatalf("body = %s, want a generic error", body)
	}
	if !strings.Contains(logs.String(), "no access claims") {
		t.Fatalf("log does not contain the cause: %s", logs.String())
	}
}
