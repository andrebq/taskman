package tasks

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/andrebq/taskman/api"
	iauth "github.com/andrebq/taskman/internal/auth"
	sauth "github.com/andrebq/taskman/server/auth"
)

// TestEndToEnd runs the auth store, the task store and the API on one
// database file. The task row uses the client ID format from the package
// documentation.
func TestEndToEnd(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "taskman.db")
	_, signer, _ := ed25519.GenerateKey(rand.Reader)
	authStore, err := sauth.Open(ctx, path, sauth.Options{Issuer: "https://auth.taskman.test", SigningKey: signer})
	if err != nil {
		t.Fatal(err)
	}
	defer authStore.Close()
	taskStore, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer taskStore.Close()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	const apiAudience = "https://api.taskman.test"
	if err := authStore.PutClient(ctx, &sauth.Client{
		PublicKey:        pub,
		Subjects:         []string{"taskman-agent"},
		Scopes:           []string{"tasks"},
		Audiences:        []string{apiAudience},
		DefaultAudiences: []string{apiAudience},
	}); err != nil {
		t.Fatal(err)
	}
	clientID := "urn:taskman:ed25519:" + base64.RawURLEncoding.EncodeToString(pub)
	addTask(t, taskStore, clientID, "t1", `{"driver":"shell","arguments":["echo","hi"]}`)

	srv := &iauth.Server{
		Keys: authStore, Signers: authStore, Replay: authStore, VerificationKeys: authStore,
		AccessTokenIssuer:   authStore.Issuer(),
		AccessTokenAudience: apiAudience,
	}
	apiMux := http.NewServeMux()
	(&api.Handler{Tasks: taskStore, Outputs: taskStore}).Register(apiMux)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", srv.Exchange)
	mux.Handle("/", srv.Middleware(apiMux))
	hs := httptest.NewServer(mux)
	defer hs.Close()
	srv.Audience = hs.URL + "/token"

	client := &iauth.Client{TokenURL: hs.URL + "/token", Subject: "taskman-agent", Key: priv}
	tok, err := client.Token(ctx, &iauth.TokenRequest{Scopes: []string{"tasks"}})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, hs.URL+path, &buf)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := do(http.MethodGet, "/tasks", nil)
	var list api.TaskList
	json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(list.Tasks) != 1 || list.Tasks[0].ID != "t1" {
		t.Fatalf("list: got %d %+v", resp.StatusCode, list)
	}

	done := map[string]any{"partialStdout": []map[string]any{{"i": 0, "c": "hi"}}, "done": true}
	for range 2 { // the second upload is a retry
		resp = do(http.MethodPost, "/tasks/t1/output", done)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("upload: got %d, want 204", resp.StatusCode)
		}
	}
	resp = do(http.MethodPost, "/tasks/t1/output", map[string]any{"partialStdout": []map[string]any{{"i": 1, "c": "late"}}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("upload after done: got %d, want 409", resp.StatusCode)
	}

	resp = do(http.MethodGet, "/tasks", nil)
	list = api.TaskList{}
	json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if len(list.Tasks) != 0 {
		t.Fatalf("closed task is listed: %+v", list)
	}
	if rows := outputs(t, taskStore, "t1"); len(rows) != 1 || !rows[0].out.Done || rows[0].out.Stdout[0].Content != "hi" {
		t.Fatalf("stored output: %+v", rows)
	}
}
