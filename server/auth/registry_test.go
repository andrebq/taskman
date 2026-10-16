package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	iauth "github.com/andrebq/taskman/internal/auth"
)

// TestRegistryAddsClientWhileServerRuns adds a client with a Registry on the
// database of a running Store. The new client gets an access token.
func TestRegistryAddsClientWhileServerRuns(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	reg, err := OpenRegistry(ctx, e.path)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := reg.GetClient(ctx, pub); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetClient before PutClient: got %v, want ErrNotFound", err)
	}
	if err := reg.PutClient(ctx, &Client{
		PublicKey:        pub,
		Subjects:         []string{"worker-2"},
		Scopes:           []string{"tasks:read"},
		Audiences:        []string{testAudience},
		DefaultAudiences: []string{testAudience},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := reg.GetClient(ctx, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got.CreatedAt.IsZero() {
		t.Fatal("PutClient did not set CreatedAt")
	}

	client := &iauth.Client{TokenURL: e.tokenURL, Subject: "worker-2", Key: priv, Now: e.clk.Now}
	tok, err := client.Token(ctx, &iauth.TokenRequest{Scopes: []string{"tasks:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if code := e.callTasks(t, tok.AccessToken); code != 200 {
		t.Fatalf("GET /tasks: got %d, want 200", code)
	}

	list, err := reg.ListClients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("ListClients: got %d clients, want 2", len(list))
	}
}
