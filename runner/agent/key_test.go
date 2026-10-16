package agent

import (
	"crypto/ed25519"
	"testing"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestKeyFromEnv(t *testing.T) {
	k1, err := KeyFromEnv(envMap(map[string]string{EnvSeed: "seed-one"}))
	if err != nil {
		t.Fatal(err)
	}
	k1again, _ := KeyFromEnv(envMap(map[string]string{EnvSeed: "seed-one"}))
	k2, _ := KeyFromEnv(envMap(map[string]string{EnvSeed: "seed-two"}))

	pub := func(k any) ed25519.PublicKey { return k.(ed25519.PrivateKey).Public().(ed25519.PublicKey) }
	if !pub(k1).Equal(pub(k1again)) {
		t.Fatal("same seed gave different keys")
	}
	if pub(k1).Equal(pub(k2)) {
		t.Fatal("different seeds gave the same key")
	}
}

func TestKeyFromEnvErrors(t *testing.T) {
	if _, err := KeyFromEnv(envMap(nil)); err == nil {
		t.Fatal("no error for missing seed")
	}
}
