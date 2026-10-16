package agent

import (
	"crypto"
	"crypto/ed25519"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	EnvSeed = "TASKMAN_AGENT_SEED"

	defaultSalt = "taskman/runner/agent/ed25519/v1"

	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
)

// KeyFromEnv derives an Ed25519 private key from the seed in EnvSeed, with
// argon2id and a fixed salt. The same seed always gives the same key. Use
// os.Getenv as env.
//
// The key is only as strong as the seed. Use a long random seed, not a
// password that a person can remember.
func KeyFromEnv(env func(string) string) (crypto.Signer, error) {
	seed := env(EnvSeed)
	if seed == "" {
		return nil, fmt.Errorf("agent: %s is not set", EnvSeed)
	}
	salt := defaultSalt
	k := argon2.IDKey([]byte(seed), []byte(salt), argonTime, argonMemory, argonThreads, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(k), nil
}
