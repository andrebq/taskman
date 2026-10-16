package auth

import (
	"crypto"
	"crypto/ed25519"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	// EnvSeed is the environment variable that KeyFromEnv reads.
	EnvSeed = "TASKMAN_AUTH_SEED"

	// defaultSalt is different from the agent salt, so the same seed never
	// gives the same key to an agent and to the server.
	defaultSalt = "taskman/server/auth/ed25519/v1"

	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
)

// KeyFromEnv derives the Ed25519 key that signs access tokens from the seed
// in EnvSeed, with argon2id and a fixed salt. The same seed always gives the
// same key. Use os.Getenv as env.
//
// The key is only as strong as the seed. Use a long random seed, not a
// password that a person can remember. To rotate the key, restart the
// server with a new seed.
func KeyFromEnv(env func(string) string) (crypto.Signer, error) {
	seed := env(EnvSeed)
	if seed == "" {
		return nil, fmt.Errorf("auth: %s is not set", EnvSeed)
	}
	k := argon2.IDKey([]byte(seed), []byte(defaultSalt), argonTime, argonMemory, argonThreads, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(k), nil
}
