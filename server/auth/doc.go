// Package auth stores the server side of the taskman machine-to-machine
// authentication flow. Store implements the storage interfaces that
// internal/auth.Server needs:
//
//   - KeyLookup and ClaimsFilter, from the registered clients.
//   - ReplayGuard, from the identity token IDs that clients already used.
//   - SignerLookup and VerificationKeyLookup, from the Ed25519 keys that sign
//     the access tokens.
//
// All data is in one sqlite database (modernc.org/sqlite, no cgo). The
// database has one table, which sqldb.KV exposes as a key-value store with
// buckets and expiry. Store uses these buckets:
//
//   - "clients": key is the client public key, value is a JSON Client.
//   - "replay": key is the client public key and the token ID. The key
//     expires when the server stops accepting the identity token.
//   - "verification_keys": key is the key ID, value is a JSON record with the
//     public key of a signing key. When the signing key changes, the old
//     public keys expire after Options.KeyGrace.
//
// Registry manages only the "clients" bucket. It does not need the signing
// key, so operator tools can add and remove clients without the seed.
//
// The private signing key is never stored. The caller passes it to Open,
// usually from KeyFromEnv, which derives it from a seed. To rotate it,
// restart the server with a new seed. Open creates the database file with
// mode 0600.
package auth
