// Package auth implements a simple OAuth Machine2Machine authentication flow
//
// Clients exchange an Identity token, signed with their private ed25519 keys,
// for an Access token issued by the server.
//
// A server will only issue an Access token if it knows the identity of the client
// (its public key) and if the token has been signed by that public key. Identity
// tokens must expire within 2 minutes (default) and must have been issued
// up to 3 minutes (default) before the current server clock.
//
// Actual token storage (to prevent replays) and keys lookup should be implemented
// by callers of this package. See `examples_test.go` for examples.
package auth
