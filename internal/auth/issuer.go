package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
)

const issuerPrefix = "urn:taskman:ed25519:"

var b64 = base64.RawURLEncoding

// ClientID returns the client ID of the public key. It is the "iss" claim of
// the identity tokens of the client, and the ClientID of its access tokens.
func ClientID(pub ed25519.PublicKey) string { return issuerURI(pub) }

// PublicKeyFromClientID returns the public key in a client ID that ClientID
// returned.
func PublicKeyFromClientID(id string) (ed25519.PublicKey, error) { return publicKeyFromIssuer(id) }

func issuerURI(pub ed25519.PublicKey) string {
	return issuerPrefix + b64.EncodeToString(pub)
}

func publicKeyFromIssuer(issuer string) (ed25519.PublicKey, error) {
	enc, ok := strings.CutPrefix(issuer, issuerPrefix)
	if !ok {
		return nil, errors.New("auth: issuer does not start with " + issuerPrefix)
	}
	key, err := b64.DecodeString(enc)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("auth: issuer does not contain an Ed25519 public key")
	}
	pub := ed25519.PublicKey(key)
	if issuerURI(pub) != issuer {
		return nil, errors.New("auth: issuer key is not in canonical form")
	}
	return pub, nil
}
