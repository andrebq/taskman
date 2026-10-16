package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	iauth "github.com/andrebq/taskman/internal/auth"
)

func TestParsePublicKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, s := range map[string]string{
		"hex":           hex.EncodeToString(pub),
		"HEX":           strings.ToUpper(hex.EncodeToString(pub)),
		"base64":        base64.StdEncoding.EncodeToString(pub),
		"base64 raw":    base64.RawStdEncoding.EncodeToString(pub),
		"base64url":     base64.URLEncoding.EncodeToString(pub),
		"base64url raw": base64.RawURLEncoding.EncodeToString(pub),
		"client id":     iauth.ClientID(pub),
		"spaces":        "  " + hex.EncodeToString(pub) + "\n",
	} {
		got, err := parsePublicKey(s)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !pub.Equal(got) {
			t.Errorf("%s: got another key", name)
		}
	}
	for _, s := range []string{
		"",
		"abc",
		hex.EncodeToString(pub[:31]),
		base64.RawURLEncoding.EncodeToString(append(pub, 0)),
		"urn:taskman:ed25519:abc",
	} {
		if _, err := parsePublicKey(s); err == nil {
			t.Errorf("%q: got nil error", s)
		}
	}
}

func TestReadTask(t *testing.T) {
	task, err := readTask(strings.NewReader(`{"driver":"raw_exec","arguments":["echo","hi"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if task.ID != "" || task.Arguments[0] != "echo" {
		t.Fatalf("got %+v", task)
	}
	for name, in := range map[string]string{
		"empty":         "",
		"spaces":        " \n\t",
		"not json":      "echo hi",
		"unknown field": `{"driver":"raw_exec","args":["echo"]}`,
		"no driver":     `{"arguments":["echo"]}`,
		"no program":    `{"driver":"raw_exec","arguments":[""]}`,
		"two values":    `{"driver":"raw_exec","arguments":["echo"]} {}`,
	} {
		if _, err := readTask(strings.NewReader(in)); err == nil {
			t.Errorf("%s: got nil error", name)
		}
	}
	// The example must be a valid task.
	if _, err := readTask(strings.NewReader(exampleTask())); err != nil {
		t.Fatalf("example task: %v", err)
	}
}
