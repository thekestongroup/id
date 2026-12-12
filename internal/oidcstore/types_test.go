package oidcstore

import (
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/thekestongroup/id/internal/store"
)

// A single-page or mobile app may have a secret (for its server, like a
// Discord app's) but still signs people in without it.
func TestClientAuthMethod(t *testing.T) {
	hash := "hash"
	for _, tc := range []struct {
		name   string
		c      store.Client
		method oidc.AuthMethod
	}{
		{"web app", store.Client{SecretHash: &hash}, oidc.AuthMethodBasic},
		{"no secret", store.Client{}, oidc.AuthMethodNone},
		{"single-page app", store.Client{Native: true}, oidc.AuthMethodNone},
		{"single-page app with a secret", store.Client{Native: true, SecretHash: &hash}, oidc.AuthMethodNone},
	} {
		if got := (client{Client: &tc.c}).AuthMethod(); got != tc.method {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.method)
		}
	}
}

func TestRequestFamilyID(t *testing.T) {
	if got := requestFamilyID(&refreshRequest{RefreshToken: &store.RefreshToken{FamilyID: "fam-123"}}); got != "fam-123" {
		t.Fatalf("got %q, want %q", got, "fam-123")
	}
	if got := requestFamilyID(authRequest{}); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}
