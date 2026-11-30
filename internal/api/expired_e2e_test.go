//go:build e2e

package api

import (
	"context"
	"testing"
	"time"

	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

type expiredOut struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Restart string `json:"restart"`
}

// An app's sign-in request that has expired (the page was left open): the
// answer is the app's home page, so the web UI can go back there and the app
// starts a new sign-in, rather than a dead end.
func TestExpiredSignInGoesBackToTheApp(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	client := &store.Client{ID: "expired-app-" + secret.Token()[:6], Name: "Test app", Publisher: "Test",
		Verification: "none", RedirectURIs: []string{"https://app.test/auth/callback"}, RequiredScopes: []string{"openid"},
		OptionalScopes: []string{}, PostLogoutRedirectURIs: []string{}, SkipConsent: true}
	if err := e.st.UpsertClient(ctx, client, new(string)); err != nil {
		t.Fatal(err)
	}
	newRequest := func(redirectURI string) string {
		ar, err := e.st.CreateAuthRequest(ctx, &store.AuthRequest{ClientID: client.ID, RedirectURI: redirectURI,
			Scopes: []string{"openid"}, ResponseType: "code", Prompt: []string{}, AMR: []string{}}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.DB.Exec(ctx, `UPDATE auth_requests SET expires_at = now() - interval '1 minute' WHERE id = $1`, ar.ID); err != nil {
			t.Fatal(err)
		}
		return ar.ID
	}

	// Loading the sign-in page, and signing in on it, both send people back.
	id := newRequest("https://app.test/auth/callback")
	b := e.browser()
	var out expiredOut
	if code := b.do("GET", "/flow?authRequestID="+id, nil, &out); code != 410 || out.Error != "flow_expired" || out.Restart != "https://app.test/" {
		t.Fatalf("flow: %d %+v, want 410 flow_expired restart https://app.test/", code, out)
	}
	u := e.user("eve")
	out = expiredOut{}
	if code := b.do("POST", "/sign-in", map[string]string{"email": u.Email, "password": goodPassword, "authRequestID": id}, &out); code != 410 || out.Restart != "https://app.test/" {
		t.Fatalf("sign-in: %d %+v, want 410 restart https://app.test/", code, out)
	}

	// Never anywhere the app didn't register: a redirect URI that isn't on
	// its list (any more) gets the message only.
	out = expiredOut{}
	if code := b.do("GET", "/flow?authRequestID="+newRequest("https://elsewhere.test/cb"), nil, &out); code != 410 || out.Restart != "" {
		t.Fatalf("unregistered redirect: %d %+v, want 410 without restart", code, out)
	}
	// An unknown request: the message only.
	out = expiredOut{}
	if code := b.do("GET", "/flow?authRequestID=nope", nil, &out); code != 410 || out.Restart != "" || out.Message == "" {
		t.Fatalf("unknown: %d %+v, want 410 with a message and no restart", code, out)
	}
}
