//go:build e2e

package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

// An app that suggests an account (login_hint), e.g. because you came from
// another Keston app signed in as it: if it's signed in to this browser, the
// sign-in carries on as it without asking; if not, you're asked (or the
// sign-in page has the email filled in).
func TestLoginHintPicksTheSignedInAccount(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	client := &store.Client{ID: "hint-app-" + secret.Token()[:6], Name: "Test app", Publisher: "Test",
		Verification: "none", RedirectURIs: []string{"https://app.test/auth/callback"}, RequiredScopes: []string{"openid"},
		OptionalScopes: []string{}, PostLogoutRedirectURIs: []string{}, SkipConsent: true}
	if err := e.st.UpsertClient(ctx, client, new(string)); err != nil {
		t.Fatal(err)
	}
	request := func(hint string, prompt ...string) string {
		if prompt == nil {
			prompt = []string{}
		}
		ar, err := e.st.CreateAuthRequest(ctx, &store.AuthRequest{ClientID: client.ID, RedirectURI: "https://app.test/auth/callback",
			Scopes: []string{"openid"}, ResponseType: "code", Prompt: prompt, AMR: []string{}, LoginHint: hint}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return ar.ID
	}
	type out struct {
		Step      string `json:"step"`
		LoginHint string `json:"loginHint"`
		User      *struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	flow := func(b *browser, id string) out {
		var o out
		if code := b.do("GET", "/flow?authRequestID="+id, nil, &o); code != 200 {
			t.Fatalf("flow: %d", code)
		}
		return o
	}

	// Nobody signed in: the sign-in page, with the email to fill in.
	b := e.browser()
	if o := flow(b, request("ann@example.test")); o.Step != "sign-in" || o.LoginHint != "ann@example.test" {
		t.Fatalf("signed out: %+v, want sign-in with the hint", o)
	}

	ann, bob := e.user("ann"), e.user("bob")
	b.signIn(ann.Email, goodPassword, "")
	b.signIn(bob.Email, goodPassword, "") // Bob is now the active account.

	// The hinted account is signed in (any case): straight on as it, and it's
	// the active account now.
	if o := flow(b, request(strings.ToUpper(ann.Email))); o.Step != "redirect" || o.User == nil || o.User.Email != ann.Email {
		t.Fatalf("hint ann: %+v, want redirect as ann", o)
	}
	var accounts []struct {
		Email  string `json:"email"`
		Active bool   `json:"active"`
	}
	b.do("GET", "/accounts", nil, &accounts)
	if len(accounts) != 2 || accounts[0].Email != ann.Email || !accounts[0].Active {
		t.Fatalf("accounts: %+v, want ann active", accounts)
	}

	// Someone who isn't signed in here, or the app asks to choose: asked.
	if o := flow(b, request("carol@example.test")); o.Step != "choose" {
		t.Fatalf("hint not signed in: %+v, want choose", o)
	}
	if o := flow(b, request(bob.Email, "select_account")); o.Step != "choose" {
		t.Fatalf("select_account: %+v, want choose", o)
	}

	// One account signed in, a different one suggested: asked, not signed in
	// as the wrong one.
	one := e.browser()
	one.signIn(bob.Email, goodPassword, "")
	if o := flow(one, request(ann.Email)); o.Step != "choose" {
		t.Fatalf("one account, other hinted: %+v, want choose", o)
	}
	if o := flow(one, request(bob.Email)); o.Step != "redirect" {
		t.Fatalf("one account, hinted: %+v, want redirect", o)
	}
}
