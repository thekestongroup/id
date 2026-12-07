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

// The app's sign-in expired just as someone picked an account: the app
// starts a new one, and it carries on as that account without asking again.
// Only for that app, and only once.
func TestExpiredChoiceIsResumed(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	newClient := func() string {
		c := &store.Client{ID: "resume-app-" + secret.Token()[:6], Name: "Test app", Publisher: "Test",
			Verification: "none", RedirectURIs: []string{"https://app.test/auth/callback"}, RequiredScopes: []string{"openid"},
			OptionalScopes: []string{}, PostLogoutRedirectURIs: []string{}, SkipConsent: true}
		if err := e.st.UpsertClient(ctx, c, new(string)); err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	app, other := newClient(), newClient()
	request := func(clientID string) string {
		ar, err := e.st.CreateAuthRequest(ctx, &store.AuthRequest{ClientID: clientID, RedirectURI: "https://app.test/auth/callback",
			Scopes: []string{"openid"}, ResponseType: "code", Prompt: []string{}, AMR: []string{}}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return ar.ID
	}
	type out struct {
		Step string `json:"step"`
		User *struct {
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

	ann, bob := e.user("ann"), e.user("bob")
	b := e.browser()
	b.signIn(ann.Email, goodPassword, "")
	b.signIn(bob.Email, goodPassword, "")
	var accounts []struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	b.do("GET", "/accounts", nil, &accounts)
	annID := ""
	for _, a := range accounts {
		if a.Email == ann.Email {
			annID = a.ID
		}
	}

	expired := request(app)
	if o := flow(b, expired); o.Step != "choose" {
		t.Fatalf("before: %+v, want choose", o)
	}
	if _, err := e.st.DB.Exec(ctx, `UPDATE auth_requests SET expires_at = now() - interval '1 minute' WHERE id = $1`, expired); err != nil {
		t.Fatal(err)
	}
	if code := b.do("POST", "/accounts/switch", map[string]string{"id": annID, "authRequestID": expired}, nil); code != 410 {
		t.Fatalf("switch on an expired request: %d, want 410", code)
	}

	// Another app's sign-in isn't affected (and doesn't use it up).
	if o := flow(b, request(other)); o.Step != "choose" {
		t.Fatalf("other app: %+v, want choose", o)
	}
	// The same app's new sign-in: straight on as Ann.
	if o := flow(b, request(app)); o.Step != "redirect" || o.User == nil || o.User.Email != ann.Email {
		t.Fatalf("same app: %+v, want redirect as ann", o)
	}
	// Once only.
	if o := flow(b, request(app)); o.Step != "choose" {
		t.Fatalf("again: %+v, want choose", o)
	}
}

// A login hint can name the organisation as well ("email|organisation id",
// from the app launcher): the account carries on in that organisation (one
// it's a guest in, or back to its own), so moving between apps keeps it.
func TestLoginHintNamesTheOrganisation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	home, _ := e.st.OrganisationByID(ctx, e.orgID)
	if err := e.st.SetAllowGuests(ctx, home.ID, true); err != nil {
		t.Fatal(err)
	}
	bob := e.user("hint-bob")
	domain := "hint-" + strings.ToLower(secret.Token()[:8]) + ".test"
	org, admin, err := e.st.CreateOrganisation(ctx, "Hint Guest Org", domain, store.NewUser{
		Email: "admin@" + domain, Name: "Gail Admin", PasswordHash: secret.HashPassword(goodPassword)})
	if err != nil {
		t.Fatal(err)
	}
	guestOrg := org.ID
	g, err := e.st.InviteGuest(ctx, org, bob.Email, admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RespondToInvitation(ctx, g.ID, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	client := &store.Client{ID: "hint-org-app-" + secret.Token()[:6], Name: "Test app", Publisher: "Test",
		Verification: "none", RedirectURIs: []string{"https://app.test/auth/callback"}, RequiredScopes: []string{"openid"},
		OptionalScopes: []string{}, PostLogoutRedirectURIs: []string{}, SkipConsent: true}
	if err := e.st.UpsertClient(ctx, client, new(string)); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.signIn(bob.Email, goodPassword, "")
	active := func(hint string) string {
		t.Helper()
		ar, err := e.st.CreateAuthRequest(ctx, &store.AuthRequest{ClientID: client.ID, RedirectURI: "https://app.test/auth/callback",
			Scopes: []string{"openid"}, ResponseType: "code", Prompt: []string{}, AMR: []string{}, LoginHint: hint}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		var o struct {
			Step string `json:"step"`
		}
		if code := b.do("GET", "/flow?authRequestID="+ar.ID, nil, &o); code != 200 || o.Step != "redirect" {
			t.Fatalf("hint %q: %d %+v, want redirect", hint, code, o)
		}
		var me struct {
			ActiveOrganisation struct {
				ID   string `json:"id"`
				Kind string `json:"kind"`
			} `json:"activeOrganisation"`
		}
		b.do("GET", "/v1/me", nil, &me)
		return me.ActiveOrganisation.Kind + ":" + me.ActiveOrganisation.ID
	}
	if got := active(bob.Email + "|" + guestOrg); got != "guest:"+guestOrg {
		t.Fatalf("hinted guest organisation: active %s", got)
	}
	if got := active(bob.Email); got != "guest:"+guestOrg {
		t.Fatalf("email only: active %s, want it to stay in the guest organisation", got)
	}
	if got := active(bob.Email + "|" + home.ID); got != "home:"+home.ID {
		t.Fatalf("hinted home organisation: active %s", got)
	}
	// An organisation they aren't a guest in: their own, unchanged.
	other := "00000000-0000-4000-8000-000000000000"
	if got := active(bob.Email + "|" + other); got != "home:"+home.ID {
		t.Fatalf("hinted unknown organisation: active %s", got)
	}
}
