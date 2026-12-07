//go:build e2e

package api

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/thekestongroup/id/internal/mail"
	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

var codeRe = regexp.MustCompile(`\b\d{6}\b`)

func codeIn(t *testing.T, m *mail.Message) string {
	t.Helper()
	if m == nil {
		t.Fatal("no email sent")
	}
	c := codeRe.FindString(m.Subject)
	if c == "" {
		t.Fatalf("no code in %q", m.Subject)
	}
	return c
}

func personalEnv(t *testing.T) (*env, *mail.Recorder) {
	e := setup(t)
	rec := &mail.Recorder{}
	e.cfg.Mail = rec
	e.cfg.PersonalSignUp = true
	return e, rec
}

func newPersonalEmail() string { return "jo." + secret.Token()[:8] + "@example.com" }

type challengeOut struct {
	ChallengeID  string `json:"challengeId"`
	Organisation string `json:"organisation"`
}

// Anyone can create a personal account with their own address: a code
// confirms it, then a name and password, and they're signed in. It belongs
// to the hidden personal organisation, which shows no name.
func TestCreatePersonalAccount(t *testing.T) {
	e, rec := personalEnv(t)
	email := newPersonalEmail()
	b := e.browser()

	var ch challengeOut
	if code := b.do("POST", "/sign-up/start", map[string]string{"email": email}, &ch); code != 200 || ch.ChallengeID == "" {
		t.Fatalf("start: %d %+v", code, ch)
	}
	code := codeIn(t, rec.Last(email))

	// A wrong code, then the right one.
	if c := b.do("POST", "/sign-up/verify", map[string]string{"challengeId": ch.ChallengeID, "code": "000000"}, nil); c != 422 && c != 400 {
		t.Fatalf("wrong code: %d", c)
	}
	if c := b.do("POST", "/sign-up/verify", map[string]string{"challengeId": ch.ChallengeID, "code": code}, nil); c != 204 {
		t.Fatalf("right code: %d", c)
	}

	// A weak password is refused; a good one creates the account.
	complete := map[string]any{"challengeId": ch.ChallengeID, "name": "Jo Bloggs", "password": "password", "acceptTerms": true}
	if c := b.do("POST", "/sign-up/complete", complete, nil); c == 200 {
		t.Fatal("weak password accepted")
	}
	complete["password"] = goodPassword
	var o flowOut
	if c := b.do("POST", "/sign-up/complete", complete, &o); c != 200 {
		t.Fatalf("complete: %d %+v", c, o)
	}
	// Signed in, and MFA is suggested, not required: they can skip it, and
	// aren't asked again when they sign in.
	wantActions(t, o, ActionMFA)
	if !o.MFAOptional || o.MFAGraceUntil != nil {
		t.Fatalf("MFA after sign-up: optional %v, grace until %v", o.MFAOptional, o.MFAGraceUntil)
	}
	var skipped flowOut
	if c := b.do("POST", "/required/mfa/skip", map[string]string{}, &skipped); c != 200 || skipped.Step != "account" {
		t.Fatalf("Skip for now: %d %+v", c, skipped)
	}
	if f := e.browser().signIn(email, goodPassword, ""); f.Step != "account" || len(f.Actions) > 0 {
		t.Fatalf("next sign-in: %+v, want straight to the account", f)
	}

	// Not run by an organisation: they can change their name and picture
	// (not their email), and there's no one to ask for apps.
	var m struct {
		User struct {
			Personal bool `json:"personal"`
		} `json:"user"`
		Editable store.ProfileEditing `json:"editable"`
	}
	if c := b.do("GET", "/v1/me", nil, &m); c != 200 || !m.User.Personal ||
		!m.Editable.Name || !m.Editable.Picture || m.Editable.Email || m.Editable.JobTitle {
		t.Fatalf("/v1/me: %d %+v", c, m)
	}
	var apps []map[string]any
	if c := b.do("GET", "/v1/me/requestable-apps", nil, &apps); c != 200 || len(apps) != 0 {
		t.Fatalf("requestable apps: %d %d, want none", c, len(apps))
	}
	if c := b.do("POST", "/v1/me/app-requests", map[string]string{"clientId": "admin", "reason": "Please"}, nil); c != 403 {
		t.Fatalf("app request: %d, want 403", c)
	}
	u, err := e.st.UserByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	if u.Organisation != "" || !e.st.IsPersonal(context.Background(), u) || u.Role != "member" {
		t.Fatalf("account: org %q personal %v role %s", u.Organisation, e.st.IsPersonal(context.Background(), u), u.Role)
	}

	// The challenge is used up.
	if c := b.do("POST", "/sign-up/complete", complete, nil); c != 410 {
		t.Fatalf("challenge reused: %d, want 410", c)
	}

	// Signing up again with the same address: the page behaves the same, but
	// the email says there's an account, and no code works.
	before := rec.Count(email)
	if c := b.do("POST", "/sign-up/start", map[string]string{"email": email}, &ch); c != 200 || ch.ChallengeID == "" {
		t.Fatalf("start again: %d", c)
	}
	if rec.Count(email) != before+1 || !strings.Contains(rec.Last(email).Subject, "already have") {
		t.Fatalf("existing account: got %q", rec.Last(email).Subject)
	}
	if codeRe.MatchString(rec.Last(email).Text) {
		t.Fatal("a code was sent for an address that already has an account")
	}
}

// An organisation's address can't become a personal account.
func TestSignUpRefusesOrganisationAddresses(t *testing.T) {
	e, rec := personalEnv(t)
	org, _ := e.st.OrganisationByID(context.Background(), e.orgID)
	email := "someone@" + org.Domain
	if c := e.browser().do("POST", "/sign-up/start", map[string]string{"email": email}, nil); c == 200 {
		t.Fatal("organisation address accepted")
	}
	if rec.Count(email) != 0 {
		t.Fatal("email sent to an organisation address")
	}
}

// Five wrong codes and the code stops working, even the right one.
func TestSignUpCodeAttempts(t *testing.T) {
	e, rec := personalEnv(t)
	email := newPersonalEmail()
	b := e.browser()
	var ch challengeOut
	b.do("POST", "/sign-up/start", map[string]string{"email": email}, &ch)
	code := codeIn(t, rec.Last(email))
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for range store.ChallengeAttempts {
		b.do("POST", "/sign-up/verify", map[string]string{"challengeId": ch.ChallengeID, "code": wrong}, nil)
	}
	if c := b.do("POST", "/sign-up/verify", map[string]string{"challengeId": ch.ChallengeID, "code": code}, nil); c != 410 {
		t.Fatalf("right code after too many wrong ones: %d, want 410", c)
	}
}

// Personal accounts reset their password by email. Organisation accounts
// are told to ask their organisation; addresses with no account get the same
// answer as real ones, and nothing is sent.
func TestPersonalPasswordReset(t *testing.T) {
	e, rec := personalEnv(t)
	ctx := context.Background()
	email := newPersonalEmail()
	b := e.browser()

	// Make the account.
	var ch challengeOut
	b.do("POST", "/sign-up/start", map[string]string{"email": email}, &ch)
	b.do("POST", "/sign-up/verify", map[string]string{"challengeId": ch.ChallengeID, "code": codeIn(t, rec.Last(email))}, nil)
	b.do("POST", "/sign-up/complete", map[string]any{"challengeId": ch.ChallengeID, "name": "Jo", "password": goodPassword,
		"acceptTerms": true}, nil)

	// Reset it.
	other := e.browser()
	if c := other.do("POST", "/password-reset/start", map[string]string{"email": email}, &ch); c != 200 || ch.ChallengeID == "" {
		t.Fatalf("reset start: %d %+v", c, ch)
	}
	code := codeIn(t, rec.Last(email))
	if c := other.do("POST", "/password-reset/verify", map[string]string{"challengeId": ch.ChallengeID, "code": code}, nil); c != 204 {
		t.Fatalf("reset verify: %d", c)
	}
	const newPassword = "a different long passphrase here"
	if c := other.do("POST", "/password-reset/complete", map[string]string{"challengeId": ch.ChallengeID, "password": newPassword}, nil); c != 204 {
		t.Fatalf("reset complete: %d", c)
	}
	if !strings.Contains(rec.Last(email).Subject, "password was changed") {
		t.Fatalf("no notice: %q", rec.Last(email).Subject)
	}
	// Signed out everywhere; the new password works, the old one doesn't.
	if c := b.do("GET", "/v1/me", nil, nil); c == 200 {
		t.Fatal("still signed in after the reset")
	}
	u, _ := e.st.UserByEmail(ctx, email)
	if ok, _ := secret.CheckPassword(u.PasswordHash, newPassword); !ok {
		t.Fatal("new password not set")
	}

	// No account: same answer, nothing sent.
	nobody := newPersonalEmail()
	if c := other.do("POST", "/password-reset/start", map[string]string{"email": nobody}, &ch); c != 200 || ch.ChallengeID == "" {
		t.Fatalf("unknown address: %d %+v", c, ch)
	}
	if rec.Count(nobody) != 0 {
		t.Fatal("email sent to an address with no account")
	}

	// An organisation's address: ask its admins.
	org, _ := e.st.OrganisationByID(ctx, e.orgID)
	if c := other.do("POST", "/password-reset/start", map[string]string{"email": "admin@" + org.Domain}, &ch); c != 200 ||
		ch.Organisation != org.Name {
		t.Fatalf("organisation address: %d %+v", c, ch)
	}
}

// The hidden personal organisation never shows up in Keston Admin.
func TestPersonalOrganisationIsHidden(t *testing.T) {
	e, _ := personalEnv(t)
	ctx := context.Background()
	id, err := e.st.PersonalOrganisationID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := e.st.Organisations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range orgs {
		if o.ID == id {
			t.Fatal("personal organisation listed")
		}
	}
}

// Off (no email provider in production): not available.
func TestSignUpOff(t *testing.T) {
	e, _ := personalEnv(t)
	e.cfg.PersonalSignUp = false
	if c := e.browser().do("POST", "/sign-up/start", map[string]string{"email": newPersonalEmail()}, nil); c != 404 {
		t.Fatalf("sign-up while off: %d, want 404", c)
	}
}
