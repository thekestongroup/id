//go:build e2e

package api

import (
	"testing"
)

// Everyone agrees to the terms and privacy policy the first time they sign
// in, and again when either changes; until then they can't get any further.
func TestTermsAreAgreedToFirstAndWhenTheyChange(t *testing.T) {
	e := setup(t)
	e.legal("2026-11-24", "2026-11-24")
	u := e.user("tess")

	type legalOut struct {
		Step    string   `json:"step"`
		Actions []string `json:"actions"`
		Legal   *struct {
			FirstTime bool `json:"firstTime"`
			Terms     struct {
				Changed bool `json:"changed"`
			} `json:"terms"`
			Privacy struct {
				Changed bool `json:"changed"`
			} `json:"privacy"`
		} `json:"legal"`
	}
	flow := func(b *browser) legalOut {
		var o legalOut
		b.do("GET", "/flow", nil, &o)
		return o
	}

	// First sign-in: both, first time. Account pages wait.
	b := e.browser()
	b.signIn(u.Email, goodPassword, "")
	o := flow(b)
	if o.Step != "actions" || len(o.Actions) == 0 || o.Actions[0] != "terms" || o.Legal == nil ||
		!o.Legal.FirstTime || !o.Legal.Terms.Changed || !o.Legal.Privacy.Changed {
		t.Fatalf("first sign-in: %+v %+v, want terms first, both, first time", o, o.Legal)
	}
	if code := b.do("GET", "/v1/me", nil, nil); code == 200 {
		t.Fatal("account pages before agreeing: 200")
	}
	if code := b.do("POST", "/required/terms", map[string]string{}, &o); code != 200 || o.Step != "account" {
		t.Fatalf("agree: %d %+v, want account", code, o)
	}
	if code := b.do("GET", "/v1/me", nil, nil); code != 200 {
		t.Fatalf("account pages after agreeing: %d", code)
	}
	if code := b.do("POST", "/required/terms", map[string]string{}, nil); code != 409 {
		t.Fatalf("agree again: %d, want 409", code)
	}

	// The privacy policy changes: asked again, privacy only, not the first
	// time, even though they're already signed in.
	e.legal("2026-11-24", "2027-01-10")
	o = flow(b)
	if o.Step != "actions" || o.Legal == nil || o.Legal.FirstTime || o.Legal.Terms.Changed || !o.Legal.Privacy.Changed {
		t.Fatalf("privacy changed: %+v %+v, want privacy only", o, o.Legal)
	}
	if code := b.do("POST", "/required/terms", map[string]string{}, &o); code != 200 || o.Step != "account" {
		t.Fatalf("agree to the new policy: %d %+v", code, o)
	}
}
