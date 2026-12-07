//go:build e2e

package api

import (
	"context"
	"testing"

	"github.com/thekestongroup/id/internal/store"
)

func launcherIDs(t *testing.T, b *browser) []string {
	t.Helper()
	var apps []launcherApp
	if c := b.do("GET", "/v1/me/launcher", nil, &apps); c != 200 {
		t.Fatalf("launcher: %d", c)
	}
	ids := []string{}
	for _, a := range apps {
		ids = append(ids, a.ID)
	}
	return ids
}

// The launcher lists Keston ID, then the apps they can use. Keston Admin
// only for people with something to manage there.
func TestLauncher(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	// Keston Admin as deploy/clients.json registers it (a fresh database
	// has no apps).
	adminApp := &store.Client{ID: "admin", Name: "Keston Admin", Publisher: "The Keston Group", Verification: "owned",
		RedirectURIs: []string{"https://admin.keston.co/callback"}, RequiredScopes: []string{"openid"},
		OptionalScopes: []string{}, PostLogoutRedirectURIs: []string{"https://admin.keston.co/"}, SkipConsent: true}
	if err := e.st.UpsertClient(ctx, adminApp, new(string)); err != nil {
		t.Fatal(err)
	}

	member := e.user("launch-member")
	b := e.browser()
	b.signIn(member.Email, goodPassword, "")
	got := launcherIDs(t, b)
	if len(got) == 0 || got[0] != "id" {
		t.Fatalf("member: %v, want Keston ID first", got)
	}
	for _, id := range got {
		if id == "admin" {
			t.Fatalf("member without permissions sees Keston Admin: %v", got)
		}
	}

	admin := e.user("launch-admin")
	if err := e.st.SetRole(ctx, admin.ID, "global_admin"); err != nil {
		t.Fatal(err)
	}
	b = e.browser()
	b.signIn(admin.Email, goodPassword, "")
	if got := launcherIDs(t, b); len(got) < 2 || got[0] != "id" || got[1] != "admin" {
		u, _ := e.st.UserByID(ctx, admin.ID)
		perms, perr := e.st.PermissionsOf(ctx, u)
		eff, eerr := e.st.EffectiveAppsFrom(ctx, u, "")
		lic, lerr := e.st.Licensed(ctx, u, "admin")
		all, cerr := e.st.ClientsFor(ctx, u.OrganisationID)
		ids := []string{}
		for _, c := range all {
			ids = append(ids, c.ID)
		}
		t.Fatalf("global admin: %v, want Keston ID then Keston Admin (perms %d %v; mode %q %v; licensed %v %v; clients %v %v)",
			got, len(perms), perr, eff["admin"], eerr, lic, lerr, ids, cerr)
	}
}

func TestParseLoginHint(t *testing.T) {
	id := "3a032d47-fc69-45f6-b991-14b604d219d6"
	for _, c := range []struct{ in, email, org string }{
		{"jo@example.com", "jo@example.com", ""},
		{" jo@example.com|" + id + " ", "jo@example.com", id},
		{"jo|x@example.com", "jo|x@example.com", ""},
	} {
		if e, o := parseLoginHint(c.in); e != c.email || o != c.org {
			t.Errorf("parseLoginHint(%q) = %q, %q", c.in, e, o)
		}
	}
}
