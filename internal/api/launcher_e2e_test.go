//go:build e2e

package api

import (
	"context"
	"testing"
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
		t.Fatalf("global admin: %v, want Keston ID then Keston Admin", got)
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
