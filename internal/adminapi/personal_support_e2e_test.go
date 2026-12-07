//go:build e2e

package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

// Keston staff look after personal accounts, with less than an
// organisation's admins get: find accounts, reset passwords and MFA, and
// disable or enable them. Nothing else in the personal organisation exists
// for them, and nobody else can see it at all.
func TestPersonalAccountSupport(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, staff := e.platformAdmin()
	notStaff := e.user("plain-admin", "global_admin")

	personalID, err := e.st.PersonalOrganisationID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	personal, err := e.st.OrganisationByID(ctx, personalID)
	if err != nil {
		t.Fatal(err)
	}
	jo, err := e.st.CreateUser(ctx, e.st.DB, store.NewUser{OrganisationID: personalID,
		Email: "jo." + strings.ToLower(secret.Token()[:8]) + "@example.com", Name: "Jo Personal",
		PasswordHash: secret.HashPassword("x")})
	if err != nil {
		t.Fatal(err)
	}

	get := func(as *store.User, path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+e.token(as))
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := get(staff, "/personal-organisation"); c != 200 {
		t.Fatalf("staff: personal organisation %d", c)
	}
	if c := get(notStaff, "/personal-organisation"); c != 404 {
		t.Fatalf("not staff: personal organisation %d, want 404", c)
	}

	// Not staff: it doesn't exist.
	code, raw := e.doIn(personal, notStaff, "GET", "/users", nil)
	e.must(code, 404, raw, "not staff: users")

	// Staff: find them…
	code, raw = e.doIn(personal, staff, "GET", "/users?search="+jo.Email, nil)
	e.must(code, 200, raw, "staff: users")
	if !strings.Contains(string(raw), jo.ID) {
		t.Fatalf("staff: users list doesn't have Jo: %s", raw)
	}
	code, raw = e.doIn(personal, staff, "GET", "/users/"+jo.ID, nil)
	e.must(code, 200, raw, "staff: user")
	code, raw = e.doIn(personal, staff, "GET", "/users/"+jo.ID+"/sign-in", nil)
	e.must(code, 200, raw, "staff: sign-in details")

	// …get them back in…
	code, raw = e.doIn(personal, staff, "POST", "/users/"+jo.ID+"/reset-password", map[string]any{"generatePassword": true})
	e.must(code, 200, raw, "staff: reset password")
	var pw struct{ Password string }
	if json.Unmarshal(raw, &pw) != nil || pw.Password == "" {
		t.Fatalf("reset password: no password in %s", raw)
	}
	var mustChange bool
	if err := e.st.DB.QueryRow(ctx, `SELECT password_change_required FROM users WHERE id = $1`, jo.ID).Scan(&mustChange); err != nil || !mustChange {
		t.Fatalf("reset password: they aren't asked to choose their own (%v)", err)
	}
	// (Jo has no MFA: allowed, and answered as such.)
	code, raw = e.doIn(personal, staff, "POST", "/users/"+jo.ID+"/mfa/disable", nil)
	if code >= 300 && !strings.Contains(string(raw), "already_off") {
		t.Fatalf("staff: turn off MFA: %d %s", code, raw)
	}
	code, raw = e.doIn(personal, staff, "DELETE", "/users/"+jo.ID+"/passkeys", nil)
	if code == 404 || code == 403 {
		t.Fatalf("staff: remove passkeys: %d %s", code, raw)
	}

	// …and disable and enable them.
	code, raw = e.doIn(personal, staff, "POST", "/users/"+jo.ID+"/status", map[string]string{"status": "disabled"})
	e.must(code, 204, raw, "staff: disable")
	if e.status(jo) != "disabled" {
		t.Fatal("not disabled")
	}
	code, raw = e.doIn(personal, staff, "POST", "/users/bulk/enable", map[string]any{"userIds": []string{jo.ID}})
	e.must(code, 200, raw, "staff: bulk enable")
	if e.status(jo) != "active" {
		t.Fatalf("bulk enable: %s %s", e.status(jo), raw)
	}

	// Nothing else: the organisation itself, settings, policies, groups,
	// apps, logs, creating, editing or deleting people, deleting it.
	for _, c := range []struct{ method, path string }{
		{"GET", ""},
		{"GET", "/summary"},
		{"GET", "/settings"},
		{"PUT", "/settings"},
		{"GET", "/password-policy"},
		{"PUT", "/password-policy"},
		{"GET", "/mfa-policy"},
		{"PUT", "/mfa-policy"},
		{"GET", "/security/defaults"},
		{"GET", "/groups"},
		{"GET", "/audit-log"},
		{"GET", "/sign-ins"},
		{"GET", "/guest-settings"},
		{"GET", "/apps"},
		{"GET", "/support"},
		{"POST", "/support/open"},
		{"POST", "/lockout"},
		{"POST", "/deletion"},
		{"POST", "/delete-now"},
		{"GET", "/domains"},
		{"POST", "/users"},
		{"PATCH", "/users/" + jo.ID},
		{"DELETE", "/users/" + jo.ID},
		{"PUT", "/users/" + jo.ID + "/roles"},
		{"PUT", "/users/" + jo.ID + "/licences"},
		{"POST", "/users/" + jo.ID + "/access-passes"},
		{"POST", "/users/" + jo.ID + "/move"},
		{"POST", "/users/bulk/delete"},
		{"POST", "/users/bulk/reset-password"},
	} {
		code, raw := e.doIn(personal, staff, c.method, c.path, map[string]any{})
		if code != 404 {
			t.Errorf("staff: %s %s = %d, want 404 (%s)", c.method, c.path, code, raw)
		}
	}
}
