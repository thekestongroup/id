//go:build e2e

package api

import (
	"context"
	"strings"
	"testing"

	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

type chooserRow struct {
	Key, Account, ID, Kind, Organisation, OrganisationID string
	Active                                               bool
}

type meOut struct {
	ActiveOrganisation struct{ ID, Name, Kind string } `json:"activeOrganisation"`
}

// The account chooser lists an account once per organisation it can use (its
// own, and the ones it's a guest in); choosing one makes /v1/me name it, and
// a guest membership that ends goes back to the home organisation.
func TestAccountChooserOrganisations(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetAllowGuests(ctx, e.orgID, true); err != nil {
		t.Fatal(err)
	}
	bob := e.user("bob")
	domain := "chooser-" + strings.ToLower(secret.Token()[:8]) + ".test"
	other, admin, err := e.st.CreateOrganisation(ctx, "Other Org", domain, store.NewUser{
		Email: "admin@" + domain, Name: "Ola Admin", PasswordHash: secret.HashPassword(goodPassword)})
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.st.InviteGuest(ctx, other, bob.Email, admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RespondToInvitation(ctx, g.ID, bob.ID, true); err != nil {
		t.Fatal(err)
	}

	b := e.browser()
	b.signIn(bob.Email, goodPassword, "")
	var rows []chooserRow
	if code := b.do("GET", "/accounts", nil, &rows); code != 200 || len(rows) != 2 {
		t.Fatalf("accounts: %d %+v", code, rows)
	}
	home, guest := rows[0], rows[1]
	if home.Kind != "home" || home.Key != home.Account || home.OrganisationID != e.orgID || !home.Active {
		t.Fatalf("home row: %+v", home)
	}
	if guest.Kind != "guest" || guest.Account != home.Key || guest.ID != home.ID || guest.OrganisationID != other.ID ||
		guest.Organisation != "Other Org" || guest.Active {
		t.Fatalf("guest row: %+v", guest)
	}

	me := func() meOut {
		var m meOut
		if code := b.do("GET", "/v1/me", nil, &m); code != 200 {
			t.Fatalf("me: %d", code)
		}
		return m
	}
	if m := me(); m.ActiveOrganisation.Kind != "home" || m.ActiveOrganisation.ID != e.orgID {
		t.Fatalf("before: %+v", m)
	}

	// Into the organisation they're a guest in.
	if code := b.do("POST", "/accounts/switch", map[string]string{"id": home.ID, "organisationId": other.ID}, nil); code != 200 {
		t.Fatalf("switch to guest: %d", code)
	}
	if m := me(); m.ActiveOrganisation.Kind != "guest" || m.ActiveOrganisation.ID != other.ID {
		t.Fatalf("as guest: %+v", m)
	}
	_ = b.do("GET", "/accounts", nil, &rows)
	if rows[0].Active || !rows[1].Active {
		t.Fatalf("active row after switching: %+v", rows)
	}

	// Not one they're a guest in.
	stranger, _, err := e.st.CreateOrganisation(ctx, "Stranger Org", "stranger-"+domain, store.NewUser{
		Email: "admin@stranger-" + domain, Name: "Sid", PasswordHash: secret.HashPassword(goodPassword)})
	if err != nil {
		t.Fatal(err)
	}
	if code := b.do("POST", "/accounts/switch", map[string]string{"id": home.ID, "organisationId": stranger.ID}, nil); code != 403 {
		t.Fatalf("switch to a stranger organisation: %d", code)
	}
	if m := me(); m.ActiveOrganisation.ID != other.ID {
		t.Fatalf("a refused switch changed it: %+v", m)
	}

	// The guest membership ends: back in their own organisation.
	if err := e.st.EndGuest(ctx, g); err != nil {
		t.Fatal(err)
	}
	if m := me(); m.ActiveOrganisation.Kind != "home" || m.ActiveOrganisation.ID != e.orgID {
		t.Fatalf("after the membership ended: %+v", m)
	}
	if code := b.do("GET", "/accounts", nil, &rows); code != 200 || len(rows) != 1 {
		t.Fatalf("accounts after it ended: %+v", rows)
	}

	// Back to their own organisation explicitly.
	if code := b.do("POST", "/accounts/switch", map[string]string{"id": home.ID, "organisationId": e.orgID}, nil); code != 200 {
		t.Fatalf("switch home: %d", code)
	}
}
