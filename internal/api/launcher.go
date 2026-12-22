package api

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/thekestongroup/id/internal/clientip"
	"github.com/thekestongroup/id/internal/store"
)

// ── Login hints ──────────────────────────────────────────────────────────
//
// Apps pass the account to carry on as in login_hint: the email, and,
// when it's using an organisation it's a guest in, that organisation's ID
// after a "|": "jo@example.com|<organisation id>". The app launcher builds
// them, so moving between Keston apps keeps the account and organisation.

// parseLoginHint splits a login hint into the email and the organisation
// ("" when it has none, or it isn't an ID).
func parseLoginHint(hint string) (email, orgID string) {
	hint = strings.TrimSpace(hint)
	if i := strings.LastIndex(hint, "|"); i >= 0 {
		if id := strings.TrimSpace(hint[i+1:]); store.IsUUID(id) {
			return strings.TrimSpace(hint[:i]), id
		}
	}
	return hint, ""
}

// hintMatches: the hint names this account (its email).
func hintMatches(hint string, u *store.User) bool {
	email, _ := parseLoginHint(hint)
	return strings.EqualFold(email, u.Email)
}

// useHintedOrganisation: the hinted account carries on in the organisation
// the hint names: its own, or one it's still a guest in.
func (a *API) useHintedOrganisation(r *http.Request, c *current, hint string) {
	_, orgID := parseLoginHint(hint)
	if orgID == "" || c.session == nil {
		return
	}
	ctx := r.Context()
	switch {
	case orgID == c.user.OrganisationID:
		if c.session.OrganisationID != nil && a.store.SetSessionOrganisation(ctx, c.session.ID, nil) == nil {
			c.session.OrganisationID = nil
		}
	case c.session.OrganisationID == nil || *c.session.OrganisationID != orgID:
		if _, err := a.store.GuestIn(ctx, c.user.ID, orgID); err == nil &&
			a.store.SetSessionOrganisation(ctx, c.session.ID, &orgID) == nil {
			c.session.OrganisationID = &orgID
		}
	}
}

// ── App launcher ─────────────────────────────────────────────────────────

// launcherApp is one app in the launcher (Keston UI's AppLauncherApp).
type launcherApp struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Href  string `json:"href"`
	// A Keston app's built-in icon (id, admin, work, utilities, design).
	Icon string `json:"icon,omitempty"`
	// Otherwise the app's own logo.
	LogoURL string `json:"logoUrl,omitempty"`
	// Signs in with Keston ID, so the launcher adds the login hint.
	SignsIn bool `json:"signsIn"`
}

// Keston apps with an icon in Keston UI's launcher.
var builtInLauncherIcons = map[string]bool{"id": true, "admin": true, "work": true}

// GET /v1/me/launcher: the apps for the launcher (the grid button in every
// Keston app's header). Every Keston app shows this list as it is, so it's
// the same everywhere. Keston ID, then the apps their organisation shows
// them (Keston Admin → Apps: on by default or for their groups, forced or
// added, including the organisation's own apps), and the apps they use
// themselves (signed in to, as on Connected apps), unless they've removed
// them: the ones they can sign in to (licensed, not turned off for them). Keston Admin for
// people with something to manage there (unless turned off for them). Keston staff also get the
// sites that don't sign in (Utilities, Keston UI). Last, what they have inside
// Keston's own apps (launcher_entries.go), even if they've removed the app itself.
func (a *API) launcher(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	ctx := r.Context()
	u := cur.user
	out := []launcherApp{{ID: "id", Label: "Keston ID", Href: a.cfg.Issuer, Icon: "id", SignsIn: true}}

	eff, err := a.store.EffectiveAppsFrom(ctx, u, clientip.From(r))
	if err != nil {
		serverError(w, r, err)
		return
	}
	removed, err := a.store.RemovedApps(ctx, u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	all, err := a.store.ClientsFor(ctx, u.OrganisationID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	grants, err := a.store.GrantsForUser(ctx, u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	used := map[string]bool{}
	for _, g := range grants {
		used[g.ClientID] = true
	}
	var usable []string // Apps they can use, listed or not.
	for i := range all {
		c := &all[i]
		mode := eff[c.ID]
		if c.RetiredAt != nil || mode == store.AppDisabled {
			continue
		}
		if c.ID == "admin" {
			// Not an app organisations hand out: there for anyone with
			// something to manage, unless turned off for them.
			if !a.managesSomething(r, u) {
				continue
			}
		}
		listed := c.ID == "admin" || mode == store.AppForced || ((mode == store.AppEnabled || used[c.ID]) && !removed[c.ID])
		// Only Keston's own apps have entries.
		if !listed && c.Verification != "owned" {
			continue
		}
		if ok, err := a.store.Licensed(ctx, u, c.ID); err != nil {
			serverError(w, r, err)
			return
		} else if !ok {
			continue
		}
		usable = append(usable, c.ID)
		home := appHome(c)
		if home == "" || !listed {
			continue
		}
		app := launcherApp{ID: c.ID, Label: c.Name, Href: home, SignsIn: true}
		if builtInLauncherIcons[c.ID] {
			app.Icon = c.ID
		} else {
			app.LogoURL = c.LogoURL
		}
		out = append(out, app)
	}
	if u.PlatformAdmin && !u.IsSupport() {
		out = append(out,
			launcherApp{ID: "utilities", Label: "Utilities", Href: "https://utilities.keston.co", Icon: "utilities"},
			launcherApp{ID: "design", Label: "Keston UI", Href: "https://ui.keston.co", Icon: "design"})
	}
	entries, err := a.store.LauncherEntries(ctx, u.ID, usable)
	if err != nil {
		serverError(w, r, err)
		return
	}
	for _, e := range entries {
		out = append(out, launcherApp{ID: e.ClientID + ":" + e.ID, Label: e.Label, Href: e.Href, LogoURL: e.LogoURL, SignsIn: true})
	}
	writeJSON(w, http.StatusOK, out)
}

// managesSomething: Keston Admin has something for them: Keston staff, or
// a permission in their organisation or one they're a guest in.
func (a *API) managesSomething(r *http.Request, u *store.User) bool {
	if u.PlatformAdmin {
		return true
	}
	// Their own organisation (a role such as global admin, or a group's
	// permissions), then any they're a guest in.
	if perms, err := a.store.PermissionsOf(r.Context(), u); err == nil && len(perms) > 0 {
		return true
	}
	orgs, err := a.store.MyOrganisations(r.Context(), u)
	if err != nil {
		return false
	}
	for _, o := range orgs {
		if o.Home {
			continue
		}
		if perms, err := a.store.PermissionsIn(r.Context(), u, o.ID); err == nil && len(perms) > 0 {
			return true
		}
	}
	return false
}

// appHome: where an app starts: the site its first redirect URI is on.
func appHome(c *store.Client) string {
	for _, raw := range c.RedirectURIs {
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	return ""
}
