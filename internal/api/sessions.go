package api

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/thekestongroup/id/internal/clientip"

	"github.com/thekestongroup/id/internal/profile"
	"github.com/thekestongroup/id/internal/store"
)

// Several Keston accounts can be signed in to one browser (switching
// between them, like Google's account chooser). The session cookie holds
// their tokens, the active one first. Each is a separate Keston ID session.
const (
	sessionCookie = "kid_session"
	tokenSep      = "~"
	maxAccounts   = 5
)

func tokens(r *http.Request) []string {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	return strings.Split(c.Value, tokenSep)
}

func (a *API) writeTokens(w http.ResponseWriter, list []string) {
	if len(list) == 0 {
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true,
			Secure: a.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode, MaxAge: -1})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: strings.Join(list, tokenSep), Path: "/", HttpOnly: true,
		Secure: a.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode, MaxAge: int(a.cfg.SessionTTL.Seconds()),
	})
}

// signedIn is every account still signed in to this browser, active first.
func (a *API) signedIn(r *http.Request) []*current {
	var out []*current
	for _, token := range tokens(r) {
		sess, err := a.store.SessionByToken(r.Context(), token)
		if err != nil {
			continue
		}
		user, err := a.store.UserByID(r.Context(), sess.UserID)
		if err != nil || !user.Usable() {
			continue
		}
		out = append(out, &current{session: sess, user: user, token: token})
	}
	return out
}

// current is the active account, if any.
func (a *API) current(r *http.Request) *current {
	if all := a.signedIn(r); len(all) > 0 {
		return all[0]
	}
	return nil
}

// addSession makes a new session the active one. Signing in again as an
// account that's already here replaces its old session.
func (a *API) addSession(w http.ResponseWriter, r *http.Request, token, userID string) {
	list := []string{token}
	for _, c := range a.signedIn(r) {
		if c.user.ID == userID {
			a.end(r.Context(), c.session.ID)
			continue
		}
		if len(list) < maxAccounts {
			list = append(list, c.token)
		}
	}
	a.writeTokens(w, list)
}

// end signs one session out of Keston ID and every app it signed in to.
func (a *API) end(ctx context.Context, sessionID string) {
	if err := a.endSession(ctx, sessionID); err != nil {
		slog.Warn("signing out of apps", "error", err)
	}
	_ = a.store.DeleteSession(ctx, sessionID)
}

// EndBrowserSession signs the active account out (Keston ID and its apps),
// for the OIDC end_session endpoint. Other accounts stay signed in.
func (a *API) EndBrowserSession(w http.ResponseWriter, r *http.Request) {
	all := a.signedIn(r)
	if len(all) == 0 {
		a.writeTokens(w, nil)
		return
	}
	a.end(r.Context(), all[0].session.ID)
	rest := []string{}
	for _, c := range all[1:] {
		rest = append(rest, c.token)
	}
	a.writeTokens(w, rest)
}

// accountView is one row of the account chooser. Each signed-in account
// has a row for its own organisation (kind "home"), one per organisation it's
// a guest in ("guest"), and Keston staff one per organisation they have
// support access to ("support"). Choosing a row signs in as that account, in
// that organisation.
type accountView struct {
	// The row, unique in the list.
	Key string `json:"key"`
	// The person's own account the row belongs to (its session ID): the
	// chooser lists accounts first, then this account's organisations. A
	// support account belongs to the staff member's account when that's
	// signed in here too.
	Account string `json:"account"`
	// The signed-in session ("" for a support account that isn't signed in yet).
	ID string `json:"id"`
	// A support account to open (support rows not signed in yet).
	Support        string `json:"support,omitempty"`
	Kind           string `json:"kind"`
	Name           string `json:"name"`
	Email          string `json:"email"`
	Organisation   string `json:"organisation"`
	OrganisationID string `json:"organisationId"`
	// Profile picture URL ("" for initials).
	Avatar string `json:"avatar,omitempty"`
	// The account and organisation in use now.
	Active bool `json:"active"`
	// Signed in with a password, but not MFA yet.
	NeedsMFA bool `json:"needsMfa"`
}

// supportSuffix is on support accounts' names; the chooser says (Support) instead.
const supportSuffix = " (Keston support)"

// GET /api/accounts: the accounts signed in to this browser, a row for each
// organisation they can use.
func (a *API) accounts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := []accountView{}
	open := map[string]bool{}           // support accounts already signed in
	staffSession := map[string]string{} // staff user ID → their session here
	all := a.signedIn(r)
	for _, c := range all {
		if c.user.IsSupport() {
			open[c.user.ID] = true
		} else if c.user.PlatformAdmin {
			staffSession[c.user.ID] = c.session.ID
		}
	}
	for i, c := range all {
		u, sess := c.user, c.session
		row := accountView{ID: sess.ID, Kind: "home", Name: u.Name, Email: u.Email,
			Avatar:   profile.PictureURL(a.cfg.Issuer, u.ID, u.PictureUpdatedAt),
			NeedsMFA: sess.Stage == store.StagePassword}
		home := row
		home.Key, home.Account, home.Organisation, home.OrganisationID = sess.ID, sess.ID, u.Organisation, u.OrganisationID
		home.Active = i == 0 && sess.OrganisationID == nil
		if u.IsSupport() {
			home.Kind, home.Name = "support", strings.TrimSuffix(u.Name, supportSuffix)
			if staff, ok := staffSession[*u.SupportFor]; ok {
				home.Account = staff
			}
		}
		out = append(out, home)
		if sess.Stage == store.StagePassword || u.IsSupport() {
			continue
		}
		guests, err := a.store.GuestMembershipsOf(ctx, u.ID)
		if err != nil {
			slog.Warn("listing guest memberships", "error", err)
		}
		for _, g := range guests {
			guest := row
			guest.Key, guest.Account, guest.Kind = sess.ID+"/"+g.OrganisationID, sess.ID, "guest"
			guest.Organisation, guest.OrganisationID = g.OrganisationName, g.OrganisationID
			guest.Active = i == 0 && sess.OrganisationID != nil && *sess.OrganisationID == g.OrganisationID
			out = append(out, guest)
		}
		if !u.PlatformAdmin {
			continue
		}
		supports, err := a.store.SupportAccountsOf(ctx, u.ID)
		if err != nil {
			slog.Warn("listing support accounts", "error", err)
		}
		for _, sa := range supports {
			if open[sa.ID] {
				continue
			}
			out = append(out, accountView{Key: "support/" + sa.ID, Account: sess.ID, Support: sa.ID, Kind: "support",
				Name: strings.TrimSuffix(sa.Name, supportSuffix), Email: u.Email, Avatar: row.Avatar,
				Organisation: sa.Organisation, OrganisationID: sa.OrganisationID})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/accounts/switch {id, organisationId, support, authRequestID}:
// use another signed-in account, in its own organisation or one it's a
// guest in; or open a Keston staff member's support account (support). Then,
// during an app's sign-in, carry on with it.
func (a *API) switchAccount(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID             string `json:"id"`
		OrganisationID string `json:"organisationId"`
		Support        string `json:"support"`
		AuthRequestID  string `json:"authRequestID"`
	}
	if !decode(w, r, &body) {
		return
	}
	ctx := r.Context()
	all := a.signedIn(r)
	// The app being signed in to: only the accounts it takes.
	appTakes, appOrg := "any", ""
	if body.AuthRequestID != "" {
		if ar, err := a.store.AuthRequestByID(ctx, body.AuthRequestID); err == nil {
			if c, err := a.store.ClientByID(ctx, ar.ClientID); err == nil {
				appTakes = takes(c)
				if c.OrganisationID != nil {
					appOrg = *c.OrganisationID
				}
			}
		}
	}
	if body.Support != "" {
		// Support accounts are always in an organisation.
		if !takesRow(appTakes, "support") {
			writeError(w, http.StatusForbidden, "account_type", "This app doesn't take organisation accounts.")
			return
		}
		a.openSupport(w, r, all, body.Support, appOrg, body.AuthRequestID)
		return
	}
	var chosen *current
	list := []string{}
	for _, c := range all {
		if c.session.ID == body.ID {
			chosen = c
		} else {
			list = append(list, c.token)
		}
	}
	if chosen == nil {
		writeError(w, http.StatusNotFound, "not_found", "That account isn't signed in any more.")
		return
	}
	// Their own organisation, or one they're still a guest in.
	var org *string
	if body.OrganisationID != "" && body.OrganisationID != chosen.user.OrganisationID {
		if _, err := a.store.GuestIn(ctx, chosen.user.ID, body.OrganisationID); err != nil {
			writeError(w, http.StatusForbidden, "not_a_guest", "You're not a guest in that organisation any more.")
			return
		}
		org = &body.OrganisationID
	}
	rowOrg := chosen.user.Organisation // "" for a personal account
	rowOrgID := chosen.user.OrganisationID
	if org != nil {
		rowOrg, rowOrgID = *org, *org
	}
	if !takesRow(appTakes, rowOrg) || (appOrg != "" && rowOrgID != appOrg) {
		writeError(w, http.StatusForbidden, "account_type", "This app doesn't take this kind of account.")
		return
	}
	if err := a.store.SetSessionOrganisation(ctx, chosen.session.ID, org); err != nil {
		serverError(w, r, err)
		return
	}
	chosen.session.OrganisationID = org
	a.writeTokens(w, append([]string{chosen.token}, list...))
	if body.AuthRequestID != "" {
		_ = a.store.ChooseAccount(ctx, body.AuthRequestID)
	}
	a.respondNext(w, r, chosen, body.AuthRequestID)
}

// openSupport signs in to a support account from the account chooser: the
// Keston staff member it belongs to must be signed in here, fully.
// appOrg: the app is an organisation's own, so only for that organisation.
func (a *API) openSupport(w http.ResponseWriter, r *http.Request, all []*current, supportID, appOrg, authRequestID string) {
	ctx := r.Context()
	sa, err := a.store.UserByID(ctx, supportID)
	if err != nil || sa.SupportFor == nil {
		writeError(w, http.StatusNotFound, "not_found", "Support access has ended.")
		return
	}
	if appOrg != "" && sa.OrganisationID != appOrg {
		writeError(w, http.StatusForbidden, "account_type", "This app only accepts accounts from a different organisation.")
		return
	}
	var staff *current
	for _, c := range all {
		if c.user.ID == *sa.SupportFor && c.user.PlatformAdmin && c.session.Stage == store.StageVerified {
			staff = c
		}
	}
	if staff == nil {
		writeError(w, http.StatusForbidden, "forbidden", "Sign in to your own Keston account first.")
		return
	}
	if !sa.Usable() || sa.ExpiresAt == nil {
		a.logSignIn(r, store.SignIn{User: sa, Method: store.SignInSupport, Staff: staff.user, Reason: failReason(sa)})
		writeError(w, http.StatusForbidden, "support_access", "Support access to "+sa.Organisation+" has ended.")
		return
	}
	token, sess, err := a.store.CreateSession(ctx, sa.ID, store.StageVerified, []string{"support"}, r.UserAgent(),
		clientip.From(r), time.Until(*sa.ExpiresAt))
	if err != nil {
		serverError(w, r, err)
		return
	}
	a.addSession(w, r, token, sa.ID)
	a.logSignIn(r, store.SignIn{User: sa, Method: store.SignInSupport, Staff: staff.user, Success: true})
	slog.Info("support account signed in", "support_user", sa.ID, "staff", staff.user.ID, "organisation", sa.OrganisationID)
	if authRequestID != "" {
		_ = a.store.ChooseAccount(ctx, authRequestID)
	}
	a.respondNext(w, r, &current{session: sess, user: sa, token: token}, authRequestID)
}

// POST /api/sign-out {all}: sign the active account out (or every account),
// from Keston ID and from every app it signed in to.
func (a *API) signOut(w http.ResponseWriter, r *http.Request) {
	var body struct {
		All bool `json:"all"`
	}
	_ = decodeOptional(r, &body)
	if !body.All {
		a.EndBrowserSession(w, r)
		// The active session is gone now, so this counts the others.
		writeJSON(w, http.StatusOK, map[string]int{"remaining": len(a.signedIn(r))})
		return
	}
	for _, c := range a.signedIn(r) {
		a.end(r.Context(), c.session.ID)
	}
	a.writeTokens(w, nil)
	writeJSON(w, http.StatusOK, map[string]int{"remaining": 0})
}

var _ = store.ErrNotFound
