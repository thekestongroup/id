package adminapi

import (
	"net/http"
	"regexp"

	"github.com/thekestongroup/id/internal/store"
)

// ── Keston support for personal accounts ─────────────────────────────────
//
// Personal accounts belong to the hidden personal organisation, which has
// no admins of its own. Keston staff (TKG Admins, not support accounts)
// look after them, with less than an organisation's admins get: find an
// account, and get someone back in (reset their password, turn off their
// MFA) or disable and enable it, and their plans. Nothing else: no settings,
// policies, groups, apps, licences or deletion. Every change is audited, like any
// other.

// personalSupportPerms: what Keston staff can do with personal accounts.
var personalSupportPerms = store.Perms{
	store.PermViewUsers:     true,
	store.PermResetPassword: true,
	store.PermResetMFA:      true,
	store.PermUserStatus:    true,
}

// An account's ID in a path (so "bulk" never passes for one).
const accountIDPattern = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

// personalRoutes: the only organisation routes open for the personal
// organisation (paths after /organisations/{orgID}).
var personalRoutes = []struct {
	method string
	path   *regexp.Regexp
}{
	{http.MethodGet, regexp.MustCompile(`^/users/?$`)},
	{http.MethodGet, regexp.MustCompile(`^/users/` + accountIDPattern + `/?$`)},
	{http.MethodGet, regexp.MustCompile(`^/users/` + accountIDPattern + `/sign-in$`)},
	{http.MethodPost, regexp.MustCompile(`^/users/` + accountIDPattern + `/(reset-password|require-password-change|status|mfa/disable)$`)},
	{http.MethodDelete, regexp.MustCompile(`^/users/` + accountIDPattern + `/passkeys$`)},
	{http.MethodPost, regexp.MustCompile(`^/users/bulk/(disable|enable)$`)},
	// Plans (plans.go): see them, give, change and end them, and when people
	// last signed in.
	{http.MethodGet, regexp.MustCompile(`^/users/` + accountIDPattern + `/plan$`)},
	{http.MethodPost, regexp.MustCompile(`^/plan-grants$`)},
	{http.MethodPatch, regexp.MustCompile(`^/plan-grants/` + accountIDPattern + `$`)},
	{http.MethodPost, regexp.MustCompile(`^/plan-grants/` + accountIDPattern + `/end$`)},
	{http.MethodGet, regexp.MustCompile(`^/user-activity$`)},
}

func personalRouteAllowed(method, path string) bool {
	for _, p := range personalRoutes {
		if p.method == method && p.path.MatchString(path) {
			return true
		}
	}
	return false
}

// canSupportPersonal: Keston staff, from their own account (not a support
// account in some organisation).
func canSupportPersonal(u *store.User) bool { return u.PlatformAdmin && !u.IsSupport() }

// GET /personal-organisation: the personal organisation's ID, for Keston
// Admin's Personal accounts page (Keston staff only).
func (a *API) personalOrganisation(w http.ResponseWriter, r *http.Request) {
	if !canSupportPersonal(caller(r)) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	id, err := a.store.PersonalOrganisationID(r.Context())
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}
