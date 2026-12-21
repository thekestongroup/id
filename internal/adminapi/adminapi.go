// Package adminapi is the API behind Keston Admin (admin.keston.co):
// organisations, their accounts and their password policies.
//
// Every request carries a Keston ID access token issued to the "admin"
// client (Authorization: Bearer …). Who can do what:
//   - platform admins (The Keston Group's staff): every organisation, and
//     creating new ones
//   - global admins: their own organisation only
//   - everyone else: nothing
package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/thekestongroup/id/internal/policy"
	"github.com/thekestongroup/id/internal/principal"
	"github.com/thekestongroup/id/internal/profile"
	"github.com/thekestongroup/id/internal/samlidp"
	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
	"github.com/thekestongroup/id/kit/apierr"
)

// ClientID is Keston Admin's OAuth client (not set per app on the Apps page).
const ClientID = "admin"

// VerifyToken checks an access token's signature, issuer and expiry.

type API struct {
	store *store.Store
	// Keston ID's address, for profile picture URLs.
	issuer string
	// SAML sign-in, for SAML apps' IdP details (own_apps.go).
	saml *samlidp.IdP
	// Revokes an OIDC provider session cookie when an admin signs a user out everywhere.
	endSession func(context.Context, string) error
	// Looks up DNS TXT records to verify domains (domains.go); tests replace it.
	resolver TXTResolver
}

// SetEndSession gives the API Keston ID's OIDC session-ending hook.
func (a *API) SetEndSession(fn func(context.Context, string) error) { a.endSession = fn }

// New: the organisation and admin parts of Keston ID's API (/v1). The
// caller comes from principal.Middleware (an access token or Keston ID's
// session cookie).
func New(s *store.Store, issuer string) *API {
	return &API{store: s, issuer: issuer, resolver: net.DefaultResolver}
}

func (a *API) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(noStore)

	r.Get("/password-rules", a.baselineRules)
	r.Post("/password-check", a.passwordCheck)
	r.Get("/domains/{domain}", a.domainAvailable)
	r.Get("/permissions", a.listPermissions)
	a.planRoutes(r)

	r.Get("/organisations", a.listOrganisations)
	r.Get("/personal-organisation", a.personalOrganisation)
	r.Post("/organisations", a.createOrganisation)
	r.Get("/platform-settings", a.getPlatformSettings)
	r.Put("/platform-settings", a.putPlatformSettings)
	r.Get("/notifications", a.notifications)
	r.Post("/notifications/read", a.readNotifications)
	r.Delete("/notifications", a.clearNotifications)
	// Service health (health.go) and the message centre (messages.go).
	a.healthRoutes(r)
	a.messageRoutes(r)
	r.With(needTKG).Post("/saml/rotate-certificate", a.rotateSAMLCert)

	// Guests and account moves, for the person themselves (same for Keston
	// Admin and Keston ID's account pages; see guests.go).
	r.Get("/my-organisations", a.myOrganisations)
	r.Get("/guest-invitations", a.guestInvitations)
	r.Post("/guest-invitations/{id}/{decision:accept|decline}", a.respondToInvitation)
	r.Get("/guest-memberships", a.guestMemberships)
	r.Post("/guest-memberships/{id}/leave", a.leaveGuest)
	r.Get("/prompts", a.prompts)
	r.Post("/prompts/seen", a.promptSeen)

	r.Route("/organisations/{orgID}", func(r chi.Router) {
		// Seeing it: platform admins (Keston staff), and its own users who
		// have any permission in Keston Admin.
		r.Use(a.requireView)
		r.Get("/", a.getOrganisation)
		r.With(a.needDetails).Get("/summary", a.getSummary)
		r.Get("/support", a.getSupport)
		r.Post("/support/requests", a.requestSupport)
		r.Post("/support/requests/{requestID}/{decision:approve|deny}", a.decideSupport)
		r.Post("/support/revoke", a.revokeSupport)
		r.Post("/lockout", a.startLockout)
		r.Post("/lockout/{lockoutID}/{decision:deny|cancel}", a.decideLockout)
		r.Post("/support/open", a.openSupportAccount)
		r.Post("/verify", a.verifyOrganisation)
		r.Post("/deletion", a.scheduleDeletion)
		r.Delete("/deletion", a.cancelDeletion)
		r.Post("/delete-now", a.deleteNow)

		// Its domains (domains.go): Settings, or Keston staff (who alone can add
		// one without DNS).
		r.Get("/domains", a.listDomains)
		r.Post("/domains", a.addDomain)
		r.Post("/domains/{domainID}/verify", a.verifyDomain)
		r.Post("/domains/{domainID}/primary", a.makePrimaryDomain)
		r.Delete("/domains/{domainID}", a.removeDomain)

		// Its users and settings: its global admins, its users whose groups
		// give them permissions, or Keston support through a support account
		// (see support.go). Each needs its permission.
		r.Get("/groups", a.listGroups)
		r.With(a.need(store.PermViewUsers)).Get("/users", a.listUsers)
		r.With(a.need(store.PermCreateUsers)).Post("/users", a.createUser)
		r.With(a.need(store.PermViewUsers)).Get("/users/{userID}", a.getUser)
		// Guests (guests.go) and moving accounts between organisations (moves.go).
		r.With(a.need(store.PermViewUsers)).Get("/guests", a.listGuests)
		r.With(a.need(store.PermCreateUsers)).Post("/guests", a.inviteGuest)
		r.With(a.need(store.PermDeleteUsers)).Delete("/guests/{guestID}", a.removeGuest)
		r.With(a.need(store.PermAssign)).Put("/guests/{guestID}/roles", a.putGuestRoles)
		r.With(a.need(store.PermPolicy)).Get("/guest-settings", a.getGuestSettings)
		r.With(a.need(store.PermPolicy)).Put("/guest-settings", a.putGuestSettings)
		r.With(a.need(store.PermViewUsers)).Get("/moves", a.listMoves)
		r.Post("/users/{userID}/move", a.requestMove)
		r.Post("/moves/{moveID}/{decision:accept|decline|cancel}", a.decideMove)
		r.With(a.need(store.PermEditUsers)).Patch("/users/{userID}", a.updateUser)
		r.With(a.need(store.PermEditUsers)).Put("/users/{userID}/profile", a.putUserProfile)
		// Custom user attributes (Settings → User attributes).
		r.With(a.need(store.PermViewUsers)).Get("/user-attributes", a.listAttributes)
		r.With(a.need(store.PermSettings)).Post("/user-attributes", a.createAttribute)
		r.With(a.need(store.PermSettings)).Put("/user-attributes/{attributeID}", a.updateAttribute)
		r.With(a.need(store.PermSettings)).Delete("/user-attributes/{attributeID}", a.deleteAttribute)
		r.With(a.need(store.PermEditUsers)).Put("/users/{userID}/picture", a.setUserPicture)
		r.With(a.need(store.PermEditUsers)).Delete("/users/{userID}/picture", a.removeUserPicture)
		r.With(a.need(store.PermResetPassword)).Post("/users/{userID}/reset-password", a.resetPassword)
		r.With(a.need(store.PermUserStatus)).Post("/users/{userID}/status", a.setStatus)
		r.With(a.need(store.PermUserStatus)).Post("/users/{userID}/sign-out", a.signOutUser)
		r.With(a.need(store.PermResetMFA)).Post("/users/{userID}/mfa/disable", a.disableMFA)
		r.With(a.need(store.PermResetMFA)).Delete("/users/{userID}/passkeys", a.removePasskeys)
		r.With(a.need(store.PermDeleteUsers)).Delete("/users/{userID}", a.deleteUser)
		// Licence allocations and use per product (counts only): Keston staff
		// without support access, and its people who manage users or licences.
		r.With(a.needLicenceView).Get("/products", a.listProducts)
		r.Put("/licences", a.putAllocations)
		r.With(a.need(store.PermViewUsers)).Get("/users/{userID}/apps", a.userApps)
		r.With(a.need(store.PermViewUsers)).Get("/roles", a.listRoles)
		r.With(a.need(store.PermAssign)).Put("/users/{userID}/roles", a.putRoles)
		r.With(a.need(store.PermLicences)).Put("/users/{userID}/licences", a.putLicences)
		r.With(a.need(store.PermLicences)).Post("/users/bulk/licences", a.bulkLicences)
		r.With(a.need(store.PermResetPassword)).Post("/users/bulk/reset-password", a.bulkResetPassword)
		r.With(a.need(store.PermUserStatus)).Post("/users/bulk/disable", a.bulkDisable)
		r.With(a.need(store.PermUserStatus)).Post("/users/bulk/enable", a.bulkEnable)
		r.With(a.need(store.PermViewUsers)).Post("/users/bulk/groups", a.bulkGroups)
		r.With(a.need(store.PermCreateUsers)).Post("/users/bulk/create", a.bulkCreate)
		r.With(a.need(store.PermViewUsers)).Post("/users/bulk/add-to-group", a.bulkAddToGroup)
		r.With(a.need(store.PermViewUsers)).Post("/users/bulk/remove-from-group", a.bulkRemoveFromGroup)
		r.With(a.need(store.PermDeleteUsers)).Post("/users/bulk/delete", a.bulkDelete)
		r.With(a.need(store.PermViewUsers)).Get("/deleted-users", a.listDeletedUsers)
		r.With(a.need(store.PermDeleteUsers)).Post("/deleted-users/restore", a.bulkRestore)
		r.With(a.needRequests).Get("/app-requests", a.listAppRequests)
		r.With(a.needRequests).Get("/app-requests/count", a.appRequestCount)
		r.With(a.needRequests).Post("/app-requests/bulk", a.bulkAppRequests)
		r.With(a.needRequests).Post("/app-requests/{requestID}/{decision:approve|decline}", a.decideAppRequest)
		r.With(a.need(store.PermApps)).Get("/app-request-settings", a.getRequestSettings)
		r.With(a.need(store.PermApps)).Put("/app-request-settings", a.putRequestSettings)
		r.With(a.need(store.PermApps)).Route("/apps", a.appRoutes)
		r.With(a.need(store.PermApps)).Route("/keston-apps", a.kestonAppRoutes)
		r.With(a.need(store.PermApps)).Route("/own-apps", a.ownAppRoutes)
		r.With(a.need(store.PermGroups)).Post("/groups", a.createGroup)
		r.With(a.need(store.PermViewUsers)).Post("/groups/bulk/members", a.bulkGroupMembers)
		r.With(a.need(store.PermViewUsers)).Get("/groups/{groupID}", a.getGroup)
		r.With(a.need(store.PermGroups)).Patch("/groups/{groupID}", a.renameGroup)
		r.With(a.need(store.PermGroups)).Delete("/groups/{groupID}", a.deleteGroup)
		r.With(a.need(store.PermAssign)).Put("/groups/{groupID}/permissions", a.putGroupPermissions)
		// Licences a group gives its members (view with the groups; change
		// with Assign licences).
		r.With(a.need(store.PermViewUsers)).Get("/groups/{groupID}/licences", a.getGroupLicences)
		r.With(a.need(store.PermLicences)).Put("/groups/{groupID}/licences", a.putGroupLicences)
		// Who's in a group: Manage groups, or Give permissions for a group
		// that has permissions (checked in the handlers).
		r.With(a.need(store.PermViewUsers)).Put("/groups/{groupID}/members/{userID}", a.addMember)
		r.With(a.need(store.PermViewUsers)).Delete("/groups/{groupID}/members/{userID}", a.removeMember)
		r.With(a.need(store.PermViewUsers)).Put("/groups/{groupID}/children/{childGroupID}", a.addChildGroup)
		r.With(a.need(store.PermViewUsers)).Delete("/groups/{groupID}/children/{childGroupID}", a.removeChildGroup)
		r.With(a.need(store.PermAssign)).Put("/groups/{groupID}/scope", a.putGroupScope)
		r.With(a.need(store.PermSettings)).Get("/settings", a.getSettings)
		r.With(a.need(store.PermSettings)).Put("/settings", a.putSettings)
		r.With(a.need(store.PermSettings)).Get("/branding", a.listBrandingProfiles)
		r.With(a.need(store.PermSettings)).Post("/branding", a.saveBrandingProfile)
		r.With(a.need(store.PermSettings)).Put("/branding/{profileID}", a.saveBrandingProfile)
		r.With(a.need(store.PermSettings)).Delete("/branding/{profileID}", a.deleteBrandingProfile)
		r.With(a.need(store.PermPolicy)).Get("/password-policy", a.getPolicy)
		r.With(a.need(store.PermPolicy)).Put("/password-policy", a.putPolicy)
		// Security defaults, Secure Score and alerts (security.go).
		r.With(a.need(store.PermPolicy)).Get("/security/defaults", a.getSecurityDefaults)
		r.With(a.need(store.PermPolicy)).Post("/security/defaults/apply", a.applySecurityDefaults)
		r.With(a.need(store.PermPolicy)).Post("/security/defaults/sign-in-review", a.markSignInsReviewed)
		r.With(a.need(store.PermReports)).Get("/security/alerts", a.listSecurityAlerts)
		r.With(a.need(store.PermReports)).Get("/audit-log", a.auditLog)
		r.With(a.need(store.PermReports)).Get("/audit-log/export", a.exportAuditLog)
		r.With(a.need(store.PermReports)).Get("/sign-ins", a.signIns)
		r.With(a.need(store.PermReports)).Get("/sign-ins/export", a.exportSignIns)
		// Sign-in requirements and access passes (signin.go).
		r.With(a.need(store.PermPolicy)).Get("/mfa-policy", a.getMFAPolicy)
		r.With(a.need(store.PermPolicy)).Put("/mfa-policy", a.putMFAPolicy)
		r.With(a.need(store.PermPolicy)).Get("/mfa-rules", a.listMFARules)
		r.With(a.need(store.PermPolicy)).Get("/mfa-rules/options", a.mfaRuleOptions)
		r.With(a.need(store.PermPolicy)).Post("/mfa-rules", a.saveMFARule)
		r.With(a.need(store.PermPolicy)).Put("/mfa-rules/order", a.orderMFARules)
		r.With(a.need(store.PermPolicy)).Put("/mfa-rules/{ruleID}", a.saveMFARule)
		r.With(a.need(store.PermPolicy)).Delete("/mfa-rules/{ruleID}", a.deleteMFARule)
		r.With(a.need(store.PermPolicy)).Get("/conditional-access", a.listConditionalAccessPolicies)
		r.With(a.need(store.PermPolicy)).Get("/conditional-access/options", a.conditionalAccessOptions)
		r.With(a.need(store.PermPolicy)).Post("/conditional-access", a.saveConditionalAccessPolicy)
		r.With(a.need(store.PermPolicy)).Put("/conditional-access/order", a.orderConditionalAccessPolicies)
		r.With(a.need(store.PermPolicy)).Put("/conditional-access/{policyID}", a.saveConditionalAccessPolicy)
		r.With(a.need(store.PermPolicy)).Delete("/conditional-access/{policyID}", a.deleteConditionalAccessPolicy)
		r.With(a.need(store.PermViewUsers)).Get("/users/{userID}/sign-in", a.getSignIn)
		r.With(a.need(store.PermResetPassword)).Post("/users/{userID}/require-password-change", a.requirePasswordChange)
		r.With(a.need(store.PermAccessPass)).Post("/users/{userID}/access-passes", a.createAccessPass)
		r.With(a.need(store.PermAccessPass)).Delete("/users/{userID}/access-passes/{passID}", a.revokeAccessPass)
		// Plans and app licences (plans.go).
		a.organisationPlanRoutes(r)
	})

	return r
}

// ── Auth ─────────────────────────────────────────────────────────────────

type ctxKey int

const (
	orgKey ctxKey = iota
)

func caller(r *http.Request) *store.User { return principal.From(r.Context()).User }

// callerPerms: what the caller can do in Keston Admin, in their own
// organisation.
func callerPerms(r *http.Request) store.Perms { return principal.From(r.Context()).Perms }
func organisation(r *http.Request) *store.Organisation {
	return r.Context().Value(orgKey).(*store.Organisation)
}

// isOwnAdmin: a global admin of this organisation (including a Keston
// support account in it, while access lasts).
func isOwnAdmin(u *store.User, orgID string) bool {
	return u.Role == "global_admin" && u.OrganisationID == orgID
}

// decides: one of the organisation's own global admins, who decide about
// support access and deletion (not a Keston support account).
func decides(u *store.User, orgID string) bool { return isOwnAdmin(u, orgID) && !u.IsSupport() }

// permsIn: what the caller can do in this organisation: their permissions
// in their own, nothing in anyone else's (Keston staff work in another
// organisation only through a support account in it).
func permsIn(r *http.Request, orgID string) store.Perms {
	if caller(r).OrganisationID != orgID {
		return store.Perms{}
	}
	return callerPerms(r)
}

// can: the caller has this permission in the organisation in the URL.
func can(r *http.Request, perm string) bool { return permsIn(r, organisation(r).ID).Has(perm) }

// canManage: any permission in the organisation (its users, apps…).
func (a *API) canManage(r *http.Request, orgID string) bool { return len(permsIn(r, orgID)) > 0 }

// requireView: platform admins see every organisation's details (not its
// users); its own users with any permission see it. The personal
// organisation: Keston staff, for a few things only (personal.go).
func (a *API) requireView(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "orgID")
		c := principal.From(r.Context())
		u := c.User
		// An accepted guest here (their home organisation allows it): a
		// member of this organisation for what follows, with what its
		// groups and roles give them. Never for sign-in or tokens.
		var guestPerms store.Perms
		if u.OrganisationID != id {
			perms, err := a.store.PermissionsIn(r.Context(), u, id)
			if err != nil {
				serverError(w, r, err)
				return
			}
			if len(perms) > 0 {
				guestPerms = perms
			}
		}
		if guestPerms == nil && !u.PlatformAdmin && !(u.OrganisationID == id && len(c.Perms) > 0) {
			writeError(w, http.StatusNotFound, "not_found", "That organisation doesn't exist.")
			return
		}
		org, err := a.store.OrganisationByID(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusNotFound, "not_found", "That organisation doesn't exist.")
			return
		}
		ctx := context.WithValue(r.Context(), orgKey, org)
		switch {
		case org.IsPersonal:
			// The hidden organisation of personal accounts: only Keston
			// staff, and only to find accounts, get people back in, and
			// disable or enable them (personal.go). Nothing else exists.
			rest := "/"
			if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePath != "" {
				rest = rc.RoutePath
			}
			if !canSupportPersonal(u) || !personalRouteAllowed(r.Method, rest) {
				writeError(w, http.StatusNotFound, "not_found", "That organisation doesn't exist.")
				return
			}
			ctx = principal.With(ctx, guestCaller(c, org, personalSupportPerms))
		case guestPerms != nil:
			ctx = principal.With(ctx, guestCaller(c, org, guestPerms))
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// need: the caller has this permission here.
func (a *API) need(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if can(r, perm) {
				next.ServeHTTP(w, r)
				return
			}
			if caller(r).OrganisationID != organisation(r).ID {
				writeError(w, http.StatusForbidden, "support_access",
					"To see "+organisation(r).Name+"'s users, open your support account for it. One of its global admins needs to allow support access first.")
				return
			}
			writeError(w, http.StatusForbidden, "no_permission", "You don't have permission to do that. Ask one of your global admins.")
		})
	}
}

// canChange: the caller may change this user. Global admins can change
// anyone; others only users whose permissions are all ones they have too
// (so not global admins, or anyone with a permission they don't have).
func (a *API) canChange(r *http.Request, u *store.User) (bool, error) {
	if caller(r).Role == "global_admin" {
		return true, nil
	}
	// A guest here is a member here, whatever they are at home.
	if u.Role == "global_admin" && u.OrganisationID == organisation(r).ID {
		return false, nil
	}
	theirs, err := a.store.PermissionsIn(r.Context(), u, organisation(r).ID)
	if err != nil {
		return false, err
	}
	if !callerPerms(r).Covers(theirs.List()) {
		return false, nil
	}
	if !organisation(r).IsPersonal {
		unscoped, scopeIDs, err := a.store.AdminScopeGroups(r.Context(), caller(r), organisation(r).ID)
		if err != nil {
			return false, err
		}
		if !unscoped {
			return a.store.UserInAnyGroup(r.Context(), u.ID, scopeIDs)
		}
	}
	return true, nil
}

func outranked(w http.ResponseWriter, u *store.User) {
	writeError(w, http.StatusForbidden, "outranked",
		u.Name+" has permissions you don't, so you can't change them. Ask one of your global admins.")
}

func (a *API) listPermissions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, store.Permissions)
}

// ── Validation ───────────────────────────────────────────────────────────

var (
	domainRE   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	usernameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
)

func normaliseDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	d = strings.TrimPrefix(d, "@")
	return strings.TrimSuffix(d, "/")
}

func validDomain(d string) bool { return len(d) <= 253 && domainRE.MatchString(d) }

func normaliseUsername(u string) string { return strings.ToLower(strings.TrimSpace(u)) }

const domainHelp = "Enter a domain like example.com, without https:// or www."
const usernameHelp = "Use lowercase letters, numbers, dots, dashes or underscores, like john.doe"

// ── Handlers: you and the rules ──────────────────────────────────────────

// The baseline rules, for a new organisation (which has no rules of its own yet).
func (a *API) baselineRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, policy.Policy{}.Rules())
}

type ruleResult struct {
	policy.Rule
	Met bool `json:"met"`
}

// POST /password-check: which rules a password meets, for the live
// checklist. Against an organisation's policy, or the baseline.
func (a *API) passwordCheck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganisationID string `json:"organisationId"`
		Password       string `json:"password"`
		Username       string `json:"username"`
	}
	if !decode(w, r, &body) {
		return
	}
	pol := policy.Policy{}
	if body.OrganisationID != "" {
		if !a.canManage(r, body.OrganisationID) {
			writeError(w, http.StatusNotFound, "not_found", "That organisation doesn't exist.")
			return
		}
		pol = a.store.PolicyFor(r.Context(), body.OrganisationID)
	}
	failed := map[string]bool{}
	for _, f := range pol.Check(body.Password, normaliseUsername(body.Username)) {
		failed[f.ID] = true
	}
	out := []ruleResult{}
	for _, rule := range pol.Rules() {
		out = append(out, ruleResult{Rule: rule, Met: body.Password != "" && !failed[rule.ID]})
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /domains/{domain}: is it valid and free?
func (a *API) domainAvailable(w http.ResponseWriter, r *http.Request) {
	d := normaliseDomain(chi.URLParam(r, "domain"))
	res := map[string]any{"domain": d, "valid": validDomain(d), "available": false}
	if !validDomain(d) {
		res["message"] = domainHelp
		writeJSON(w, http.StatusOK, res)
		return
	}
	taken, err := a.store.DomainTaken(r.Context(), d)
	if err != nil {
		serverError(w, r, err)
		return
	}
	res["available"] = !taken
	if taken {
		res["message"] = d + " already belongs to another organisation."
	}
	writeJSON(w, http.StatusOK, res)
}

// ── Organisations ────────────────────────────────────────────────────────

func (a *API) listOrganisations(w http.ResponseWriter, r *http.Request) {
	u := caller(r)
	if !u.PlatformAdmin {
		org, err := a.store.OrganisationByID(r.Context(), u.OrganisationID)
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, []store.Organisation{*org})
		return
	}
	orgs, err := a.store.Organisations(r.Context())
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, orgs)
}

// POST /organisations: platform admins only. The organisation and its first
// global admin (username@domain), together.
func (a *API) createOrganisation(w http.ResponseWriter, r *http.Request) {
	if !caller(r).PlatformAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "Only The Keston Group can create organisations.")
		return
	}
	var body struct {
		Name          string `json:"name"`
		Domain        string `json:"domain"`
		AdminName     string `json:"adminName"`
		AdminUsername string `json:"adminUsername"`
		AdminPassword string `json:"adminPassword"`
	}
	if !decode(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	domain := normaliseDomain(body.Domain)
	user := normaliseUsername(body.AdminUsername)
	adminName := strings.TrimSpace(body.AdminName)
	switch {
	case name == "" || len(name) > 200:
		writeFieldError(w, "name", "Enter the organisation's name")
		return
	case !validDomain(domain):
		writeFieldError(w, "domain", domainHelp)
		return
	case adminName == "" || len(adminName) > 200:
		writeFieldError(w, "adminName", "Enter the global admin's name")
		return
	case !usernameRE.MatchString(user):
		writeFieldError(w, "adminUsername", usernameHelp)
		return
	}
	if failed := (policy.Policy{}).Check(body.AdminPassword, user, name); len(failed) > 0 {
		writeFieldError(w, "adminPassword", policy.Message(failed))
		return
	}
	org, admin, err := a.store.CreateOrganisation(r.Context(), name, domain, store.NewUser{
		Email:        user + "@" + domain,
		Name:         adminName,
		PasswordHash: secret.HashPassword(body.AdminPassword),
	})
	if isUniqueViolation(err) {
		writeFieldError(w, "domain", domain+" already belongs to another organisation.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("organisation created", "organisation", org.ID, "domain", domain, "by", caller(r).ID)
	a.auditIn(r, org.ID, store.ActionOrganisationCreated, aboutOrg(org), "Global admin: "+admin.Email)
	writeJSON(w, http.StatusCreated, map[string]any{"organisation": org, "admin": a.userView(admin)})
}

func (a *API) getOrganisation(w http.ResponseWriter, r *http.Request) {
	org := organisation(r)
	perms := permsIn(r, org.ID).List()
	domains := a.domainNames(r, org)
	if !a.canManage(r, org.ID) {
		// Keston staff without support access: the basic details only, no
		// settings.
		writeJSON(w, http.StatusOK, struct {
			basicOrganisation
			CanManage   bool     `json:"canManage"`
			Permissions []string `json:"permissions"`
		}{newBasicOrganisation(org, domains), false, perms})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		*store.Organisation
		// Its verified domains, the primary one first.
		Domains   []string `json:"domains"`
		CanManage bool     `json:"canManage"`
		// What the caller can do here (see store/permissions.go).
		Permissions []string `json:"permissions"`
	}{org, domains, true, perms})
}

// basicOrganisation: what Keston staff can see of any organisation without
// support access: who it is and its state. No settings, no people.
type basicOrganisation struct {
	ID                  string     `json:"id"`
	Name                string     `json:"name"`
	Domain              string     `json:"domain"`
	Domains             []string   `json:"domains"`
	UserCount           int        `json:"userCount"`
	CreatedAt           time.Time  `json:"createdAt"`
	IsPlatform          bool       `json:"isPlatform"`
	DeletionRequestedAt *time.Time `json:"deletionRequestedAt,omitempty"`
	DeleteAfter         *time.Time `json:"deleteAfter,omitempty"`
	Verified            bool       `json:"verified"`
	VerifiedAt          *time.Time `json:"verifiedAt,omitempty"`
}

func newBasicOrganisation(o *store.Organisation, domains []string) basicOrganisation {
	return basicOrganisation{o.ID, o.Name, o.Domain, domains, o.UserCount, o.CreatedAt,
		o.IsPlatform, o.DeletionRequestedAt, o.DeleteAfter, o.Verified, o.VerifiedAt}
}

// needDetails: the dashboard's data (counts, activity) is about the
// organisation's people, so it needs access to them: its own people with
// permissions, or Keston support through a support account. Keston staff
// without it get the basic details only.
func (a *API) needDetails(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.canManage(r, organisation(r).ID) {
			next.ServeHTTP(w, r)
			return
		}
		writeError(w, http.StatusForbidden, "support_access",
			"To see "+organisation(r).Name+"'s dashboard, open your support account for it. One of its global admins needs to allow support access first.")
	})
}

// needLicenceView: licence allocations and use (counts per product, never
// people): Keston staff in any organisation, and its own people who manage
// users or licences.
func (a *API) needLicenceView(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if caller(r).PlatformAdmin || can(r, store.PermViewUsers) || can(r, store.PermLicences) {
			next.ServeHTTP(w, r)
			return
		}
		writeError(w, http.StatusForbidden, "no_permission", "You don't have permission to do that. Ask one of your global admins.")
	})
}

// ── Accounts ─────────────────────────────────────────────────────────────

type userJSON struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	Username      string `json:"username"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	PlatformAdmin bool   `json:"platformAdmin"`
	Status        string `json:"status"`
	MFA           bool   `json:"mfa"`
	// Passkeys and security keys (see passkeys.go). MFA is on with any.
	Passkeys      int    `json:"passkeys"`
	Locked        bool   `json:"locked"`
	CreatedAt     string `json:"createdAt"`
	PasswordSetAt string `json:"passwordChangedAt"`
	Avatar        string `json:"avatar,omitempty"`
	// A temporary Keston support account, and when it ends.
	Support   bool       `json:"support"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

func (a *API) userView(u *store.User) userJSON {
	name, _, _ := strings.Cut(u.Email, "@")
	return userJSON{ID: u.ID, Email: u.Email, Username: name, Name: u.Name, Role: u.Role,
		Avatar:  profile.PictureURL(a.issuer, u.ID, u.PictureUpdatedAt),
		Support: u.IsSupport(), ExpiresAt: u.ExpiresAt,
		PlatformAdmin: u.PlatformAdmin, Status: u.Status, MFA: u.TOTPEnabled,
		Locked:    u.LockedUntil != nil && u.LockedUntil.After(nowFunc()),
		CreatedAt: u.CreatedAt.Format(timeFormat), PasswordSetAt: u.PasswordChangedAt.Format(timeFormat)}
}

// GET …/users?q=&role=&status=&licence=&group=&mfa=&sort=&dir=: the
// organisation's users, filtered and sorted (see userFilter).
func (a *API) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.store.UsersInOrganisation(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	perms, err := a.store.PermissionsInOrganisation(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	passkeys, err := a.store.PasskeyCounts(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	licences, err := a.store.LicencesInOrganisation(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	roles, err := a.store.RolesInOrganisation(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	f, ok := userFilterFrom(w, r)
	if !ok {
		return
	}
	unscoped := true
	var scopeIDs []string
	if !organisation(r).IsPersonal {
		var err error
		unscoped, scopeIDs, err = a.store.AdminScopeGroups(r.Context(), caller(r), organisation(r).ID)
		if err != nil {
			serverError(w, r, err)
			return
		}
	}
	var groups map[string][]string
	if len(f.groups) > 0 || !unscoped {
		if groups, err = a.store.GroupIDsInOrganisation(r.Context(), organisation(r).ID); err != nil {
			serverError(w, r, err)
			return
		}
	}
	profiles, err := a.store.ProfilesInOrganisation(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	attrVals, err := a.store.AttributeValuesInOrganisation(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	byID := make(map[string]*store.User, len(users))
	for i := range users {
		byID[users[i].ID] = &users[i]
	}
	mine, admin := callerPerms(r), caller(r).Role == "global_admin"
	out := make([]userRow, 0, len(users))
	for i := range users {
		u := &users[i]
		if !unscoped && !slices.ContainsFunc(groups[u.ID], func(gid string) bool { return slices.Contains(scopeIDs, gid) }) {
			continue
		}
		can := !u.IsSupport() && (admin || (u.Role != "global_admin" && mine.Covers(perms[u.ID].List())))
		l := licences[u.ID]
		if l == nil {
			l = []string{}
		}
		rs := roles[u.ID]
		if rs == nil {
			rs = []string{}
		}
		var ug []string
		if len(f.groups) > 0 {
			ug = groups[u.ID]
		}
		out = append(out, userRow{withPasskeys(a.userView(u), passkeys[u.ID]), can, l, rs, ug, u.CreatedAt,
			profileView(profiles[u.ID], attrVals[u.ID], byID), attrVals[u.ID]})
	}
	out = f.apply(out)
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	org := organisation(r)
	var body struct {
		Name     string `json:"name"`
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
		// TKG Admin: a global admin of The Keston Group who sees every
		// organisation. Only platform admins can set it, and only there.
		PlatformAdmin bool `json:"platformAdmin"`
		// Keston ID makes up a password meeting the policy (Password is
		// ignored), returned once in the response.
		GeneratePassword bool `json:"generatePassword"`
		// They choose their own password when they first sign in (default on).
		RequirePasswordChange *bool `json:"requirePasswordChange"`
		// The products they get a licence for (needs "Assign licences").
		Licences []string `json:"licences"`
		// Admin roles (store/roles.go), besides global admin (Role).
		Roles []string `json:"roles"`
		// Built-in profile fields and "attributes" (see putUserProfile).
		Profile map[string]json.RawMessage `json:"profile"`
		// Which of the organisation's verified domains their email has
		// (default: the primary one).
		Domain string `json:"domain"`
	}
	if !decode(w, r, &body) {
		return
	}
	domain, ok := a.userDomain(w, r, org, body.Domain, "")
	if !ok {
		return
	}
	if !a.checkProducts(w, r, body.Licences) || !checkRoles(w, r, body.Roles) {
		return
	}
	defs, err := a.store.AttributeDefs(r.Context(), org.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	var prof *parsedProfile
	if len(body.Profile) > 0 {
		if prof, err = a.parseProfile(r, org, defs, profile.Fields{}, body.Profile); err != nil {
			if !profileProblem(w, err) {
				serverError(w, r, err)
			}
			return
		}
	}
	if !a.checkSeats(w, r, body.Licences) {
		return
	}
	name := strings.TrimSpace(body.Name)
	user := normaliseUsername(body.Username)
	if body.Role != "global_admin" {
		body.Role = "member"
	}
	if body.Role == "global_admin" && caller(r).Role != "global_admin" {
		writeFieldError(w, "role", "Only global admins can add global admins.")
		return
	}
	if body.PlatformAdmin {
		if msg := platformAdminProblem(org, caller(r), nil, body.Role, true); msg != "" {
			writeFieldError(w, "role", msg)
			return
		}
	}
	switch {
	case name == "" || len(name) > 200:
		writeFieldError(w, "name", "Enter their name")
		return
	case !usernameRE.MatchString(user):
		writeFieldError(w, "username", usernameHelp)
		return
	}
	if body.GeneratePassword {
		body.Password = org.PasswordPolicy.Generate(user)
	} else if failed := org.PasswordPolicy.Check(body.Password, user); len(failed) > 0 {
		writeFieldError(w, "password", policy.Message(failed))
		return
	}
	created, err := a.store.CreateUser(r.Context(), a.store.DB, store.NewUser{
		OrganisationID: org.ID, Email: user + "@" + domain, Name: name, Role: body.Role,
		PasswordHash: secret.HashPassword(body.Password), PlatformAdmin: body.PlatformAdmin,
	})
	if isUniqueViolation(err) {
		if existing, _ := a.store.UserByEmail(r.Context(), user+"@"+domain); existing != nil &&
			existing.Status == "deleted" {
			writeFieldError(w, "username", user+"@"+domain+" was deleted recently. Restore them from Deleted users instead.")
			return
		}
		writeFieldError(w, "username", user+"@"+domain+" already exists.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	if body.RequirePasswordChange == nil || *body.RequirePasswordChange {
		if err := a.store.SetPasswordChangeRequired(r.Context(), created.ID, true); err != nil {
			serverError(w, r, err)
			return
		}
	}
	slog.Info("account created", "user", created.ID, "organisation", org.ID, "by", caller(r).ID)
	if err := a.saveNewProfile(r, created, prof); err != nil {
		serverError(w, r, err)
		return
	}
	a.audit(r, store.ActionUserCreated, aboutUser(created), summary("Role: "+roleLabel(created.Role)+platformSuffix(created.PlatformAdmin),
		a.profileSummary(r, org.ID, defs, prof)))
	a.alertAdminAdded(r, created)
	if len(body.Licences) > 0 && !a.setLicences(w, r, created, body.Licences) {
		return
	}
	if len(body.Roles) > 0 && body.Role != "global_admin" && !a.applyRoles(w, r, created, body.Roles) {
		return
	}
	if body.GeneratePassword {
		writeJSON(w, http.StatusCreated, struct {
			userJSON
			Password string `json:"password"`
		}{a.userView(created), body.Password})
		return
	}
	writeJSON(w, http.StatusCreated, a.userView(created))
}

// target is an account in the organisation in the URL.
func (a *API) target(w http.ResponseWriter, r *http.Request) *store.User {
	u, err := a.store.UserByID(r.Context(), chi.URLParam(r, "userID"))
	if err != nil || u.OrganisationID != organisation(r).ID || u.Status == "deleted" {
		writeError(w, http.StatusNotFound, "not_found", "That user doesn't exist.")
		return nil
	}
	// Support accounts come and go with support access; they can't be edited,
	// given a password, or changed here.
	if u.IsSupport() && r.Method != http.MethodGet {
		writeError(w, http.StatusConflict, "support_account",
			"This is a Keston support account. It ends with support access (Overview).")
		return nil
	}
	if r.Method != http.MethodGet {
		ok, err := a.canChange(r, u)
		if err != nil {
			serverError(w, r, err)
			return nil
		}
		if !ok {
			outranked(w, u)
			return nil
		}
	}
	return u
}

// POST …/reset-password {password | generatePassword, requirePasswordChange?}:
// a new password set by an admin, or one Keston ID makes up (meeting the
// policy) and returns once. It unlocks the account and signs it out
// everywhere.
func (a *API) resetPassword(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	var body struct {
		Password         string `json:"password"`
		GeneratePassword bool   `json:"generatePassword"`
		// They choose their own password at their next sign-in (default on).
		RequirePasswordChange *bool `json:"requirePasswordChange"`
	}
	if !decode(w, r, &body) {
		return
	}
	username := normaliseUsername(strings.Split(u.Email, "@")[0])
	if body.GeneratePassword {
		body.Password = organisation(r).PasswordPolicy.Generate(username)
	} else if failed := organisation(r).PasswordPolicy.Check(body.Password, username); len(failed) > 0 {
		writeFieldError(w, "password", policy.Message(failed))
		return
	}
	if err := a.store.ResetPassword(r.Context(), u.ID, secret.HashPassword(body.Password)); err != nil {
		serverError(w, r, err)
		return
	}
	if err := a.store.SetPasswordChangeRequired(r.Context(), u.ID,
		body.RequirePasswordChange == nil || *body.RequirePasswordChange); err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("password reset", "user", u.ID, "by", caller(r).ID)
	a.audit(r, store.ActionUserPasswordReset, aboutUser(u), "")
	if body.GeneratePassword {
		writeJSON(w, http.StatusOK, map[string]string{"password": body.Password})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST …/status {status: active|disabled}
func (a *API) setStatus(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Status != "active" && body.Status != "disabled" {
		writeError(w, http.StatusBadRequest, "bad_request", "Status must be active or disabled.")
		return
	}
	if u.ID == caller(r).ID && body.Status == "disabled" {
		writeError(w, http.StatusConflict, "self", "You can't disable yourself.")
		return
	}
	if err := a.store.SetUserStatus(r.Context(), u.ID, body.Status); err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("account status changed", "user", u.ID, "status", body.Status, "by", caller(r).ID)
	action := store.ActionUserEnabled
	if body.Status == "disabled" {
		action = store.ActionUserDisabled
	}
	a.audit(r, action, aboutUser(u), change("Status", statusLabel(u.Status), statusLabel(body.Status)))
	w.WriteHeader(http.StatusNoContent)
}

// ── Password policy ──────────────────────────────────────────────────────

func (a *API) getPolicy(w http.ResponseWriter, r *http.Request) {
	p := organisation(r).PasswordPolicy
	writeJSON(w, http.StatusOK, map[string]any{"policy": p, "rules": p.Rules(),
		"baselineMinLength": policy.BaselineMinLength})
}

func (a *API) putPolicy(w http.ResponseWriter, r *http.Request) {
	var p policy.Policy
	if !decode(w, r, &p) {
		return
	}
	p = p.Normalise()
	if err := a.applyPasswordPolicy(r, p); err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": p, "rules": p.Rules(),
		"baselineMinLength": policy.BaselineMinLength})
}

// applyPasswordPolicy saves the (normalised) policy and records it: the
// audit log, and an alert if it got weaker. The password policy page and the
// security defaults share it.
func (a *API) applyPasswordPolicy(r *http.Request, p policy.Policy) error {
	org := organisation(r)
	before := org.PasswordPolicy
	if err := a.store.SetPasswordPolicy(r.Context(), org.ID, p); err != nil {
		return err
	}
	slog.Info("password policy changed", "organisation", org.ID, "by", caller(r).ID)
	a.audit(r, store.ActionPasswordPolicy, aboutOrg(org), policyChanges(before, p))
	if policyWeakened(before, p) {
		a.alert(r, store.NewAlert{Kind: store.AlertPasswordWeaker, Severity: store.AlertSeverityWarning,
			Title:  "The password policy was weakened",
			Body:   actorName(r) + " made the password rules for " + org.Name + " less strict.",
			Params: map[string]any{"by": actorName(r)}, DedupeKey: store.AlertPasswordWeaker, DedupeFor: 10 * time.Minute})
	}
	return nil
}

// policyWeakened: after asks less of passwords than before (shorter, fewer
// required characters, or fewer banned passwords).
func policyWeakened(before, after policy.Policy) bool {
	if after.MinLength < before.MinLength || after.MinUppercase < before.MinUppercase ||
		after.MinLowercase < before.MinLowercase || after.MinDigits < before.MinDigits ||
		after.MinSpecial < before.MinSpecial {
		return true
	}
	for _, b := range before.Blocked {
		if !slices.Contains(after.Blocked, b) {
			return true
		}
	}
	return false
}

// ── Helpers ──────────────────────────────────────────────────────────────

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Errors: the format every Keston API shares (kit/apierr).
func writeError(w http.ResponseWriter, status int, code, message string) {
	apierr.Write(w, status, code, message)
}

func writeFieldError(w http.ResponseWriter, field, message string) { apierr.Field(w, field, message) }

func serverError(w http.ResponseWriter, r *http.Request, err error) { apierr.Server(w, r, err) }

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Couldn't read the request.")
		return false
	}
	return true
}

func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

const timeFormat = "2006-01-02T15:04:05Z07:00"

var nowFunc = time.Now

// ── One account: details, profile, picture ───────────────────────────────

// GET …/users/{id}: the user, their groups and permissions, and whether
// the caller can change them.
func (a *API) getUser(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	ctx := r.Context()
	groups, err := a.store.GroupsOf(ctx, u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	perms, err := a.store.PermissionsOf(ctx, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	canChange, err := a.canChange(r, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	// licences: assigned to them (what Manage licences edits);
	// licenceSources: every licence, with where it comes from.
	licences, err := a.store.DirectLicences(ctx, u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	sources, err := a.store.LicenceSources(ctx, u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	roles, err := a.store.RolesOf(ctx, u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	prof, err := a.fullProfile(r, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	reports, err := a.reportsOf(r, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		userJSON
		Groups      []store.Group `json:"groups"`
		Permissions []string      `json:"permissions"`
		CanChange   bool          `json:"canChange"`
		Licences    []string      `json:"licences"`
		Roles       []string      `json:"roles"`
		Profile     profileJSON   `json:"profile"`
		Reports     []personRef   `json:"reports"`
		// Every licence, direct or through groups, and whether it has a seat.
		LicenceSources []store.LicenceSource `json:"licenceSources"`
	}{a.withPasskeyCount(r, a.userView(u)), groups, perms.List(), canChange && !u.IsSupport(), licences, roles, prof, reports, sources})
}

// PATCH …/users/{id} {name?, username?, role?}: admins can always change
// these, whatever the organisation lets people change themselves.
func (a *API) updateUser(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	var body struct {
		Name     *string `json:"name"`
		Username *string `json:"username"`
		// With Username: one of the organisation's verified domains (default:
		// their current one).
		Domain *string `json:"domain"`
		Role   *string `json:"role"`
		// TKG Admin on or off (platform admins only, in The Keston Group).
		PlatformAdmin *bool `json:"platformAdmin"`
	}
	if !decode(w, r, &body) {
		return
	}
	var name, email *string
	if body.Name != nil {
		if !profile.ValidName(*body.Name) {
			writeFieldError(w, "name", "Enter their name")
			return
		}
		n := strings.TrimSpace(*body.Name)
		name = &n
	}
	if body.Username != nil {
		un := profile.NormaliseUsername(*body.Username)
		if !profile.ValidUsername(un) {
			writeFieldError(w, "username", profile.UsernameHelp)
			return
		}
		// Keeps their domain unless one of the organisation's verified
		// domains is asked for.
		_, current, _ := strings.Cut(u.Email, "@")
		domain, ok := a.userDomain(w, r, organisation(r), deref(body.Domain), current)
		if !ok {
			return
		}
		e := un + "@" + domain
		email = &e
	}
	platformBefore := u.PlatformAdmin
	if body.Role != nil && *body.Role != "member" && *body.Role != "global_admin" {
		writeFieldError(w, "role", "Choose member or global admin")
		return
	}
	if body.PlatformAdmin != nil || (body.Role != nil && *body.Role == "member" && u.PlatformAdmin) {
		on := u.PlatformAdmin
		if body.PlatformAdmin != nil {
			on = *body.PlatformAdmin
		}
		if body.Role != nil && *body.Role == "member" && u.PlatformAdmin && body.PlatformAdmin == nil {
			// Dropping to a plain user takes TKG Admin away with it.
			on = false
		}
		role := u.Role
		if body.Role != nil {
			role = *body.Role
		}
		if on != u.PlatformAdmin {
			if msg := platformAdminProblem(organisation(r), caller(r), u, role, on); msg != "" {
				writeFieldError(w, "role", msg)
				return
			}
			if err := a.store.SetPlatformAdminByID(r.Context(), u.ID, on); err != nil {
				serverError(w, r, err)
				return
			}
		} else if on && role != "global_admin" {
			writeFieldError(w, "role", "A TKG Admin has to be a global admin too.")
			return
		}
	}
	if body.Role != nil {
		if *body.Role != "member" && *body.Role != "global_admin" {
			writeFieldError(w, "role", "Choose member or global admin")
			return
		}
		if caller(r).Role != "global_admin" && *body.Role != u.Role {
			writeFieldError(w, "role", "Only global admins can change who's a global admin.")
			return
		}
		if u.ID == caller(r).ID && *body.Role != "global_admin" && !caller(r).PlatformAdmin {
			writeFieldError(w, "role", "You can't remove your own global admin role.")
			return
		}
		if err := a.store.SetRole(r.Context(), u.ID, *body.Role); err != nil {
			serverError(w, r, err)
			return
		}
	}
	updated, err := a.store.UpdateProfile(r.Context(), u.ID, name, email, nil)
	if isUniqueViolation(err) {
		writeFieldError(w, "username", "Someone else already has that email.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("account updated", "user", u.ID, "by", caller(r).ID)
	if (u.Role != "global_admin" && updated.Role == "global_admin") || (!platformBefore && updated.PlatformAdmin) {
		a.alertAdminAdded(r, updated)
	}
	roleAfter := u.Role
	if body.Role != nil {
		roleAfter = *body.Role
	}
	if s := summary(change("Name", u.Name, updated.Name), change("Email", u.Email, updated.Email),
		change("Role", roleLabel(u.Role), roleLabel(roleAfter)),
		change("TKG Admin", onOff(platformBefore), onOff(updated.PlatformAdmin))); s != "" {
		a.audit(r, store.ActionUserUpdated, aboutUser(updated), s)
	}
	writeJSON(w, http.StatusOK, a.withPasskeyCount(r, a.userView(updated)))
}

func (a *API) setUserPicture(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, profile.MaxPictureBytes+1))
	if err != nil && !errors.As(err, new(*http.MaxBytesError)) {
		writeError(w, http.StatusBadRequest, "bad_request", "Couldn't read the picture.")
		return
	}
	contentType, err := profile.CheckPicture(data)
	if err != nil {
		writeFieldError(w, "picture", err.Error())
		return
	}
	if err := a.store.SetPicture(r.Context(), u.ID, data, contentType); err != nil {
		serverError(w, r, err)
		return
	}
	a.audit(r, store.ActionUserPictureChanged, aboutUser(u), "")
	updated, _ := a.store.UserByID(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, a.withPasskeyCount(r, a.userView(updated)))
}

func (a *API) removeUserPicture(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	if err := a.store.SetPicture(r.Context(), u.ID, nil, ""); err != nil {
		serverError(w, r, err)
		return
	}
	a.audit(r, store.ActionUserPictureRemoved, aboutUser(u), "")
	w.WriteHeader(http.StatusNoContent)
}

// ── Organisation settings ────────────────────────────────────────────────

func (a *API) getSettings(w http.ResponseWriter, r *http.Request) {
	org := organisation(r)
	writeJSON(w, http.StatusOK, map[string]any{"profileEditing": org.ProfileEditing, "usernameFormat": org.UsernameFormat})
}

// PUT …/settings {profileEditing?, usernameFormat?}: which profile fields
// people may change, and how new users' usernames are suggested.
func (a *API) putSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileEditing *store.ProfileEditing `json:"profileEditing"`
		UsernameFormat *string               `json:"usernameFormat"`
	}
	if !decode(w, r, &body) {
		return
	}
	org := organisation(r)
	if body.UsernameFormat != nil {
		*body.UsernameFormat = strings.TrimSpace(*body.UsernameFormat)
		if msg := store.CheckUsernameFormula(*body.UsernameFormat); msg != "" {
			writeFieldError(w, "usernameFormat", msg)
			return
		}
	}
	changes := []string{}
	editing := org.ProfileEditing
	if body.ProfileEditing != nil {
		if err := a.store.SetProfileEditing(r.Context(), org.ID, *body.ProfileEditing); err != nil {
			serverError(w, r, err)
			return
		}
		old := org.ProfileEditing
		editing = *body.ProfileEditing
		changes = append(changes,
			change("Change their name", onOff(old.Name), onOff(editing.Name)),
			change("Change their email", onOff(old.Email), onOff(editing.Email)),
			change("Change their picture", onOff(old.Picture), onOff(editing.Picture)),
			change("Change their job title", onOff(old.JobTitle), onOff(editing.JobTitle)),
			change("Change their department", onOff(old.Department), onOff(editing.Department)),
			change("Change their office", onOff(old.Office), onOff(editing.Office)),
			change("Change their phone number", onOff(old.Phone), onOff(editing.Phone)),
			change("Change their mobile number", onOff(old.Mobile), onOff(editing.Mobile)))
	}
	format := org.UsernameFormat
	if body.UsernameFormat != nil {
		if err := a.store.SetUsernameFormat(r.Context(), org.ID, *body.UsernameFormat); err != nil {
			serverError(w, r, err)
			return
		}
		changes = append(changes, change("Username format", format, *body.UsernameFormat))
		format = *body.UsernameFormat
	}
	slog.Info("organisation settings changed", "organisation", org.ID, "by", caller(r).ID)
	if s := summary(changes...); s != "" {
		a.audit(r, store.ActionSettings, aboutOrg(org), s)
	}
	writeJSON(w, http.StatusOK, map[string]any{"profileEditing": editing, "usernameFormat": format})
}

// decodeOptional reads a JSON body if there is one.
func decodeOptional(r *http.Request, v any) error {
	if r.ContentLength == 0 {
		return nil
	}
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(v)
}

// POST …/users/{id}/mfa/disable: turns off a user's MFA, for when they've
// lost their authenticator, backup codes or passkeys: the authenticator app
// and every passkey and security key go. They then sign in with their
// password only, and can set MFA up again in their Keston account.
func (a *API) disableMFA(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	on, err := a.store.HasMFA(r.Context(), u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if !on {
		writeError(w, http.StatusConflict, "already_off", u.Name+" doesn't have MFA turned on.")
		return
	}
	if err := a.store.DisableTOTP(r.Context(), u.ID); err != nil {
		serverError(w, r, err)
		return
	}
	removed, err := a.store.DeletePasskeys(r.Context(), u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("mfa turned off by an admin", "user", u.ID, "organisation", organisation(r).ID, "by", caller(r).ID,
		"passkeys_removed", removed)
	a.audit(r, store.ActionUserMFADisabled, aboutUser(u), "")
	updated, _ := a.store.UserByID(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, a.withPasskeyCount(r, a.userView(updated)))
}

// POST …/users/{id}/sign-out: signs a user out of every browser session and
// revokes all of their OAuth refresh and access tokens.
func (a *API) signOutUser(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	if a.endSession != nil {
		if sessions, err := a.store.SessionsForUser(r.Context(), u.ID); err == nil {
			for _, sess := range sessions {
				_ = a.endSession(r.Context(), sess.ID)
			}
		}
	}
	if err := a.store.DeleteAllSessionsAndTokens(r.Context(), u.ID); err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("user signed out everywhere by an admin", "user", u.ID, "organisation", organisation(r).ID, "by", caller(r).ID)
	a.audit(r, store.ActionUserSignedOut, aboutUser(u), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// POST /saml/rotate-certificate: generates a new active SAML IdP signing
// certificate while retaining the previous one in metadata during rollover.
func (a *API) rotateSAMLCert(w http.ResponseWriter, r *http.Request) {
	if a.saml == nil {
		writeError(w, http.StatusServiceUnavailable, "saml_unavailable", "SAML identity provider is not enabled.")
		return
	}
	cert, err := a.saml.RotateCertificate(r.Context())
	if err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("saml signing certificate rotated", "by", caller(r).ID, "cert", cert.ID)
	a.auditPlatform(r, store.ActionSAMLCertRotated, "saml", "idp", "SAML identity provider", "New signing certificate activated")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// platformAdminProblem says why a TKG Admin change isn't allowed (empty: it
// is). target is nil when creating someone. Making or removing a TKG Admin
// takes a TKG Admin, only in the platform organisation, and only for a
// global admin; nobody can remove their own, so access can't be lost by
// accident.
func platformAdminProblem(org *store.Organisation, by, target *store.User, role string, on bool) string {
	switch {
	case !by.PlatformAdmin:
		return "Only TKG Admins can change who's a TKG Admin."
	case !org.IsPlatform:
		return "TKG Admin is only for The Keston Group's own users."
	case on && role != "global_admin":
		return "A TKG Admin has to be a global admin too."
	case !on && target != nil && target.ID == by.ID:
		return "You can't remove your own TKG Admin access."
	}
	return ""
}

func platformSuffix(on bool) string {
	if on {
		return " (TKG Admin)"
	}
	return ""
}
