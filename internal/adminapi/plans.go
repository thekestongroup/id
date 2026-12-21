package adminapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/thekestongroup/id/internal/clientip"
	"github.com/thekestongroup/id/internal/store"
)

// ── Plans (specs/wave-3/plans-and-billing.md) ────────────────────────────
//
// Everyone signed in to Keston Admin can read the plans. An organisation's
// plan and app licences: Keston staff, and its people who can see licences
// (support's notes only for staff). Giving, changing and ending plans by
// hand (custom licensing): Keston staff only, from their own account. App
// licences for people: whoever assigns licences there. Recorded only: no
// plan changes what anyone can do yet.

func (a *API) planRoutes(r chi.Router) {
	r.Get("/plans", a.listPlans)
}

func (a *API) organisationPlanRoutes(r chi.Router) {
	r.With(a.needLicenceView).Get("/plan", a.getOrganisationPlan)
	r.With(needStaff).Post("/plan-grants", a.createGrant)
	r.With(needStaff).Patch("/plan-grants/{grantID}", a.updateGrant)
	r.With(needStaff).Post("/plan-grants/{grantID}/end", a.endGrant)
	r.With(a.need(store.PermViewUsers)).Get("/users/{userID}/plan", a.getUserPlan)
	r.With(a.need(store.PermLicences)).Put("/users/{userID}/plan-licence", a.putUserLicence)
	r.With(a.need(store.PermViewUsers)).Get("/user-activity", a.userActivity)
}

// isStaff: Keston staff from their own account (not a support account).
// In the personal organisation the caller acts as a plain member there, but
// only staff can open it at all (requireView), so being there is enough.
func isStaff(r *http.Request) bool {
	return canSupportPersonal(caller(r)) || organisation(r).IsPersonal
}

// needStaff: only Keston staff (isStaff).
func needStaff(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isStaff(r) {
			writeError(w, http.StatusForbidden, "forbidden", "Only The Keston Group can do that.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// GET /plans
func (a *API) listPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := a.store.Plans(r.Context())
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, plans)
}

type licenceUse struct {
	Plan *store.Plan `json:"plan"`
	// Seats: nil is everyone.
	Seats *int `json:"seats"`
	// Assigned: people assigned it (with seats).
	Assigned int `json:"assigned"`
}

// GET /organisations/{orgID}/plan
func (a *API) getOrganisationPlan(w http.ResponseWriter, r *http.Request) {
	ctx, org := r.Context(), organisation(r)
	plan, err := a.store.OrganisationPlanOf(ctx, org.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	grants, err := a.store.OrganisationGrants(ctx, org.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	assigned, err := a.store.LicenceAssignments(ctx, org.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	// The best active licence grant for each licence plan.
	licences := []licenceUse{}
	seen := map[string]bool{}
	for i := range grants {
		g := &grants[i]
		if !g.Active || seen[g.PlanID] {
			continue
		}
		p, err := a.store.PlanByID(ctx, g.PlanID)
		if err != nil {
			serverError(w, r, err)
			return
		}
		if p.Kind != store.PlanLicence {
			continue
		}
		seen[g.PlanID] = true
		n := 0
		for _, planID := range assigned {
			if planID == g.PlanID {
				n++
			}
		}
		licences = append(licences, licenceUse{p, g.Seats, n})
	}
	staff := isStaff(r)
	if !staff {
		grants = withoutNotes(grants)
		if plan.Grant != nil {
			c := *plan.Grant
			c.Note = ""
			plan.Grant = &c
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"plan": plan, "licences": licences, "grants": grants})
}

func withoutNotes(gs []store.PlanGrant) []store.PlanGrant {
	out := make([]store.PlanGrant, len(gs))
	for i, g := range gs {
		g.Note = ""
		out[i] = g
	}
	return out
}

// GET /organisations/{orgID}/users/{userID}/plan
func (a *API) getUserPlan(w http.ResponseWriter, r *http.Request) {
	u := a.target(w, r)
	if u == nil {
		return
	}
	ctx := r.Context()
	st, err := a.store.PlanOf(ctx, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	out := map[string]any{"state": st, "features": st.Features()}
	if st.Personal {
		grants, err := a.store.UserGrants(ctx, u.ID)
		if err != nil {
			serverError(w, r, err)
			return
		}
		out["grants"] = grants
	} else {
		assigned, err := a.store.LicenceAssignments(ctx, u.OrganisationID)
		if err != nil {
			serverError(w, r, err)
			return
		}
		out["assignedLicence"] = assigned[u.ID]
	}
	if !isStaff(r) && st.Grant != nil {
		c := *st.Grant
		c.Note = ""
		st.Grant = &c
	}
	writeJSON(w, http.StatusOK, out)
}

// PUT /organisations/{orgID}/users/{userID}/plan-licence {plan: "apps" |
// "apps_premium" | ""}
func (a *API) putUserLicence(w http.ResponseWriter, r *http.Request) {
	org := organisation(r)
	if org.IsPersonal {
		writeError(w, http.StatusConflict, "personal", "Personal accounts have a plan, not a licence.")
		return
	}
	u := a.target(w, r)
	if u == nil {
		return
	}
	var body struct {
		Plan string `json:"plan"`
	}
	if !decode(w, r, &body) {
		return
	}
	name := "none"
	if body.Plan != "" {
		p, err := a.store.PlanByID(r.Context(), body.Plan)
		if err != nil || p.Kind != store.PlanLicence || p.Retired {
			writeError(w, http.StatusBadRequest, "invalid_plan", "That isn't an app licence.")
			return
		}
		name = p.Name
	}
	if err := a.store.AssignLicence(r.Context(), u.ID, body.Plan, caller(r).ID); err != nil {
		serverError(w, r, err)
		return
	}
	a.auditPlan(r, "plan.licence.assign", "user", u.ID, u.Name, "App licence: "+name)
	w.WriteHeader(http.StatusNoContent)
}

// grantBody: a grant as support gives or changes it.
type grantBody struct {
	Plan string `json:"plan"`
	// UserID: the personal account (personal accounts only).
	UserID string `json:"userId"`
	// Seats (licences): a number, or Everyone.
	Seats    *int `json:"seats"`
	Everyone bool `json:"everyone"`
	// StartsAt: default now. EndsAt or Lifetime.
	StartsAt *time.Time `json:"startsAt"`
	EndsAt   *time.Time `json:"endsAt"`
	Lifetime bool       `json:"lifetime"`
	// Limits: custom limits (keys of the plan's limits); {} for the plan's.
	Limits *store.Limits `json:"limits"`
	// PricePence: an agreed price; DefaultPrice for the plan's.
	PricePence   *int    `json:"pricePence"`
	DefaultPrice bool    `json:"defaultPrice"`
	Note         *string `json:"note"`
}

// limitKeys: the limits a custom grant may change.
var limitKeys = []string{"videoMinutes", "videoBytes", "videoHeight", "attachmentBytes", "storageBytes"}

func checkGrantBody(w http.ResponseWriter, b *grantBody) bool {
	if b.Limits != nil {
		for k, v := range *b.Limits {
			if !slices.Contains(limitKeys, k) || v < 0 {
				writeError(w, http.StatusBadRequest, "invalid_limits", "Those limits aren't right.")
				return false
			}
		}
	}
	if b.Seats != nil && *b.Seats < 0 || b.PricePence != nil && *b.PricePence < 0 {
		writeError(w, http.StatusBadRequest, "invalid_number", "Numbers can't be below zero.")
		return false
	}
	if b.Note != nil && len([]rune(*b.Note)) > 500 {
		writeError(w, http.StatusBadRequest, "note_too_long", "Keep the note to 500 characters.")
		return false
	}
	return true
}

// POST /organisations/{orgID}/plan-grants
func (a *API) createGrant(w http.ResponseWriter, r *http.Request) {
	ctx, org := r.Context(), organisation(r)
	var b grantBody
	if !decode(w, r, &b) || !checkGrantBody(w, &b) {
		return
	}
	p, err := a.store.PlanByID(ctx, b.Plan)
	if err != nil || p.Retired {
		writeError(w, http.StatusBadRequest, "invalid_plan", "That plan doesn't exist.")
		return
	}
	g := store.PlanGrant{PlanID: p.ID, Source: store.GrantSupport, CreatedBy: &caller(r).ID}
	target := org.Name
	switch {
	case org.IsPersonal:
		if p.Kind != store.PlanPersonal {
			writeError(w, http.StatusBadRequest, "invalid_plan", "Personal accounts can only have a personal plan.")
			return
		}
		u, err := a.store.UserByID(ctx, b.UserID)
		if err != nil || u.OrganisationID != org.ID || u.Status == "deleted" {
			writeError(w, http.StatusNotFound, "not_found", "That account doesn't exist.")
			return
		}
		g.UserID, target = &u.ID, u.Name
	case p.Kind == store.PlanPersonal:
		writeError(w, http.StatusBadRequest, "invalid_plan", "Organisations can't have a personal plan.")
		return
	default:
		g.OrganisationID = &org.ID
	}
	if p.Kind == store.PlanLicence && !b.Everyone {
		if b.Seats == nil {
			writeError(w, http.StatusBadRequest, "seats_required", "Choose how many people, or everyone.")
			return
		}
		g.Seats = b.Seats
	}
	if b.StartsAt != nil {
		g.StartsAt = *b.StartsAt
	}
	if !b.Lifetime {
		if b.EndsAt == nil {
			writeError(w, http.StatusBadRequest, "end_required", "Choose when it ends, or lifetime.")
			return
		}
		start := g.StartsAt
		if start.IsZero() {
			start = time.Now()
		}
		if !b.EndsAt.After(start) {
			writeError(w, http.StatusBadRequest, "invalid_dates", "It has to end after it starts.")
			return
		}
		g.EndsAt = b.EndsAt
	}
	if b.Limits != nil {
		g.LimitsOverride = *b.Limits
	}
	if !b.DefaultPrice {
		g.PricePence = b.PricePence
	}
	if b.Note != nil {
		g.Note = strings.TrimSpace(*b.Note)
	}
	if err := a.store.CreateGrant(ctx, &g); err != nil {
		if errors.Is(err, store.ErrWrongPlanKind) {
			writeError(w, http.StatusBadRequest, "invalid_plan", "That plan doesn't fit this account.")
			return
		}
		serverError(w, r, err)
		return
	}
	a.auditPlan(r, "plan.grant", "plan", g.ID, target, grantSummary(p, &g))
	writeJSON(w, http.StatusCreated, g)
}

// grantOf: the grant in the path, if it belongs to this organisation (or a
// personal account in it).
func (a *API) grantOf(w http.ResponseWriter, r *http.Request) (*store.PlanGrant, string) {
	ctx, org := r.Context(), organisation(r)
	g, err := a.store.GrantByID(ctx, chi.URLParam(r, "grantID"))
	if err == nil {
		switch {
		case g.OrganisationID != nil && *g.OrganisationID == org.ID:
			return g, org.Name
		case g.UserID != nil:
			if u, err := a.store.UserByID(ctx, *g.UserID); err == nil && u.OrganisationID == org.ID {
				return g, u.Name
			}
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "That plan doesn't exist.")
	return nil, ""
}

// PATCH /organisations/{orgID}/plan-grants/{grantID}
func (a *API) updateGrant(w http.ResponseWriter, r *http.Request) {
	g, target := a.grantOf(w, r)
	if g == nil {
		return
	}
	var b grantBody
	if !decode(w, r, &b) || !checkGrantBody(w, &b) {
		return
	}
	var c store.GrantChange
	switch {
	case b.Lifetime:
		var none *time.Time
		c.EndsAt = &none
	case b.EndsAt != nil:
		if !b.EndsAt.After(g.StartsAt) {
			writeError(w, http.StatusBadRequest, "invalid_dates", "It has to end after it starts.")
			return
		}
		c.EndsAt = &b.EndsAt
	}
	switch {
	case b.Everyone:
		var none *int
		c.Seats = &none
	case b.Seats != nil:
		c.Seats = &b.Seats
	}
	p, err := a.store.PlanByID(r.Context(), g.PlanID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if (b.Everyone || b.Seats != nil) && p.Kind != store.PlanLicence {
		writeError(w, http.StatusBadRequest, "invalid_seats", "Only licences have seats.")
		return
	}
	c.LimitsOverride = b.Limits
	switch {
	case b.DefaultPrice:
		var none *int
		c.PricePence = &none
	case b.PricePence != nil:
		c.PricePence = &b.PricePence
	}
	if b.Note != nil {
		n := strings.TrimSpace(*b.Note)
		c.Note = &n
	}
	updated, err := a.store.UpdateGrant(r.Context(), g.ID, c)
	switch {
	case errors.Is(err, store.ErrGrantEnded):
		writeError(w, http.StatusConflict, "ended", "That plan has already ended.")
		return
	case err != nil:
		serverError(w, r, err)
		return
	}
	a.auditPlan(r, "plan.grant.change", "plan", g.ID, target, grantSummary(p, updated))
	writeJSON(w, http.StatusOK, updated)
}

// POST /organisations/{orgID}/plan-grants/{grantID}/end
func (a *API) endGrant(w http.ResponseWriter, r *http.Request) {
	g, target := a.grantOf(w, r)
	if g == nil {
		return
	}
	if g.Source == store.GrantStripe {
		writeError(w, http.StatusConflict, "paid", "This plan is paid for. Cancel the subscription instead.")
		return
	}
	ended, err := a.store.EndGrant(r.Context(), g.ID, caller(r).ID)
	switch {
	case errors.Is(err, store.ErrGrantEnded):
		writeError(w, http.StatusConflict, "ended", "That plan has already ended.")
		return
	case err != nil:
		serverError(w, r, err)
		return
	}
	p, err := a.store.PlanByID(r.Context(), ended.PlanID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	a.auditPlan(r, "plan.grant.end", "plan", g.ID, target, "Ended "+p.Name)
	writeJSON(w, http.StatusOK, ended)
}

// GET /organisations/{orgID}/user-activity: last sign-in and regularly
// active, by user ID.
func (a *API) userActivity(w http.ResponseWriter, r *http.Request) {
	act, err := a.store.ActivityInOrganisation(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"regularlyActiveDays": store.RegularlyActiveDays, "users": act})
}

// grantSummary: for the audit log (never the note).
func grantSummary(p *store.Plan, g *store.PlanGrant) string {
	s := p.Name
	if p.Kind == store.PlanLicence {
		if g.Seats == nil {
			s += ", everyone"
		} else {
			s += fmt.Sprintf(", %d people", *g.Seats)
		}
	}
	if g.EndsAt == nil {
		s += ", lifetime"
	} else {
		s += ", until " + g.EndsAt.Format("2 January 2006")
	}
	if len(g.LimitsOverride) > 0 {
		s += ", custom limits"
	}
	if g.PricePence != nil {
		s += fmt.Sprintf(", agreed price £%d.%02d", *g.PricePence/100, *g.PricePence%100)
	}
	return s
}

// auditPlan records a plan change in the organisation's log (for a personal
// account, the personal organisation's).
func (a *API) auditPlan(r *http.Request, action, targetType, id, name, summary string) {
	a.store.Audit(r.Context(), store.AuditEntry{OrganisationID: organisation(r).ID, Actor: caller(r), Action: action,
		TargetType: targetType, TargetID: id, TargetName: name, Summary: summary, IP: clientip.From(r)})
}
