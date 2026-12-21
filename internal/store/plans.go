package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// ── Plans ────────────────────────────────────────────────────────────────
//
// specs/wave-3/plans-and-billing.md. A personal account has a personal plan
// (Free, Keston Premium). An organisation has an organisation plan (Free,
// Basic, Business, Enterprise, Education) for its features, and its people
// may each have an app licence (Keston Apps, Keston Apps Premium) for apps
// and limits. Grants say who has what and why; the best active one wins.
//
// Recorded only for now: Keston ID works plans out and puts them in tokens,
// but nothing is refused because of them yet.

// Plan kinds.
const (
	PlanPersonal     = "personal"
	PlanOrganisation = "organisation"
	PlanLicence      = "licence"
)

// Grant sources.
const (
	GrantStripe    = "stripe"
	GrantPromoCode = "promo_code"
	GrantPromotion = "promotion"
	GrantSupport   = "support"
)

// Limits: the numbers apps apply. A missing key is no limit.
type Limits map[string]int64

// Plan: one of Keston's plans.
type Plan struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	Rank       int      `json:"rank"`
	Default    bool     `json:"default"`
	Features   []string `json:"features"`
	Limits     Limits   `json:"limits"`
	MonthPence *int     `json:"monthPence"`
	YearPence  *int     `json:"yearPence"`
	Retired    bool     `json:"retired"`
}

const planColumns = `id, kind, name, rank, is_default, features, limits, month_pence, year_pence, retired_at IS NOT NULL`

func scanPlan(row pgx.Row) (*Plan, error) {
	var p Plan
	var limits []byte
	if err := row.Scan(&p.ID, &p.Kind, &p.Name, &p.Rank, &p.Default, &p.Features, &limits, &p.MonthPence, &p.YearPence,
		&p.Retired); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(limits, &p.Limits); err != nil {
		return nil, err
	}
	if p.Features == nil {
		p.Features = []string{}
	}
	return &p, nil
}

// Plans: every plan, by kind and rank.
func (s *Store) Plans(ctx context.Context) ([]Plan, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+planColumns+` FROM plans ORDER BY kind, rank, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Plan
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// PlanByID: one plan (ErrNotFound if none).
func (s *Store) PlanByID(ctx context.Context, id string) (*Plan, error) {
	p, err := scanPlan(s.DB.QueryRow(ctx, `SELECT `+planColumns+` FROM plans WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

func (s *Store) defaultPlan(ctx context.Context, kind string) (*Plan, error) {
	return scanPlan(s.DB.QueryRow(ctx, `SELECT `+planColumns+` FROM plans WHERE kind = $1 AND is_default`, kind))
}

// Grant: one reason someone has a plan.
type PlanGrant struct {
	ID             string     `json:"id"`
	UserID         *string    `json:"userId"`
	OrganisationID *string    `json:"organisationId"`
	PlanID         string     `json:"planId"`
	Seats          *int       `json:"seats"`
	Source         string     `json:"source"`
	SourceID       *string    `json:"sourceId"`
	StartsAt       time.Time  `json:"startsAt"`
	EndsAt         *time.Time `json:"endsAt"`
	EndedAt        *time.Time `json:"endedAt"`
	LimitsOverride Limits     `json:"limitsOverride"`
	PricePence     *int       `json:"pricePence"`
	Note           string     `json:"note"`
	CreatedBy      *string    `json:"createdBy"`
	CreatedAt      time.Time  `json:"createdAt"`
	// Active: started, not ended.
	Active bool `json:"active"`
}

// grantColumnsOf: a grant's columns, for table alias a ("" for none).
func grantColumnsOf(a string) string {
	if a != "" {
		a += "."
	}
	return a + `id, ` + a + `user_id, ` + a + `organisation_id, ` + a + `plan_id, ` + a + `seats, ` + a + `source, ` +
		a + `source_id, ` + a + `starts_at, ` + a + `ends_at, ` + a + `ended_at, ` + a + `limits_override, ` +
		a + `price_pence, ` + a + `note, ` + a + `created_by, ` + a + `created_at, (` + a + `starts_at <= now() AND (` +
		a + `ends_at IS NULL OR ` + a + `ends_at > now()) AND ` + a + `ended_at IS NULL)`
}

var grantColumns = grantColumnsOf("")

// activeGrant: SQL for a grant that's in force now (alias g).
const activeGrant = `g.starts_at <= now() AND (g.ends_at IS NULL OR g.ends_at > now()) AND g.ended_at IS NULL`

func scanGrant(row pgx.Row) (*PlanGrant, error) {
	var g PlanGrant
	var override []byte
	if err := row.Scan(&g.ID, &g.UserID, &g.OrganisationID, &g.PlanID, &g.Seats, &g.Source, &g.SourceID, &g.StartsAt,
		&g.EndsAt, &g.EndedAt, &override, &g.PricePence, &g.Note, &g.CreatedBy, &g.CreatedAt, &g.Active); err != nil {
		return nil, err
	}
	if override != nil {
		if err := json.Unmarshal(override, &g.LimitsOverride); err != nil {
			return nil, err
		}
	}
	return &g, nil
}

func (s *Store) grants(ctx context.Context, where string, arg any) ([]PlanGrant, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+grantColumns+` FROM plan_grants WHERE `+where+`
		ORDER BY (ended_at IS NULL AND (ends_at IS NULL OR ends_at > now())) DESC, created_at DESC`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PlanGrant{}
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

// UserGrants: a person's grants, current and future first, then past.
func (s *Store) UserGrants(ctx context.Context, userID string) ([]PlanGrant, error) {
	return s.grants(ctx, `user_id = $1`, userID)
}

// OrganisationGrants: an organisation's grants (its plan and app licences).
func (s *Store) OrganisationGrants(ctx context.Context, orgID string) ([]PlanGrant, error) {
	return s.grants(ctx, `organisation_id = $1`, orgID)
}

// GrantByID: one grant (ErrNotFound if none).
func (s *Store) GrantByID(ctx context.Context, id string) (*PlanGrant, error) {
	g, err := scanGrant(s.DB.QueryRow(ctx, `SELECT `+grantColumns+` FROM plan_grants WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

// ErrWrongPlanKind: the plan isn't for that kind of account (a personal plan
// for an organisation, seats on something other than a licence).
var ErrWrongPlanKind = errors.New("plan doesn't fit")

// CreateGrant records a grant (ID, CreatedAt and Active are filled in).
func (s *Store) CreateGrant(ctx context.Context, g *PlanGrant) error {
	p, err := s.PlanByID(ctx, g.PlanID)
	if err != nil {
		return err
	}
	if (p.Kind == PlanPersonal) != (g.UserID != nil) || (g.Seats != nil && p.Kind != PlanLicence) {
		return ErrWrongPlanKind
	}
	override, err := limitsJSON(g.LimitsOverride)
	if err != nil {
		return err
	}
	if g.StartsAt.IsZero() {
		g.StartsAt = time.Now()
	}
	created, err := scanGrant(s.DB.QueryRow(ctx, `INSERT INTO plan_grants (user_id, organisation_id, plan_id, seats, source,
		source_id, starts_at, ends_at, limits_override, price_pence, note, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING `+grantColumns,
		g.UserID, g.OrganisationID, g.PlanID, g.Seats, g.Source, g.SourceID, g.StartsAt, g.EndsAt, override, g.PricePence,
		g.Note, g.CreatedBy))
	if err != nil {
		return err
	}
	*g = *created
	return nil
}

// GrantChange: what support may change on a grant (nil: leave as it is).
type GrantChange struct {
	EndsAt         **time.Time
	Seats          **int
	LimitsOverride *Limits // empty map: back to the plan's own limits
	PricePence     **int
	Note           *string
}

// UpdateGrant changes a grant that hasn't ended.
func (s *Store) UpdateGrant(ctx context.Context, id string, c GrantChange) (*PlanGrant, error) {
	g, err := s.GrantByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if g.EndedAt != nil {
		return nil, ErrGrantEnded
	}
	if c.EndsAt != nil {
		g.EndsAt = *c.EndsAt
	}
	if c.Seats != nil {
		g.Seats = *c.Seats
	}
	if c.LimitsOverride != nil {
		g.LimitsOverride = *c.LimitsOverride
	}
	if c.PricePence != nil {
		g.PricePence = *c.PricePence
	}
	if c.Note != nil {
		g.Note = *c.Note
	}
	override, err := limitsJSON(g.LimitsOverride)
	if err != nil {
		return nil, err
	}
	return scanGrant(s.DB.QueryRow(ctx, `UPDATE plan_grants SET ends_at = $2, seats = $3, limits_override = $4,
		price_pence = $5, note = $6 WHERE id = $1 AND ended_at IS NULL RETURNING `+grantColumns,
		id, g.EndsAt, g.Seats, override, g.PricePence, g.Note))
}

// ErrGrantEnded: the grant has already ended.
var ErrGrantEnded = errors.New("grant has ended")

// EndGrant ends a grant now (or does nothing if it already has).
func (s *Store) EndGrant(ctx context.Context, id, by string) (*PlanGrant, error) {
	g, err := scanGrant(s.DB.QueryRow(ctx, `UPDATE plan_grants SET ended_at = now(), ended_by = $2
		WHERE id = $1 AND ended_at IS NULL RETURNING `+grantColumns, id, nullable(by)))
	if errors.Is(err, pgx.ErrNoRows) {
		if g, err := s.GrantByID(ctx, id); err == nil {
			return g, ErrGrantEnded
		}
		return nil, ErrNotFound
	}
	return g, err
}

func limitsJSON(l Limits) ([]byte, error) {
	if len(l) == 0 {
		return nil, nil
	}
	for k, v := range l {
		if v < 0 {
			return nil, fmt.Errorf("limit %s below zero", k)
		}
	}
	return json.Marshal(l)
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ── What someone has ─────────────────────────────────────────────────────

// PlanState: what applies to one person.
type PlanState struct {
	// Personal: a personal account (else in an organisation).
	Personal bool `json:"personal"`
	// Plan: a personal account's plan, or the person's app licence in an
	// organisation (nil: none, identity only).
	Plan *Plan `json:"plan"`
	// Grant: the grant giving Plan (nil: the default plan, or none).
	Grant *PlanGrant `json:"grant"`
	// Limits: Plan's limits with any custom ones on top (personal Free's
	// for someone with no licence).
	Limits Limits `json:"limits"`
	// Custom: limit keys support changed for this grant.
	Custom []string `json:"custom"`
	// Organisation: the organisation's plan (nil for personal accounts).
	Organisation *OrganisationPlan `json:"organisation"`
}

// OrganisationPlan: an organisation's plan and the grant giving it.
type OrganisationPlan struct {
	Plan  *Plan      `json:"plan"`
	Grant *PlanGrant `json:"grant"`
}

// Features: what the organisation's plan switches on (none for personal
// accounts).
func (p *PlanState) Features() []string {
	if p.Organisation == nil {
		return []string{}
	}
	return p.Organisation.Plan.Features
}

// bestGrant: the highest-ranked active grant matching where (alias g, plans
// p), or nil.
func (s *Store) bestGrant(ctx context.Context, where string, args ...any) (*PlanGrant, error) {
	g, err := scanGrant(s.DB.QueryRow(ctx, `SELECT `+grantColumnsOf("g")+` FROM plan_grants g
		JOIN plans p ON p.id = g.plan_id WHERE `+activeGrant+` AND p.retired_at IS NULL AND `+where+`
		ORDER BY p.rank DESC, g.ends_at DESC NULLS FIRST, g.created_at LIMIT 1`, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return g, err
}

// OrganisationPlanOf: an organisation's plan now.
func (s *Store) OrganisationPlanOf(ctx context.Context, orgID string) (*OrganisationPlan, error) {
	g, err := s.bestGrant(ctx, `g.organisation_id = $1 AND p.kind = 'organisation'`, orgID)
	if err != nil {
		return nil, err
	}
	var p *Plan
	if g != nil {
		p, err = s.PlanByID(ctx, g.PlanID)
	} else {
		p, err = s.defaultPlan(ctx, PlanOrganisation)
	}
	if err != nil {
		return nil, err
	}
	return &OrganisationPlan{Plan: p, Grant: g}, nil
}

// PlanOf: what applies to a person now.
func (s *Store) PlanOf(ctx context.Context, u *User) (*PlanState, error) {
	var personal bool
	if err := s.DB.QueryRow(ctx, `SELECT is_personal FROM organisations WHERE id = $1`, u.OrganisationID).
		Scan(&personal); err != nil {
		return nil, err
	}
	st := &PlanState{Personal: personal, Custom: []string{}}
	var err error
	if personal {
		st.Grant, err = s.bestGrant(ctx, `g.user_id = $1 AND p.kind = 'personal'`, u.ID)
	} else {
		if st.Organisation, err = s.OrganisationPlanOf(ctx, u.OrganisationID); err != nil {
			return nil, err
		}
		st.Grant, err = s.licenceGrant(ctx, u)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case st.Grant != nil:
		st.Plan, err = s.PlanByID(ctx, st.Grant.PlanID)
	case personal:
		st.Plan, err = s.defaultPlan(ctx, PlanPersonal)
	}
	if err != nil {
		return nil, err
	}
	base := st.Plan
	if base == nil {
		// No licence: the free limits, for whatever an organisation lets
		// them use without one.
		if base, err = s.defaultPlan(ctx, PlanPersonal); err != nil {
			return nil, err
		}
	}
	st.Limits = maps.Clone(base.Limits)
	if st.Limits == nil {
		st.Limits = Limits{}
	}
	if st.Grant != nil {
		for k, v := range st.Grant.LimitsOverride {
			st.Limits[k] = v
			st.Custom = append(st.Custom, k)
		}
		slices.Sort(st.Custom)
	}
	return st, nil
}

// licenceGrant: the licence grant covering someone in an organisation, or
// nil. A grant without seats covers everyone; with seats, the people
// assigned that licence, in order of assignment, up to the seats.
func (s *Store) licenceGrant(ctx context.Context, u *User) (*PlanGrant, error) {
	return s.bestGrant(ctx, `g.organisation_id = $1 AND p.kind = 'licence' AND (g.seats IS NULL OR $2 IN (
		SELECT a.user_id FROM plan_assignments a JOIN users au ON au.id = a.user_id
		WHERE a.plan_id = g.plan_id AND au.organisation_id = g.organisation_id AND au.status <> 'deleted'
		ORDER BY a.assigned_at, a.user_id LIMIT g.seats))`, u.OrganisationID, u.ID)
}

// AssignLicence gives someone an app licence (planID "" takes it away).
func (s *Store) AssignLicence(ctx context.Context, userID, planID, by string) error {
	if planID == "" {
		_, err := s.DB.Exec(ctx, `DELETE FROM plan_assignments WHERE user_id = $1`, userID)
		return err
	}
	p, err := s.PlanByID(ctx, planID)
	if err != nil {
		return err
	}
	if p.Kind != PlanLicence {
		return ErrWrongPlanKind
	}
	_, err = s.DB.Exec(ctx, `INSERT INTO plan_assignments (user_id, plan_id, assigned_by) VALUES ($1, $2, $3)
		ON CONFLICT (user_id) DO UPDATE SET plan_id = EXCLUDED.plan_id, assigned_at = now(), assigned_by = EXCLUDED.assigned_by
		WHERE plan_assignments.plan_id <> EXCLUDED.plan_id`, userID, planID, nullable(by))
	return err
}

// LicenceAssignments: who in an organisation is assigned which app licence.
func (s *Store) LicenceAssignments(ctx context.Context, orgID string) (map[string]string, error) {
	rows, err := s.DB.Query(ctx, `SELECT a.user_id, a.plan_id FROM plan_assignments a JOIN users u ON u.id = a.user_id
		WHERE u.organisation_id = $1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, plan string
		if err := rows.Scan(&id, &plan); err != nil {
			return nil, err
		}
		out[id] = plan
	}
	return out, rows.Err()
}

// ── Activity ─────────────────────────────────────────────────────────────

// RegularlyActiveDays: signed in on at least this many different days in
// the last 30 is "regularly active".
const RegularlyActiveDays = 8

// Activity: how much someone has been signing in.
type Activity struct {
	// LastSignInAt and LastSignInApp: their last successful sign-in, and the
	// app it was to ("" for Keston ID itself).
	LastSignInAt  *time.Time `json:"lastSignInAt"`
	LastSignInApp string     `json:"lastSignInApp"`
	// ActiveDays: different days with a sign-in in the last 30.
	ActiveDays      int  `json:"activeDays"`
	RegularlyActive bool `json:"regularlyActive"`
}

// ActivityInOrganisation: Activity for everyone in an organisation who has
// signed in (in the log's lifetime), by user ID.
func (s *Store) ActivityInOrganisation(ctx context.Context, orgID string) (map[string]Activity, error) {
	rows, err := s.DB.Query(ctx, `SELECT u.id, last.created_at, coalesce(c.name, ''),
		(SELECT count(DISTINCT date_trunc('day', l.created_at)) FROM sign_in_log l
		 WHERE l.user_id = u.id AND l.success AND l.created_at > now() - interval '30 days')
		FROM users u
		JOIN LATERAL (SELECT l.created_at, l.client_id FROM sign_in_log l WHERE l.user_id = u.id AND l.success
			ORDER BY l.created_at DESC LIMIT 1) last ON true
		LEFT JOIN clients c ON c.id = last.client_id
		WHERE u.organisation_id = $1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Activity{}
	for rows.Next() {
		var id string
		var a Activity
		var at time.Time
		if err := rows.Scan(&id, &at, &a.LastSignInApp, &a.ActiveDays); err != nil {
			return nil, err
		}
		a.LastSignInAt = &at
		a.RegularlyActive = a.ActiveDays >= RegularlyActiveDays
		out[id] = a
	}
	return out, rows.Err()
}
