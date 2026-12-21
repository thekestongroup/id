//go:build e2e

package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

type planReply struct {
	State struct {
		Personal bool             `json:"personal"`
		Plan     *store.Plan      `json:"plan"`
		Grant    *store.PlanGrant `json:"grant"`
		Limits   store.Limits     `json:"limits"`
		Custom   []string         `json:"custom"`
	} `json:"state"`
	Features        []string          `json:"features"`
	Grants          []store.PlanGrant `json:"grants"`
	AssignedLicence string            `json:"assignedLicence"`
}

// Personal accounts: Free by default; Keston staff give, change and end
// plans (custom limits too); nobody else can.
func TestPersonalPlans(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, staff := e.platformAdmin()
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
	plan := func() planReply {
		t.Helper()
		code, raw := e.doIn(personal, staff, http.MethodGet, "/users/"+jo.ID+"/plan", nil)
		if code != http.StatusOK {
			t.Fatalf("plan: %d %s", code, raw)
		}
		return decodeInto[planReply](t, raw)
	}

	p := plan()
	if !p.State.Personal || p.State.Plan == nil || p.State.Plan.ID != "personal_free" || p.State.Grant != nil {
		t.Fatalf("want Free: %+v", p.State)
	}
	if p.State.Limits["videoMinutes"] != 10 {
		t.Errorf("free video minutes: %v", p.State.Limits)
	}

	// Somebody who isn't staff can't give one.
	plain := e.user("plain"+secret.Hash(secret.Token())[:5], "member")
	if code, _ := e.doIn(personal, plain, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "personal_premium", "userId": jo.ID, "lifetime": true}); code != http.StatusNotFound {
		t.Errorf("not staff gave a plan: %d", code)
	}
	// An organisation plan can't go on a personal account.
	if code, _ := e.doIn(personal, staff, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "org_business", "userId": jo.ID, "lifetime": true}); code != http.StatusBadRequest {
		t.Errorf("organisation plan on a person: %d", code)
	}
	// An end date or lifetime is needed.
	if code, _ := e.doIn(personal, staff, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "personal_premium", "userId": jo.ID}); code != http.StatusBadRequest {
		t.Errorf("no end: %d", code)
	}

	// Lifetime Premium with three-hour videos.
	code, raw := e.doIn(personal, staff, http.MethodPost, "/plan-grants", map[string]any{"plan": "personal_premium",
		"userId": jo.ID, "lifetime": true, "limits": map[string]int64{"videoMinutes": 180}, "note": "Early adopter"})
	if code != http.StatusCreated {
		t.Fatalf("give premium: %d %s", code, raw)
	}
	g := decodeInto[store.PlanGrant](t, raw)
	p = plan()
	if p.State.Plan.ID != "personal_premium" || p.State.Grant == nil || p.State.Grant.ID != g.ID {
		t.Fatalf("want Premium: %+v", p.State)
	}
	if p.State.Limits["videoMinutes"] != 180 || p.State.Limits["videoBytes"] != 4<<30 ||
		len(p.State.Custom) != 1 || p.State.Custom[0] != "videoMinutes" {
		t.Errorf("limits: %v custom %v", p.State.Limits, p.State.Custom)
	}
	if len(p.Grants) != 1 || p.Grants[0].Note != "Early adopter" {
		t.Errorf("grants: %+v", p.Grants)
	}

	// Change it: back to the plan's own limits, ending next year.
	next := time.Now().AddDate(1, 0, 0).UTC().Truncate(time.Second)
	if code, raw := e.doIn(personal, staff, http.MethodPatch, "/plan-grants/"+g.ID,
		map[string]any{"limits": map[string]int64{}, "endsAt": next}); code != http.StatusOK {
		t.Fatalf("change: %d %s", code, raw)
	}
	p = plan()
	if p.State.Limits["videoMinutes"] != 60 || len(p.State.Custom) != 0 || p.State.Grant.EndsAt == nil ||
		!p.State.Grant.EndsAt.Equal(next) {
		t.Errorf("after change: %+v", p.State)
	}

	// End it: back to Free; ending again is refused.
	if code, raw := e.doIn(personal, staff, http.MethodPost, "/plan-grants/"+g.ID+"/end", nil); code != http.StatusOK {
		t.Fatalf("end: %d %s", code, raw)
	}
	if p = plan(); p.State.Plan.ID != "personal_free" {
		t.Errorf("after end: %+v", p.State.Plan)
	}
	if code, _ := e.doIn(personal, staff, http.MethodPost, "/plan-grants/"+g.ID+"/end", nil); code != http.StatusConflict {
		t.Errorf("end twice: %d", code)
	}

	// A plan that starts later doesn't count yet.
	soon := time.Now().Add(48 * time.Hour)
	if code, _ := e.doIn(personal, staff, http.MethodPost, "/plan-grants", map[string]any{"plan": "personal_premium",
		"userId": jo.ID, "startsAt": soon, "lifetime": true}); code != http.StatusCreated {
		t.Fatalf("future grant: %d", code)
	}
	if p = plan(); p.State.Plan.ID != "personal_free" {
		t.Errorf("future grant counted: %+v", p.State.Plan)
	}

	// Activity: listed for staff.
	if code, raw := e.doIn(personal, staff, http.MethodGet, "/user-activity", nil); code != http.StatusOK ||
		!strings.Contains(string(raw), `"regularlyActiveDays":8`) {
		t.Errorf("activity: %d %s", code, raw)
	}
}

// Organisations: Free by default; Keston staff give plans and app licences;
// its admins see them (without support's notes) and assign licences, but
// can't give themselves plans. Seats go to people in order of assignment.
func TestOrganisationPlans(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, staff := e.platformAdmin()
	admin := e.admin()
	ann := e.user("ann", "member")
	bob := e.user("bob", "member")

	get := func(as *store.User) map[string]any {
		t.Helper()
		code, raw := e.do(as, http.MethodGet, "/plan", nil)
		if code != http.StatusOK {
			t.Fatalf("plan: %d %s", code, raw)
		}
		return decodeInto[map[string]any](t, raw)
	}
	planID := func(m map[string]any) string {
		return m["plan"].(map[string]any)["plan"].(map[string]any)["id"].(string)
	}
	if id := planID(get(admin)); id != "org_free" {
		t.Fatalf("default: %s", id)
	}

	// Its own admin can't give it a plan.
	if code, _ := e.do(admin, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "org_enterprise", "lifetime": true}); code != http.StatusForbidden {
		t.Errorf("admin gave a plan: %d", code)
	}
	// Staff: Business until next year, with a note.
	until := time.Now().AddDate(1, 0, 0)
	if code, raw := e.do(staff, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "org_business", "endsAt": until, "note": "Trial for a charity"}); code != http.StatusCreated {
		t.Fatalf("give business: %d %s", code, raw)
	}
	if id := planID(get(admin)); id != "org_business" {
		t.Errorf("want business: %s", id)
	}
	if strings.Contains(string(mustJSON(t, get(admin))), "Trial for a charity") {
		t.Error("the organisation's admin sees support's note")
	}
	if !strings.Contains(string(mustJSON(t, get(staff))), "Trial for a charity") {
		t.Error("staff don't see their note")
	}

	// A personal plan can't go on an organisation; a licence needs seats or
	// everyone.
	if code, _ := e.do(staff, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "personal_premium", "lifetime": true}); code != http.StatusBadRequest {
		t.Errorf("personal plan on an organisation: %d", code)
	}
	if code, _ := e.do(staff, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "apps_premium", "lifetime": true}); code != http.StatusBadRequest {
		t.Errorf("licence without seats: %d", code)
	}

	// One seat of Keston Apps Premium: Ann is assigned first, so it's hers.
	if code, raw := e.do(staff, http.MethodPost, "/plan-grants",
		map[string]any{"plan": "apps_premium", "seats": 1, "lifetime": true}); code != http.StatusCreated {
		t.Fatalf("give licences: %d %s", code, raw)
	}
	for _, u := range []*store.User{ann, bob} {
		if code, raw := e.do(admin, http.MethodPut, "/users/"+u.ID+"/plan-licence",
			map[string]any{"plan": "apps_premium"}); code != http.StatusNoContent {
			t.Fatalf("assign %s: %d %s", u.Name, code, raw)
		}
		time.Sleep(5 * time.Millisecond)
	}
	userPlan := func(u *store.User) planReply {
		t.Helper()
		code, raw := e.do(admin, http.MethodGet, "/users/"+u.ID+"/plan", nil)
		if code != http.StatusOK {
			t.Fatalf("user plan: %d %s", code, raw)
		}
		return decodeInto[planReply](t, raw)
	}
	a, b := userPlan(ann), userPlan(bob)
	if a.State.Personal || a.State.Plan == nil || a.State.Plan.ID != "apps_premium" {
		t.Errorf("Ann: %+v", a.State)
	}
	if b.State.Plan != nil || b.AssignedLicence != "apps_premium" {
		t.Errorf("Bob should be waiting for a seat: %+v %q", b.State, b.AssignedLicence)
	}
	if len(a.Features) == 0 || !contains(a.Features, "conditional_access") {
		t.Errorf("Business features: %v", a.Features)
	}
	// Ann's licence taken away: Bob gets the seat.
	if code, _ := e.do(admin, http.MethodPut, "/users/"+ann.ID+"/plan-licence", map[string]any{"plan": ""}); code != http.StatusNoContent {
		t.Fatalf("unassign: %d", code)
	}
	if b = userPlan(bob); b.State.Plan == nil || b.State.Plan.ID != "apps_premium" {
		t.Errorf("Bob should have the seat now: %+v", b.State)
	}
	// Only licences can be assigned.
	if code, _ := e.do(admin, http.MethodPut, "/users/"+ann.ID+"/plan-licence",
		map[string]any{"plan": "org_enterprise"}); code != http.StatusBadRequest {
		t.Errorf("assigned an organisation plan: %d", code)
	}
	// Someone without permissions sees nothing.
	if code, _ := e.do(ann, http.MethodGet, "/plan", nil); code == http.StatusOK {
		t.Errorf("member sees the plan")
	}

	// Audit: recorded, never with the note.
	var n int
	if err := e.st.DB.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE organisation_id = $1 AND action LIKE 'plan.%'
		AND summary NOT LIKE '%charity%'`, e.org.ID).Scan(&n); err != nil || n < 4 {
		t.Errorf("audit entries: %d %v", n, err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
