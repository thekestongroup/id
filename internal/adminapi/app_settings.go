package adminapi

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/thekestongroup/id/internal/store"
)

// App settings (store/app_settings.go): Apps → an app → Settings. Each app
// declares its own policies and choices; the organisation sets them here.
// Each needs "Manage apps", like the rest of Apps.

func (a *API) appSettingsRoutes(r chi.Router) {
	r.Get("/", a.getAppSettings)
	r.Put("/policies/{key}", a.putAppPolicyMode)
	r.Post("/policies/{key}/rules", a.saveAppSettingRule)
	r.Put("/policies/{key}/rules/order", a.orderAppSettingRules)
	r.Put("/policies/{key}/rules/{ruleID}", a.saveAppSettingRule)
	r.Delete("/policies/{key}/rules/{ruleID}", a.deleteAppSettingRule)
	r.Put("/choices/{key}", a.putAppChoice)
}

type appPolicyJSON struct {
	// "" when the organisation hasn't chosen (the app's default applies).
	Mode         string                 `json:"mode"`
	EveryoneElse bool                   `json:"everyoneElse"`
	Rules        []store.AppSettingRule `json:"rules"`
}

// GET …/apps/{clientID}/settings: what the app declares (null if it hasn't
// sent anything yet) and how the organisation has set it.
func (a *API) getAppSettings(w http.ResponseWriter, r *http.Request) {
	c := a.appFor(w, r)
	if c == nil {
		return
	}
	ctx := r.Context()
	org := organisation(r)
	decl, at, err := a.store.AppSettingsFor(ctx, c.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	modes, err := a.store.AppPolicyModes(ctx, org.ID, c.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	rules, err := a.store.AppSettingRules(ctx, org.ID, c.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	values, err := a.store.AppSettingValues(ctx, org.ID, c.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	policies := map[string]appPolicyJSON{}
	if decl != nil {
		for _, p := range decl.Policies {
			m := modes[p.Key]
			list := rules[p.Key]
			if list == nil {
				list = []store.AppSettingRule{}
			}
			policies[p.Key] = appPolicyJSON{Mode: m.Mode, EveryoneElse: m.EveryoneElse, Rules: list}
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Declared  *store.AppSettings       `json:"declared"`
		UpdatedAt *time.Time               `json:"updatedAt"`
		Policies  map[string]appPolicyJSON `json:"policies"`
		Choices   map[string]string        `json:"choices"`
	}{decl, at, policies, values})
}

// declaredPolicy: the app and the policy in the URL, or nil (404 written).
func (a *API) declaredPolicy(w http.ResponseWriter, r *http.Request) (*store.Client, *store.AppPolicyDecl) {
	c := a.appFor(w, r)
	if c == nil {
		return nil, nil
	}
	decl, _, err := a.store.AppSettingsFor(r.Context(), c.ID)
	if err != nil {
		serverError(w, r, err)
		return nil, nil
	}
	var p *store.AppPolicyDecl
	if decl != nil {
		p = decl.Policy(chi.URLParam(r, "key"))
	}
	if p == nil {
		writeError(w, http.StatusNotFound, "not_found", "That setting doesn't exist.")
		return nil, nil
	}
	return c, p
}

// title: the English title, for the audit log.
func title(t store.LocalText) string {
	for _, lang := range []string{"en-GB", "en", "en-US"} {
		if v := t[lang]; v != "" {
			return v
		}
	}
	for _, v := range t {
		return v
	}
	return ""
}

// PUT …/apps/{clientID}/settings/policies/{key} {mode, everyoneElse}:
// nobody, everyone, or custom (the rules, then everyoneElse).
func (a *API) putAppPolicyMode(w http.ResponseWriter, r *http.Request) {
	var body store.AppPolicyMode
	if !decode(w, r, &body) {
		return
	}
	c, p := a.declaredPolicy(w, r)
	if c == nil {
		return
	}
	switch body.Mode {
	case store.PolicyNobody, store.PolicyEveryone, store.PolicyCustom:
	default:
		writeFieldError(w, "mode", "Choose nobody, everyone or custom")
		return
	}
	org := organisation(r)
	if err := a.store.SetAppPolicyMode(r.Context(), org.ID, c.ID, p.Key, body); err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("app policy set", "organisation", org.ID, "app", c.ID, "policy", p.Key, "mode", body.Mode, "by", caller(r).ID)
	a.audit(r, store.ActionAppSettings, aboutApp(c), title(p.Title)+": "+body.Mode)
	writeJSON(w, http.StatusOK, body)
}

// POST …/policies/{key}/rules, PUT …/policies/{key}/rules/{id}
// {name, enabled, allow, users, groups, ipRanges}: a new rule (last) or a
// change to one. Users and groups must be the organisation's.
func (a *API) saveAppSettingRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		store.AppSettingRule
		Enabled *bool `json:"enabled"` // turned on unless it says otherwise
	}
	if !decode(w, r, &in) {
		return
	}
	c, p := a.declaredPolicy(w, r)
	if c == nil {
		return
	}
	body := in.AppSettingRule
	body.Enabled = in.Enabled == nil || *in.Enabled
	body.ID = chi.URLParam(r, "ruleID")
	body.PolicyKey = p.Key
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 100 {
		writeFieldError(w, "name", "Give the rule a name")
		return
	}
	for _, list := range []*[]string{&body.Users, &body.Groups, &body.IPRanges} {
		if *list == nil {
			*list = []string{}
		}
	}
	if !a.checkRuleConditions(w, r, body.Users, body.Groups, body.IPRanges) {
		return
	}
	org := organisation(r)
	isNew := body.ID == ""
	saved, err := a.store.SaveAppSettingRule(r.Context(), org.ID, c.ID, body)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "That rule doesn't exist.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	verb := ": rule changed: "
	if isNew {
		verb = ": rule added: "
	}
	slog.Info("app setting rule saved", "organisation", org.ID, "app", c.ID, "policy", p.Key, "rule", saved.ID, "by", caller(r).ID)
	a.audit(r, store.ActionAppSettings, aboutApp(c), title(p.Title)+verb+saved.Name)
	status := http.StatusOK
	if isNew {
		status = http.StatusCreated
	}
	writeJSON(w, status, saved)
}

// DELETE …/policies/{key}/rules/{id}
func (a *API) deleteAppSettingRule(w http.ResponseWriter, r *http.Request) {
	c, p := a.declaredPolicy(w, r)
	if c == nil {
		return
	}
	org := organisation(r)
	gone, err := a.store.DeleteAppSettingRule(r.Context(), org.ID, c.ID, p.Key, chi.URLParam(r, "ruleID"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "That rule doesn't exist.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	a.audit(r, store.ActionAppSettings, aboutApp(c), title(p.Title)+": rule deleted: "+gone.Name)
	w.WriteHeader(http.StatusNoContent)
}

// PUT …/policies/{key}/rules/order {ids}: every rule of the policy, in the
// order they're tried. Answers with the rules.
func (a *API) orderAppSettingRules(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if !decode(w, r, &body) {
		return
	}
	c, p := a.declaredPolicy(w, r)
	if c == nil {
		return
	}
	org := organisation(r)
	ids := slices.Clone(body.IDs)
	slices.Sort(ids)
	if len(slices.Compact(ids)) != len(body.IDs) {
		writeError(w, http.StatusBadRequest, "bad_request", "Include every rule, once.")
		return
	}
	if err := a.store.OrderAppSettingRules(r.Context(), org.ID, c.ID, p.Key, body.IDs); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "bad_request", "Include every rule, once.")
		return
	} else if err != nil {
		serverError(w, r, err)
		return
	}
	a.audit(r, store.ActionAppSettings, aboutApp(c), title(p.Title)+": rules reordered")
	rules, err := a.store.AppSettingRules(r.Context(), org.ID, c.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	list := rules[p.Key]
	if list == nil {
		list = []store.AppSettingRule{}
	}
	writeJSON(w, http.StatusOK, list)
}

// PUT …/apps/{clientID}/settings/choices/{key} {value}: one of its options.
func (a *API) putAppChoice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Value string `json:"value"`
	}
	if !decode(w, r, &body) {
		return
	}
	c := a.appFor(w, r)
	if c == nil {
		return
	}
	decl, _, err := a.store.AppSettingsFor(r.Context(), c.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	var choice *store.AppChoiceDecl
	if decl != nil {
		choice = decl.Choice(chi.URLParam(r, "key"))
	}
	if choice == nil {
		writeError(w, http.StatusNotFound, "not_found", "That setting doesn't exist.")
		return
	}
	i := slices.IndexFunc(choice.Options, func(o store.AppChoiceOption) bool { return o.Value == body.Value })
	if i < 0 {
		writeFieldError(w, "value", "Choose one of the options")
		return
	}
	org := organisation(r)
	if err := a.store.SetAppSettingValue(r.Context(), org.ID, c.ID, choice.Key, body.Value); err != nil {
		serverError(w, r, err)
		return
	}
	a.audit(r, store.ActionAppSettings, aboutApp(c), title(choice.Title)+": "+title(choice.Options[i].Label))
	writeJSON(w, http.StatusOK, body)
}
