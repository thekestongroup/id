package adminapi

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/thekestongroup/id/internal/store"
)

func (a *API) listConditionalAccessPolicies(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ConditionalAccessPolicies(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if list == nil {
		list = []store.ConditionalAccessPolicy{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) conditionalAccessOptions(w http.ResponseWriter, r *http.Request) {
	a.mfaRuleOptions(w, r)
}

func (a *API) saveConditionalAccessPolicy(w http.ResponseWriter, r *http.Request) {
	var body store.ConditionalAccessPolicy
	if !decode(w, r, &body) {
		return
	}
	body.ID = chi.URLParam(r, "policyID")
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 100 {
		writeFieldError(w, "name", "Give the policy a name")
		return
	}
	switch body.Action {
	case store.CAAllow, store.CARequireMFA, store.CARequirePasskey, store.CABlock:
	default:
		writeFieldError(w, "action", "Choose allow, require_mfa, require_passkey, or block")
		return
	}
	if body.MaxSessionMinutes != nil && (*body.MaxSessionMinutes < 1 || *body.MaxSessionMinutes > 43200) {
		writeFieldError(w, "maxSessionMinutes", "Enter between 1 and 43,200 minutes (30 days)")
		return
	}
	ctx := r.Context()
	org := organisation(r)
	for _, list := range []*[]string{&body.Users, &body.Groups, &body.Apps, &body.IPRanges, &body.ExcludeIPRanges} {
		if *list == nil {
			*list = []string{}
		}
	}
	if !a.checkRuleConditions(w, r, body.Users, body.Groups, body.IPRanges) {
		return
	}
	for i, v := range body.ExcludeIPRanges {
		p, ok := parseRange(v)
		if !ok {
			writeFieldError(w, "excludeIpRanges", "“"+v+"” isn't an IP address or range, like 203.0.113.7 or 10.0.0.0/8")
			return
		}
		body.ExcludeIPRanges[i] = p.String()
	}
	if len(body.Apps) > 0 {
		apps, err := a.store.ClientsFor(ctx, org.ID)
		if err != nil {
			serverError(w, r, err)
			return
		}
		for _, id := range body.Apps {
			if !slices.ContainsFunc(apps, func(c store.Client) bool { return c.ID == id }) {
				writeFieldError(w, "apps", "Choose from your apps")
				return
			}
		}
	}
	isNew := body.ID == ""
	saved, err := a.store.SaveConditionalAccessPolicy(ctx, org.ID, body)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "That policy doesn't exist.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	verb := "Policy changed: "
	if isNew {
		verb = "Policy added: "
	}
	slog.Info("conditional access policy saved", "organisation", org.ID, "policy", saved.ID, "by", caller(r).ID)
	a.audit(r, store.ActionConditionalAccess, aboutOrg(org), verb+saved.Name)
	status := http.StatusOK
	if isNew {
		status = http.StatusCreated
	}
	writeJSON(w, status, saved)
}

func (a *API) deleteConditionalAccessPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "policyID")
	org := organisation(r)
	list, _ := a.store.ConditionalAccessPolicies(r.Context(), org.ID)
	err := a.store.DeleteConditionalAccessPolicy(r.Context(), org.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "That policy doesn't exist.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	for _, p := range list {
		if p.ID == id {
			a.audit(r, store.ActionConditionalAccess, aboutOrg(org), "Policy deleted: "+p.Name)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) orderConditionalAccessPolicies(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if !decode(w, r, &body) {
		return
	}
	org := organisation(r)
	list, err := a.store.ConditionalAccessPolicies(r.Context(), org.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if len(body.IDs) != len(list) {
		writeError(w, http.StatusBadRequest, "bad_request", "Include every policy, once.")
		return
	}
	if err := a.store.OrderConditionalAccessPolicies(r.Context(), org.ID, body.IDs); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "bad_request", "Include every policy, once.")
		return
	} else if err != nil {
		serverError(w, r, err)
		return
	}
	a.audit(r, store.ActionConditionalAccess, aboutOrg(org), "Policies reordered")
	a.listConditionalAccessPolicies(w, r)
}
