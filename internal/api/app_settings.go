package api

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/thekestongroup/id/internal/principal"
	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

// ── For apps: their settings ─────────────────────────────────────────────
//
// An app declares its settings with its client ID and secret (like a
// Discord app's): PUT /v1/app/settings. Organisations set them in Keston
// Admin (Apps → the app → Settings), and the app asks for a signed-in
// person's answers with their access token: GET /v1/me/app-settings.

// AppRoutes: /v1/app, for apps' own servers, signed in with their client ID
// and secret (HTTP Basic).
func (a *API) AppRoutes() http.Handler {
	r := chi.NewRouter()
	r.Use(noStore)
	r.Put("/settings", a.declareAppSettings)
	r.Put("/launcher/{entry}", a.putLauncherEntry)
	r.Delete("/launcher/{entry}", a.deleteLauncherEntry)
	return r
}

// appClient: the app whose client ID and secret came with the request, or
// nil (401 written).
func (a *API) appClient(w http.ResponseWriter, r *http.Request) *store.Client {
	id, value, ok := r.BasicAuth()
	if ok && id != "" && value != "" {
		c, err := a.store.ClientByID(r.Context(), id)
		if err == nil && c.SecretHash != nil && c.Protocol == "oidc" && c.RetiredAt == nil {
			if good, err := secret.CheckPassword(*c.SecretHash, value); err == nil && good {
				return c
			}
		}
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="Keston ID apps"`)
	writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in with the app's client ID and secret.")
	return nil
}

// PUT /v1/app/settings {policies, choices}: what the app's settings are
// (replacing what it sent before). Settings it no longer declares are
// hidden in Keston Admin; organisations' values for them are kept, in case
// they come back.
func (a *API) declareAppSettings(w http.ResponseWriter, r *http.Request) {
	c := a.appClient(w, r)
	if c == nil {
		return
	}
	var decl store.AppSettings
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decl); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Couldn't read the settings: "+err.Error())
		return
	}
	if err := decl.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_settings", err.Error())
		return
	}
	if err := a.store.SetAppSettings(r.Context(), c.ID, &decl); err != nil {
		serverError(w, r, err)
		return
	}
	slog.Info("app settings declared", "app", c.ID, "policies", len(decl.Policies), "choices", len(decl.Choices))
	writeJSON(w, http.StatusOK, decl)
}

// GET /v1/me/app-settings: your answers for the app the access token is
// for, in the organisation you're signed in to: {policies: {key: true},
// choices: {key: value}}. Anything the organisation hasn't set is left out:
// use the app's default. Rules on IP addresses use where you signed in from.
func (a *API) myAppSettings(w http.ResponseWriter, r *http.Request) {
	clientID := principal.From(r.Context()).ClientID
	if clientID == "" {
		writeError(w, http.StatusForbidden, "forbidden", "Ask with an app's access token.")
		return
	}
	cur := from(r)
	u := cur.user
	orgID := u.OrganisationID
	ip := ""
	if s := cur.session; s != nil {
		ip = s.IP
		if s.OrganisationID != nil {
			orgID = *s.OrganisationID
		}
	}
	empty := store.ResolvedAppSettings{Policies: map[string]bool{}, Choices: map[string]string{}}
	org, err := a.store.OrganisationByID(r.Context(), orgID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	// Personal accounts have no organisation settings: the defaults.
	if org.IsPersonal {
		writeJSON(w, http.StatusOK, empty)
		return
	}
	groups, err := a.store.GroupIDsForUser(r.Context(), u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	out, err := a.store.ResolveAppSettings(r.Context(), orgID, clientID, u.ID, groups, ip)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
