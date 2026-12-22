package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/thekestongroup/id/internal/store"
)

// ── For apps: their entries in the launcher ──────────────────────────────
//
// One of Keston's own apps can give things inside it their own place in the
// launcher, such as an app someone has made in Keston Builder. Its server says
// what they are and who has them. They're only ever on the app's own site, and
// people who can't use the app don't see them.

var launcherEntryID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// maxLauncherPeople is the most people one entry can be for.
const maxLauncherPeople = 20_000

// launcherClient: the app asking and the entry it means, or nil (answered).
func (a *API) launcherClient(w http.ResponseWriter, r *http.Request) (*store.Client, string) {
	c := a.appClient(w, r)
	if c == nil {
		return nil, ""
	}
	if c.Verification != "owned" {
		writeError(w, http.StatusForbidden, "forbidden", "Only Keston's own apps can add to the launcher.")
		return nil, ""
	}
	id := chi.URLParam(r, "entry")
	if !launcherEntryID.MatchString(id) {
		writeError(w, http.StatusBadRequest, "bad_request", "The ID can have letters, numbers and hyphens, up to 64.")
		return nil, ""
	}
	return c, id
}

// PUT /v1/app/launcher/{entry} {label, href, logoUrl, people}: adds one, or
// replaces it. people are user IDs: everyone who has it.
func (a *API) putLauncherEntry(w http.ResponseWriter, r *http.Request) {
	c, id := a.launcherClient(w, r)
	if c == nil {
		return
	}
	var in struct {
		store.LauncherEntry
		People []string `json:"people"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Couldn't read that: "+err.Error())
		return
	}
	in.ClientID, in.ID, in.Label = c.ID, id, strings.TrimSpace(in.Label)
	home := appHome(c)
	problem := ""
	switch {
	case in.Label == "" || utf8.RuneCountInString(in.Label) > 100:
		problem = "label is needed, up to 100 characters."
	case !onSite(home, in.Href) || !onSite(home, in.LogoURL):
		problem = "href and logoUrl must be on the app's own site."
	case len(in.People) > maxLauncherPeople:
		problem = "That's too many people."
	}
	for _, p := range in.People {
		if !store.IsUUID(p) {
			problem = "people must be user IDs."
		}
	}
	if problem != "" {
		writeError(w, http.StatusBadRequest, "invalid_entry", problem)
		return
	}
	if err := a.store.SetLauncherEntry(r.Context(), &in.LauncherEntry, in.People); err != nil {
		serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// DELETE /v1/app/launcher/{entry}: takes it out for everyone.
func (a *API) deleteLauncherEntry(w http.ResponseWriter, r *http.Request) {
	c, id := a.launcherClient(w, r)
	if c == nil {
		return
	}
	if err := a.store.DeleteLauncherEntry(r.Context(), c.ID, id); err != nil {
		serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// onSite: a page of the site at home. The slash after it matters: without it,
// https://app.keston.co.evil.example would do.
func onSite(home, href string) bool {
	return home != "" && len(href) <= 500 && strings.HasPrefix(href, home+"/")
}
