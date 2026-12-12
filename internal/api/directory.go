package api

import (
	"net/http"
	"strconv"

	"github.com/thekestongroup/id/internal/profile"
)

// GET /v1/me/directory?q=&limit=&offset=: the people in your organisation,
// for apps that help colleagues find each other (Keston Social). Only in
// your own organisation: not in one you're a guest in, a personal account,
// or as a Keston support account.
func (a *API) directory(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	u := cur.user
	if u.IsSupport() {
		writeError(w, http.StatusForbidden, "forbidden", "Support accounts can't see the directory.")
		return
	}
	if s := cur.session; s != nil && s.OrganisationID != nil && *s.OrganisationID != u.OrganisationID {
		writeError(w, http.StatusForbidden, "forbidden", "Guests can't see the organisation's directory.")
		return
	}
	org, err := a.store.OrganisationByID(r.Context(), u.OrganisationID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if org.IsPersonal {
		writeError(w, http.StatusForbidden, "forbidden", "Personal accounts have no directory.")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	search := q.Get("q")
	if len(search) > 100 {
		search = search[:100]
	}
	// One more than asked for, to say whether there are more.
	list, err := a.store.Directory(r.Context(), org.ID, u.ID, search, limit+1, offset)
	if err != nil {
		serverError(w, r, err)
		return
	}
	more := len(list) > limit
	if more {
		list = list[:limit]
	}
	type person struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Email  string `json:"email"`
		Handle string `json:"handle"`
		Avatar string `json:"avatar,omitempty"`
	}
	people := make([]person, 0, len(list))
	for _, d := range list {
		people = append(people, person{ID: d.ID, Name: d.Name, Email: d.Email, Handle: d.Handle,
			Avatar: profile.PictureURL(a.cfg.Issuer, d.ID, d.PictureUpdatedAt)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"people": people, "more": more})
}
