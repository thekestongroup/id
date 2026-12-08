package api

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/thekestongroup/id/internal/store"
)

// Nicknames: what you call the people you know, only for you. Any Keston app
// can show and set them (Keston Social does), so they're the same everywhere.
//
//	GET /v1/me/nicknames               [{userId, nickname}]
//	PUT /v1/me/nicknames/{userID}      {nickname} ("": take it off)
func (a *API) nicknameRoutes(r chi.Router) {
	r.Get("/nicknames", a.nicknames)
	r.Put("/nicknames/{userID}", a.setNickname)
}

func (a *API) nicknames(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.Nicknames(r.Context(), from(r).user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) setNickname(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Nickname string `json:"nickname"`
	}
	if !decode(w, r, &body) {
		return
	}
	target := chi.URLParam(r, "userID")
	me := from(r).user.ID
	if _, err := uuid.Parse(target); err != nil || target == me {
		writeError(w, http.StatusNotFound, "not_found", "There's no one with that ID.")
		return
	}
	nick := strings.Join(strings.Fields(body.Nickname), " ")
	if utf8.RuneCountInString(nick) > 64 {
		writeFieldError(w, "nickname", "Nicknames can be up to 64 characters.")
		return
	}
	err := a.store.SetNickname(r.Context(), me, target, nick)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "There's no one with that ID.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, store.Nickname{UserID: target, Nickname: nick})
}
