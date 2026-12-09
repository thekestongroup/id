package api

import (
	"net/http"

	"github.com/thekestongroup/id/internal/profile"
)

// Usernames (handles): checking one is free as someone types it (Account →
// Edit profile, and creating an account).
//
//	GET /api/handle-available?handle=        anyone (rate limited): creating an account
//	GET /v1/me/handle-available?handle=      signed in: their own counts as free

type handleCheck struct {
	Handle    string `json:"handle"`
	Available bool   `json:"available"`
	// Why not: "format", "reserved" or "taken".
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// checkHandle: whether h (as typed) is free for userID ("": a new account).
func (a *API) checkHandle(r *http.Request, h, userID string) handleCheck {
	h = profile.NormaliseHandle(h)
	switch {
	case !profile.ValidHandle(h):
		return handleCheck{Handle: h, Reason: "format", Message: profile.HandleHelp}
	case profile.ReservedHandle(h):
		return handleCheck{Handle: h, Reason: "reserved", Message: "That username isn't available."}
	case a.store.HandleTaken(r.Context(), h, userID):
		return handleCheck{Handle: h, Reason: "taken", Message: "Someone else already has that username."}
	}
	return handleCheck{Handle: h, Available: true}
}

func (a *API) publicHandleAvailable(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.checkHandle(r, r.URL.Query().Get("handle"), ""))
}

func (a *API) myHandleAvailable(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.checkHandle(r, r.URL.Query().Get("handle"), from(r).user.ID))
}
