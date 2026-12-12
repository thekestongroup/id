package api

import (
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/thekestongroup/id/internal/store"
)

func (a *API) dataExportStatus(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	lastAt, nextAt, err := a.store.DataExportStatus(r.Context(), cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lastExportAt":    lastAt,
		"nextAvailableAt": nextAt,
		"cooldownHours":   int(store.DataExportCooldown.Hours()),
	})
}

func (a *API) exportData(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	ctx := r.Context()
	nextAt, ok, err := a.store.ClaimDataExport(ctx, cur.user.ID, store.DataExportCooldown)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if !ok {
		if nextAt != nil {
			secs := int(math.Ceil(time.Until(*nextAt).Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":           "cooldown",
			"message":         "You can download your data once every 24 hours.",
			"nextAvailableAt": nextAt,
		})
		return
	}
	payload, err := a.store.UserDataExport(ctx, cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		serverError(w, r, err)
		return
	}
	raw = append(raw, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="keston-account-data.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
