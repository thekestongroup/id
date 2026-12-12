package adminapi

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/thekestongroup/id/internal/store"
)

func validateBrandingHTTPSURL(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", true
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", false
	}
	return v, true
}

func normalizeHexColor(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", true
	}
	if !strings.HasPrefix(v, "#") {
		v = "#" + v
	}
	if !hexColour.MatchString(v) {
		return "", false
	}
	return strings.ToUpper(v), true
}

func (a *API) listBrandingProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.BrandingProfiles(r.Context(), organisation(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if list == nil {
		list = []store.BrandingProfile{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) saveBrandingProfile(w http.ResponseWriter, r *http.Request) {
	var body store.BrandingProfile
	if !decode(w, r, &body) {
		return
	}
	body.ID = chi.URLParam(r, "profileID")
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 100 {
		writeFieldError(w, "name", "Give the branding profile a name")
		return
	}
	accent, problem := accentColour(body.AccentColor)
	if problem != "" {
		writeFieldError(w, "accentColor", problem)
		return
	}
	body.AccentColor = accent
	bg, ok := normalizeHexColor(body.BackgroundColor)
	if !ok {
		writeFieldError(w, "backgroundColor", "Enter a colour as six hex digits, e.g. #F5F5F4, or leave it empty")
		return
	}
	body.BackgroundColor = bg
	logo, ok := validateBrandingHTTPSURL(body.LogoURL)
	if !ok {
		writeFieldError(w, "logoUrl", "Enter an https:// URL for the logo")
		return
	}
	body.LogoURL = logo
	support, ok := validateBrandingHTTPSURL(body.SupportURL)
	if !ok {
		writeFieldError(w, "supportUrl", "Enter an https:// URL for support")
		return
	}
	body.SupportURL = support
	body.SignInTitle = strings.TrimSpace(body.SignInTitle)
	body.SignInSubtitle = strings.TrimSpace(body.SignInSubtitle)
	if len(body.SignInTitle) > 120 {
		writeFieldError(w, "signInTitle", "Keep the title under 120 characters")
		return
	}
	if len(body.SignInSubtitle) > 200 {
		writeFieldError(w, "signInSubtitle", "Keep the subtitle under 200 characters")
		return
	}
	cleanDomains := make([]string, 0, len(body.Domains))
	for _, d := range body.Domains {
		nd := normaliseDomain(d)
		if nd == "" {
			continue
		}
		if !validDomain(nd) {
			writeFieldError(w, "domains", "“"+d+"” isn't a valid domain")
			return
		}
		if !slices.Contains(cleanDomains, nd) {
			cleanDomains = append(cleanDomains, nd)
		}
	}
	body.Domains = cleanDomains
	if body.ClientIDs == nil {
		body.ClientIDs = []string{}
	}
	ctx := r.Context()
	org := organisation(r)
	if len(body.ClientIDs) > 0 {
		apps, err := a.store.ClientsFor(ctx, org.ID)
		if err != nil {
			serverError(w, r, err)
			return
		}
		for _, id := range body.ClientIDs {
			if !slices.ContainsFunc(apps, func(c store.Client) bool { return c.ID == id }) {
				writeFieldError(w, "clientIds", "Choose from your apps")
				return
			}
		}
	}
	isNew := body.ID == ""
	saved, err := a.store.SaveBrandingProfile(ctx, org.ID, body)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "That branding profile doesn't exist.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	verb := "Branding changed: "
	if isNew {
		verb = "Branding added: "
	}
	slog.Info("branding profile saved", "organisation", org.ID, "profile", saved.ID, "by", caller(r).ID)
	a.audit(r, store.ActionBrandingChanged, aboutOrg(org), verb+saved.Name)
	status := http.StatusOK
	if isNew {
		status = http.StatusCreated
	}
	writeJSON(w, status, saved)
}

func (a *API) deleteBrandingProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "profileID")
	org := organisation(r)
	list, _ := a.store.BrandingProfiles(r.Context(), org.ID)
	err := a.store.DeleteBrandingProfile(r.Context(), org.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "That branding profile doesn't exist.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	for _, b := range list {
		if b.ID == id {
			a.audit(r, store.ActionBrandingChanged, aboutOrg(org), "Branding deleted: "+b.Name)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
