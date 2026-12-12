package api

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp/totp"
	"rsc.io/qr"

	"github.com/thekestongroup/id/internal/clientip"
	kmail "github.com/thekestongroup/id/internal/mail"
	"github.com/thekestongroup/id/internal/policy"
	"github.com/thekestongroup/id/internal/principal"
	"github.com/thekestongroup/id/internal/profile"
	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

// GET /v1/me: you, for every app: your account (Keston ID's account pages),
// and your organisation and permissions (Keston Admin).
func (a *API) me(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	org, err := a.store.OrganisationByID(r.Context(), cur.user.OrganisationID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	passkeys, err := a.store.PasskeyCount(r.Context(), cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	u := cur.user
	prof, err := a.profileView(r, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	name, _, _ := strings.Cut(u.Email, "@")
	// The organisation chosen in the account chooser: their own, or one
	// they're still a guest in. Apps open it (Keston Admin does).
	active := map[string]string{"id": org.ID, "name": org.Name, "kind": "home"}
	if u.IsSupport() {
		active["kind"] = "support"
	}
	if s := cur.session; s != nil && s.OrganisationID != nil {
		if g, err := a.store.GuestIn(r.Context(), u.ID, *s.OrganisationID); err == nil {
			active = map[string]string{"id": g.OrganisationID, "name": g.OrganisationName, "kind": "guest"}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile":            prof,
		"activeOrganisation": active,
		"user": map[string]any{
			"id": u.ID, "name": u.Name, "email": u.Email, "username": name, "handle": u.Handle, "organisation": u.Organisation,
			"avatar": profile.PictureURL(a.cfg.Issuer, u.ID, u.PictureUpdatedAt), "role": u.Role,
			"platformAdmin": u.PlatformAdmin, "status": u.Status, "mfa": u.TOTPEnabled || passkeys > 0, "passkeys": passkeys,
			"createdAt": u.CreatedAt, "passwordChangedAt": u.PasswordChangedAt,
			"support": u.IsSupport(), "expiresAt": u.ExpiresAt,
			// A personal account: no organisation of its own, only guest ones.
			"personal": org.IsPersonal,
		},
		"organisation":  org,
		"permissions":   principal.From(r.Context()).Perms.List(),
		"platformAdmin": u.PlatformAdmin,
		"username":      username(cur.user.Email),
		"domain":        org.Domain,
		// What this person may change themselves (their organisation decides).
		"editable": org.ProfileEditing,
		"security": map[string]any{
			// MFA is on with an authenticator app or any passkey.
			"mfa":               cur.user.TOTPEnabled || passkeys > 0,
			"authenticatorApp":  cur.user.TOTPEnabled,
			"passkeys":          passkeys,
			"backupCodesLeft":   len(cur.user.BackupCodes),
			"passwordChangedAt": cur.user.PasswordChangedAt,
			"passwordRules":     a.store.PolicyFor(r.Context(), cur.user.OrganisationID).Rules(),
		},
	})
}

// GET /v1/me/apps: the apps on this account, from what the organisation
// sets (Keston Admin → Apps, by default and per group):
//   - "forced": on, and can't be removed ("Enabled by your organisation")
//   - "enabled": on, and can be removed ("Added by your organisation")
//   - "user": apps this person signed in to themselves (can be removed)
//
// Disabled apps aren't shown.
func (a *API) apps(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	ctx := r.Context()
	eff, err := a.store.EffectiveAppsFrom(ctx, cur.user, clientip.From(r))
	if err != nil {
		serverError(w, r, err)
		return
	}
	grants, err := a.store.GrantsForUser(ctx, cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	removed, err := a.store.RemovedApps(ctx, cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	granted := map[string]store.Grant{}
	for _, g := range grants {
		granted[g.ClientID] = g
	}
	type appView struct {
		Client    clientView  `json:"client"`
		Source    string      `json:"source"` // forced, enabled, user
		Removable bool        `json:"removable"`
		Scopes    []ScopeInfo `json:"scopes"`
		// When this person allowed it (nil: never signed in to it yet).
		GrantedAt *time.Time `json:"grantedAt,omitempty"`
	}
	all, err := a.store.ClientsFor(ctx, cur.user.OrganisationID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	out := []appView{}
	for i := range all {
		c := &all[i]
		mode, set := eff[c.ID]
		_, signedIn := granted[c.ID]
		source := "user"
		switch {
		case set && mode == store.AppDisabled:
			continue
		case set && mode == store.AppForced:
			source = "forced"
		case set && mode == store.AppEnabled && !removed[c.ID]:
			source = "enabled"
		case !signedIn:
			continue
		}
		v := appView{Client: viewClient(c, first(c.RedirectURIs)), Source: source, Removable: source != "forced",
			Scopes: []ScopeInfo{}}
		if g, ok := granted[c.ID]; ok {
			v.Scopes = describe(g.Scopes)
			t := g.GrantedAt
			v.GrantedAt = &t
		}
		out = append(out, v)
	}
	// The organisation's apps first, then the person's own.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Source != "user" && out[j].Source == "user" })
	writeJSON(w, http.StatusOK, out)
}

func first(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// DELETE /v1/me/apps/{clientID}: remove an app. Apps the organisation has
// forced can't be removed.
func (a *API) revokeApp(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	ctx := r.Context()
	id := chi.URLParam(r, "clientID")
	eff, err := a.store.EffectiveAppsFrom(ctx, cur.user, clientip.From(r))
	if err != nil {
		serverError(w, r, err)
		return
	}
	switch eff[id] {
	case store.AppForced:
		writeError(w, http.StatusForbidden, "required", "Your organisation has made this app always on for your account, so it can’t be removed.")
		return
	case store.AppEnabled:
		// Hidden for this person from now on, and its access revoked.
		err = a.store.RemoveAppForUser(ctx, cur.user.ID, id)
	default:
		err = a.store.RevokeClient(ctx, cur.user.ID, id)
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// GET /v1/me/sessions: where this account is signed in.
func (a *API) sessions(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	list, err := a.store.SessionsForUser(r.Context(), cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	type sessionView struct {
		ID         string    `json:"id"`
		UserAgent  string    `json:"userAgent"`
		IP         string    `json:"ip"`
		CreatedAt  time.Time `json:"createdAt"`
		LastSeenAt time.Time `json:"lastSeenAt"`
		Current    bool      `json:"current"`
	}
	out := make([]sessionView, 0, len(list))
	for _, s := range list {
		out = append(out, sessionView{ID: s.ID, UserAgent: s.UserAgent, IP: s.IP, CreatedAt: s.CreatedAt,
			LastSeenAt: s.LastSeenAt, Current: s.ID == cur.sessionID()})
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /v1/me/sessions/{sessionID}: sign out another device.
func (a *API) signOutDevice(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	id := chi.URLParam(r, "sessionID")
	list, err := a.store.SessionsForUser(r.Context(), cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	for _, s := range list {
		if s.ID == id {
			// Signs that device out of Keston ID and of the apps it signed in to.
			if id == cur.sessionID() && cur.token != "" {
				a.EndBrowserSession(w, r)
			} else {
				a.end(r.Context(), id)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "That session has already ended.")
}

// POST /v1/me/password. Signs out every other device.
func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &body) {
		return
	}
	cur := from(r)
	ok, err := secret.CheckPassword(cur.user.PasswordHash, body.Current)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if !ok {
		writeFieldError(w, "current", "That isn't your current password")
		return
	}
	// The organisation's rules (on top of the baseline). The username can't
	// be the password either.
	pol := a.store.PolicyFor(r.Context(), cur.user.OrganisationID)
	if failed := pol.Check(body.New, username(cur.user.Email)); len(failed) > 0 {
		writeFieldError(w, "new", policy.Message(failed))
		return
	}
	if body.New == body.Current {
		writeFieldError(w, "new", "Choose a password you haven't used here")
		return
	}
	ctx := r.Context()
	if err := a.store.SetPassword(ctx, cur.user.ID, secret.HashPassword(body.New)); err != nil {
		serverError(w, r, err)
		return
	}
	// Every other device is signed out, of Keston ID and its apps.
	others, err := a.store.SessionsForUser(ctx, cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	for _, s := range others {
		if s.ID != cur.sessionID() {
			a.end(ctx, s.ID)
		}
	}
	a.sendAlert(ctx, kmail.PasswordChanged(cur.user.Email, a.cfg.Issuer))
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) sendAlert(ctx context.Context, msg kmail.Message) {
	if msg.To == "" {
		return
	}
	go func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = a.send(c, msg)
	}()
}

func friendlyDevice(ua string) string {
	var browser, osName string
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "Chrome/"):
		browser = "Chrome"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	default:
		browser = "a browser"
	}
	switch {
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		osName = "iOS"
	case strings.Contains(ua, "Android"):
		osName = "Android"
	case strings.Contains(ua, "Mac OS X"):
		osName = "Mac"
	case strings.Contains(ua, "Windows"):
		osName = "Windows"
	case strings.Contains(ua, "Linux"):
		osName = "Linux"
	}
	if osName != "" {
		return browser + " on " + osName
	}
	return browser
}

// POST /v1/me/mfa/setup: a new authenticator secret, not yet on.
func (a *API) mfaSetup(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	// A new secret would replace the one in use: turn it off first.
	if cur.user.TOTPEnabled {
		writeError(w, http.StatusConflict, "already_on", "MFA is already on.")
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Keston ID", AccountName: cur.user.Email})
	if err != nil {
		serverError(w, r, err)
		return
	}
	if err := a.store.SetTOTP(r.Context(), cur.user.ID, a.store.Box.Seal([]byte(key.Secret()))); err != nil {
		serverError(w, r, err)
		return
	}
	// The QR code people scan with their authenticator app, as a PNG data URI.
	code, err := qr.Encode(key.URL(), qr.M)
	if err != nil {
		serverError(w, r, err)
		return
	}
	code.Scale = 6
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":     key.Secret(),
		"otpauthUrl": key.URL(),
		"qrCode":     "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()),
	})
}

// POST /v1/me/mfa/enable: confirm with a code, get backup codes.
func (a *API) mfaEnable(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	ctx := r.Context()
	user, err := a.store.UserByID(ctx, from(r).user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if user.TOTPSecret == nil {
		writeError(w, http.StatusConflict, "no_setup", "Start setting up MFA first.")
		return
	}
	key, err := a.store.Box.Open(user.TOTPSecret)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if !totp.Validate(strings.ReplaceAll(body.Code, " ", ""), string(key)) {
		writeFieldError(w, "code", "That code didn't work. Check the time on your phone and try again.")
		return
	}
	codes, hashes := backupCodes(10)
	if err := a.store.EnableTOTP(ctx, user.ID, hashes); err != nil {
		serverError(w, r, err)
		return
	}
	a.sendAlert(ctx, kmail.MFAEnabledAlert(user.Email, a.cfg.Issuer))
	writeJSON(w, http.StatusOK, map[string]any{"backupCodes": codes})
}

// POST /v1/me/mfa/backup-codes {password?}: creates 10 fresh backup codes,
// replacing any earlier unused ones.
func (a *API) mfaRegenerateBackupCodes(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	if !cur.user.TOTPEnabled {
		writeError(w, http.StatusConflict, "not_enabled", "Turn on your authenticator app first.")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := decodeOptional(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Couldn't read the request.")
		return
	}
	if !a.requireRecentOrPassword(w, r, cur, body.Password, "Enter your password to create new backup codes.") {
		return
	}
	ctx := r.Context()
	codes, hashes := backupCodes(10)
	if err := a.store.SetBackupCodes(ctx, cur.user.ID, hashes); err != nil {
		serverError(w, r, err)
		return
	}
	a.sendAlert(ctx, kmail.BackupCodesRegeneratedAlert(cur.user.Email, a.cfg.Issuer))
	writeJSON(w, http.StatusOK, map[string]any{"backupCodes": codes})
}

// POST /v1/me/mfa/disable: needs the password.
func (a *API) mfaDisable(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	cur := from(r)
	ok, err := secret.CheckPassword(cur.user.PasswordHash, body.Password)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if !ok {
		writeFieldError(w, "password", "That isn't your password")
		return
	}
	ctx := r.Context()
	if err := a.store.DisableTOTP(ctx, cur.user.ID); err != nil {
		serverError(w, r, err)
		return
	}
	// Revoke other active sessions & app tokens when downgrading MFA.
	if others, err := a.store.SessionsForUser(ctx, cur.user.ID); err == nil {
		for _, s := range others {
			if s.ID != cur.sessionID() {
				a.end(ctx, s.ID)
			}
		}
	}
	a.sendAlert(ctx, kmail.MFADisabledAlert(cur.user.Email, a.cfg.Issuer))
	w.WriteHeader(http.StatusNoContent)
}

// backupCodes makes one-time codes like "k7q2-m9xd", returning them and
// their hashes (only the hashes are kept).
func backupCodes(n int) ([]string, []string) {
	enc := base32.NewEncoding("abcdefghjkmnpqrstuvwxyz123456789").WithPadding(base32.NoPadding)
	codes, hashes := make([]string, n), make([]string, n)
	for i := range n {
		b := make([]byte, 5)
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		raw := enc.EncodeToString(b)[:8]
		codes[i] = raw[:4] + "-" + raw[4:]
		hashes[i] = secret.Hash(raw)
	}
	return codes, hashes
}

// username is the part of an email before the @.
func username(email string) string {
	name, _, _ := strings.Cut(email, "@")
	return name
}

// PATCH /v1/me {name?, username?, handle?}: only the fields the organisation
// allows (name, the email's username, work details). handle, the username in
// every Keston app, is always theirs to change.
func (a *API) updateProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     *string `json:"name"`
		Username *string `json:"username"`
		Handle   *string `json:"handle"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &body) != nil || json.Unmarshal(raw, &fields) != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Couldn't read the request.")
		return
	}
	cur := from(r)
	ctx := r.Context()
	org, err := a.store.OrganisationByID(ctx, cur.user.OrganisationID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	var name, email *string
	if body.Name != nil {
		if !org.ProfileEditing.Name {
			writeFieldError(w, "name", "Your organisation has restricted changing your name.")
			return
		}
		if !profile.ValidName(*body.Name) {
			writeFieldError(w, "name", "Enter your name")
			return
		}
		n := strings.TrimSpace(*body.Name)
		name = &n
	}
	if body.Username != nil {
		if !org.ProfileEditing.Email {
			writeFieldError(w, "username", "Your organisation has restricted changing your email.")
			return
		}
		u := profile.NormaliseUsername(*body.Username)
		if !profile.ValidUsername(u) {
			writeFieldError(w, "username", profile.UsernameHelp)
			return
		}
		// Their own domain (an organisation can have several).
		_, domain, _ := strings.Cut(cur.user.Email, "@")
		e := u + "@" + domain
		email = &e
	}
	var handle *string
	if body.Handle != nil {
		if h := profile.NormaliseHandle(*body.Handle); h != cur.user.Handle {
			check := a.checkHandle(r, h, cur.user.ID, cur.user.Email)
			if !check.Available && check.Reason != "taken" { // taken: the database says, below
				writeFieldError(w, "handle", check.Message)
				return
			}
			handle = &check.Handle
		}
	}
	// Work details: only the ones the organisation lets people change.
	before, err := a.store.ProfileOf(ctx, cur.user.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	after, err := before.Patch(fields, func(key string) bool { return org.ProfileEditing.Allows(key) })
	if err != nil {
		var fe *profile.FieldError
		if errors.As(err, &fe) {
			if fe.Message == "forbidden" {
				fe.Message = "Your organisation has restricted changing this."
			}
			writeFieldError(w, fe.Field, fe.Message)
			return
		}
		serverError(w, r, err)
		return
	}
	user, err := a.store.UpdateProfile(ctx, cur.user.ID, name, email, handle)
	if isUniqueViolation(err) {
		if handle != nil && a.store.HandleTaken(ctx, *handle, cur.user.ID) {
			writeFieldError(w, "handle", "Someone else already has that username.")
			return
		}
		writeFieldError(w, "username", "Someone else already has that email.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	if after != before {
		if err := a.store.SetProfile(ctx, user.OrganisationID, user.ID, after); err != nil {
			serverError(w, r, err)
			return
		}
		var parts []string
		for _, key := range profile.FieldKeys {
			if before.Get(key) != after.Get(key) {
				parts = append(parts, key+" changed")
			}
		}
		a.store.Audit(ctx, store.AuditEntry{OrganisationID: user.OrganisationID, Actor: user, Action: store.ActionUserUpdated,
			TargetType: store.TargetUser, TargetID: user.ID, TargetName: user.Name,
			Summary: "Changed their own profile: " + strings.Join(parts, ", "), IP: clientip.From(r)})
	}
	writeJSON(w, http.StatusOK, a.viewUser(user))
}

// PUT /v1/me/picture (the image as the body): if the organisation allows.
func (a *API) setPicture(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	org, err := a.store.OrganisationByID(r.Context(), cur.user.OrganisationID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if !org.ProfileEditing.Picture {
		writeError(w, http.StatusForbidden, "restricted", "Your organisation has restricted changing your picture.")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, profile.MaxPictureBytes+1))
	if err != nil && !errors.As(err, new(*http.MaxBytesError)) {
		writeError(w, http.StatusBadRequest, "bad_request", "Couldn't read the picture.")
		return
	}
	contentType, err := profile.CheckPicture(data)
	if err != nil {
		writeFieldError(w, "picture", err.Error())
		return
	}
	if err := a.store.SetPicture(r.Context(), cur.user.ID, data, contentType); err != nil {
		serverError(w, r, err)
		return
	}
	user, _ := a.store.UserByID(r.Context(), cur.user.ID)
	writeJSON(w, http.StatusOK, a.viewUser(user))
}

func (a *API) removePicture(w http.ResponseWriter, r *http.Request) {
	cur := from(r)
	org, err := a.store.OrganisationByID(r.Context(), cur.user.OrganisationID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if !org.ProfileEditing.Picture {
		writeError(w, http.StatusForbidden, "restricted", "Your organisation has restricted changing your picture.")
		return
	}
	if err := a.store.SetPicture(r.Context(), cur.user.ID, nil, ""); err != nil {
		serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// profileView is the person's work details for their account page: read-only
// custom attributes and their manager included.
func (a *API) profileView(r *http.Request, u *store.User) (map[string]any, error) {
	ctx := r.Context()
	f, err := a.store.ProfileOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	var manager map[string]any
	if f.ManagerID != "" {
		if name, email, err := a.store.NameOf(ctx, u.OrganisationID, f.ManagerID); err == nil {
			manager = map[string]any{"id": f.ManagerID, "name": name, "email": email}
		} else if !isNotFound(err) {
			return nil, err
		}
	}
	defs, err := a.store.AttributeDefs(ctx, u.OrganisationID)
	if err != nil {
		return nil, err
	}
	vals, err := a.store.AttributeValues(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	attrs := []map[string]any{}
	for _, d := range defs {
		if v, ok := vals[d.Key]; ok {
			attrs = append(attrs, map[string]any{"key": d.Key, "label": d.Label, "type": d.Type, "value": v.JSON()})
		}
	}
	if manager == nil {
		f.ManagerID = ""
	}
	return map[string]any{"fields": f, "manager": manager, "attributes": attrs}, nil
}
