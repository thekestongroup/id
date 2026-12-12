package api

import (
	"context"
	"github.com/thekestongroup/id/internal/clientip"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/thekestongroup/id/internal/policy"
	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

type brandingView struct {
	Name            string `json:"name,omitempty"`
	LogoURL         string `json:"logoUrl,omitempty"`
	AccentColor     string `json:"accentColor,omitempty"`
	BackgroundColor string `json:"backgroundColor,omitempty"`
	SignInTitle     string `json:"signInTitle,omitempty"`
	SignInSubtitle  string `json:"signInSubtitle,omitempty"`
	SupportURL      string `json:"supportUrl,omitempty"`
}

// flowResponse tells the web UI which page comes next.
//
//	step: "sign-in" | "choose" | "mfa" | "actions" | "consent" | "redirect" | "account"
type flowResponse struct {
	Step     string      `json:"step"`
	Redirect string      `json:"redirect,omitempty"`
	Client   *clientView `json:"client,omitempty"`
	Branding *brandingView `json:"branding,omitempty"`
	Scopes   *struct {
		Required []ScopeInfo `json:"required"`
		Optional []ScopeInfo `json:"optional"`
	} `json:"scopes,omitempty"`
	User *userView `json:"user,omitempty"`
	// step "actions": what they must do first, in order ("password", "mfa").
	Actions []string `json:"actions,omitempty"`
	// Setting up MFA can be put off ("Not now") until then.
	MFAGraceUntil *time.Time `json:"mfaGraceUntil,omitempty"`
	// Setting up MFA is only suggested (a new personal account): "Skip for now".
	MFAOptional bool `json:"mfaOptional,omitempty"`
	// step "actions" with "password": what the new password must meet (the
	// organisation's policy), for the page to check as they type. The server
	// still checks it.
	PasswordRules []policy.Rule `json:"passwordRules,omitempty"`
	// At the MFA step: the ways this account can do it.
	MFA *mfaMethods `json:"mfa,omitempty"`
	// step "sign-in": the email the app suggested (login_hint), to fill in.
	LoginHint string `json:"loginHint,omitempty"`
	// step "actions" with "terms": what to agree to, and why.
	Legal *legalView `json:"legal,omitempty"`
}

func brandingViewFrom(b *store.BrandingProfile) *brandingView {
	if b == nil {
		return nil
	}
	return &brandingView{
		Name:            b.Name,
		LogoURL:         b.LogoURL,
		AccentColor:     b.AccentColor,
		BackgroundColor: b.BackgroundColor,
		SignInTitle:     b.SignInTitle,
		SignInSubtitle:  b.SignInSubtitle,
		SupportURL:      b.SupportURL,
	}
}

func domainFromEmail(email string) string {
	_, domain, ok := strings.Cut(strings.TrimSpace(email), "@")
	if !ok {
		return ""
	}
	return strings.ToLower(domain)
}

func (a *API) resolveFlowBranding(ctx context.Context, r *http.Request, cur *current, clientID,
	clientOrgID, loginHint string) *brandingView {
	var orgID, domain string
	if cur != nil && cur.user != nil {
		orgID = cur.user.OrganisationID
		domain = domainFromEmail(cur.user.Email)
	} else {
		domain = domainFromEmail(loginHint)
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		}
		if domain != "" {
			if org, err := a.store.OrganisationByDomain(ctx, domain); err == nil {
				orgID = org.ID
			}
		}
		if orgID == "" {
			orgID = clientOrgID
		}
	}
	if orgID == "" {
		return nil
	}
	b, err := a.store.ResolveBranding(ctx, orgID, clientID, domain)
	if err != nil {
		return nil
	}
	return brandingViewFrom(b)
}

func (a *API) checkConditionalAccess(r *http.Request, cur *current, clientID string) (needsReauth bool, status int, msg string) {
	if cur == nil || cur.user.IsSupport() {
		return false, 0, ""
	}
	ca, err := a.store.EvaluateConditionalAccessForUser(r.Context(), cur.user,
		store.SignInContext{IP: clientip.From(r), ClientID: clientID})
	if err != nil {
		return false, http.StatusInternalServerError, "Something went wrong. Try again."
	}
	if ca == nil || ca.Action == store.CAAllow {
		return false, 0, ""
	}
	if ca.MaxSessionMinutes != nil && *ca.MaxSessionMinutes > 0 &&
		time.Since(cur.session.AuthTime) > time.Duration(*ca.MaxSessionMinutes)*time.Minute {
		return true, 0, ""
	}
	if ca.Action == store.CABlock {
		a.logSignIn(r, store.SignIn{User: cur.user, Method: store.SignInApp, ClientID: clientID,
			Reason: store.ReasonConditionalAccess})
		return false, http.StatusForbidden, cur.user.Organisation + "'s conditional access policy (" + ca.Name +
			") blocked this sign-in."
	}
	if ca.Action == store.CARequirePasskey && !slices.Contains(cur.session.AMR, "hwk") {
		a.logSignIn(r, store.SignIn{User: cur.user, Method: store.SignInApp, ClientID: clientID,
			Reason: store.ReasonConditionalAccess})
		return false, http.StatusForbidden, cur.user.Organisation + " requires signing in with a passkey (" + ca.Name + ")."
	}
	return false, 0, ""
}

// next works out where someone goes from here: the heart of the sign-in flow.
// Without an auth request (signing in to Keston ID itself), it ends at the
// account page; with one, at the app.
func (a *API) next(r *http.Request, cur *current, authRequestID string) (*flowResponse, int, string) {
	res, status, msg := a.nextStep(r, cur, authRequestID)
	if status == 0 && res != nil && res.Step != "redirect" {
		var clientID, clientOrgID string
		if res.Client != nil {
			clientID = res.Client.ID
			clientOrgID = res.Client.OrganisationID
		}
		res.Branding = a.resolveFlowBranding(r.Context(), r, cur, clientID, clientOrgID, res.LoginHint)
	}
	return res, status, msg
}

func (a *API) nextStep(r *http.Request, cur *current, authRequestID string) (*flowResponse, int, string) {
	ctx := r.Context()
	res := &flowResponse{}
	var actions []string
	if cur != nil {
		u := a.viewUser(cur.user)
		res.User = &u
		// Required actions (required.go): up to date before anything else.
		// Where they're signing in from and to, for MFA rules.
		sc := store.SignInContext{IP: clientip.From(r)}
		if authRequestID != "" {
			if ar, err := a.store.AuthRequestByID(ctx, authRequestID); err == nil {
				sc.ClientID = ar.ClientID
			}
		}
		var err error
		if actions, err = a.settle(ctx, cur, sc); err != nil {
			return nil, http.StatusInternalServerError, "Something went wrong. Try again."
		}
	}

	if authRequestID == "" {
		switch {
		case cur == nil:
			res.Step = "sign-in"
		case cur.session.Stage == store.StagePassword:
			res.Step = "mfa"
			res.MFA = a.mfaMethodsFor(ctx, cur.user)
		case len(actions) > 0:
			res.Step, res.Actions = "actions", actions
			res.MFAGraceUntil = a.graceFor(ctx, cur, actions)
			res.MFAOptional = a.optionalFor(ctx, cur, actions)
			res.PasswordRules = a.rulesFor(ctx, cur, actions)
			res.Legal = a.legalFor(ctx, cur, actions)
		default:
			if needsReauth, status, msg := a.checkConditionalAccess(r, cur, ""); status != 0 {
				return nil, status, msg
			} else if needsReauth {
				res.Step = "sign-in"
			} else {
				res.Step = "account"
			}
		}
		return res, 0, ""
	}

	ar, err := a.store.AuthRequestByID(ctx, authRequestID)
	if err != nil {
		return nil, http.StatusGone, expiredMessage
	}
	client, err := a.store.ClientByID(ctx, ar.ClientID)
	if err != nil || client.RetiredAt != nil {
		return nil, http.StatusGone, "This app is no longer registered with Keston ID."
	}
	cv := viewClient(client, ar.RedirectURI)
	res.Client = &cv

	promptNone := slices.Contains(ar.Prompt, "none")
	needsLogin := cur == nil
	if cur != nil {
		// prompt=login: sign in again, even with a session.
		if slices.Contains(ar.Prompt, "login") && cur.session.AuthTime.Before(ar.CreatedAt) {
			needsLogin = true
		}
		// max_age: the sign-in must be recent enough, counted from when the
		// app asked (prompt=login arrives as max_age=0: a sign-in after that).
		if ar.MaxAgeSeconds != nil &&
			cur.session.AuthTime.Before(ar.CreatedAt.Add(-time.Duration(*ar.MaxAgeSeconds)*time.Second)) {
			needsLogin = true
		}
	}
	if needsLogin {
		if promptNone {
			res.Step, res.Redirect = "redirect", a.denyURL(ar.ID, "login_required")
			return res, 0, ""
		}
		res.Step = "sign-in"
		res.LoginHint, _ = parseLoginHint(ar.LoginHint)
		return res, 0, ""
	}
	// Several accounts signed in (or the app asks, or it suggested an account
	// that isn't this one): which one? A suggested account that's signed in
	// was chosen already (flow).
	if !ar.AccountChosen && !promptNone &&
		(slices.Contains(ar.Prompt, "select_account") || len(a.signedIn(r)) > 1 ||
			(ar.LoginHint != "" && !hintMatches(ar.LoginHint, cur.user))) {
		res.Step = "choose"
		return res, 0, ""
	}
	if cur.session.Stage == store.StagePassword {
		res.Step = "mfa"
		res.MFA = a.mfaMethodsFor(ctx, cur.user)
		return res, 0, ""
	}
	// Before consent and the app: a new password, MFA set up…
	if len(actions) > 0 {
		if promptNone {
			res.Step, res.Redirect = "redirect", a.denyURL(ar.ID, "interaction_required")
			return res, 0, ""
		}
		res.Step, res.Actions = "actions", actions
		res.MFAGraceUntil = a.graceFor(ctx, cur, actions)
		res.MFAOptional = a.optionalFor(ctx, cur, actions)
		res.PasswordRules = a.rulesFor(ctx, cur, actions)
		res.Legal = a.legalFor(ctx, cur, actions)
		return res, 0, ""
	}
	if status, msg := a.checkAppAccess(r, cur, client); status != 0 {
		return nil, status, msg
	}
	if needsReauth, status, msg := a.checkConditionalAccess(r, cur, client.ID); status != 0 {
		return nil, status, msg
	} else if needsReauth {
		if promptNone {
			res.Step, res.Redirect = "redirect", a.denyURL(ar.ID, "login_required")
			return res, 0, ""
		}
		res.Step = "sign-in"
		res.LoginHint, _ = parseLoginHint(ar.LoginHint)
		return res, 0, ""
	}

	required := withoutOpenID(intersect(ar.Scopes, client.RequiredScopes))
	optional := withoutOpenID(intersect(ar.Scopes, client.OptionalScopes))

	// Already allowed (or one of Keston's own apps that skips the prompt):
	// straight back to the app. Optional scopes someone unticked before stay
	// unticked, rather than asking again.
	var granted []string
	if client.SkipConsent {
		granted = ar.Scopes
		// Recorded all the same, so it's one of their apps: in every Keston
		// app's launcher and on Connected apps (Keston Admin is listed for
		// anyone with something to manage, so it isn't).
		if client.ID != "admin" {
			if err := a.store.SaveGrant(ctx, cur.user.ID, client.ID, granted); err != nil {
				return nil, http.StatusInternalServerError, "Something went wrong. Try again."
			}
		}
	} else if client.OrganisationID != nil {
		// The organisation's own app: it set the app up, so no prompt. The
		// grant puts it on their Connected apps page.
		granted = intersect(ar.Scopes, append(slices.Clone(client.RequiredScopes), client.OptionalScopes...))
		if slices.Contains(ar.Scopes, "openid") && !slices.Contains(granted, "openid") {
			granted = append([]string{"openid"}, granted...)
		}
		if err := a.store.SaveGrant(ctx, cur.user.ID, client.ID, granted); err != nil {
			return nil, http.StatusInternalServerError, "Something went wrong. Try again."
		}
	} else if g, err := a.store.Grant(ctx, cur.user.ID, client.ID); err == nil && !slices.Contains(ar.Prompt, "consent") &&
		len(intersect(required, g.Scopes)) == len(required) {
		granted = append([]string{"openid"}, append(required, intersect(optional, g.Scopes)...)...)
		granted = intersect(ar.Scopes, granted)
	}
	if granted != nil {
		if err := a.store.CompleteAuthRequest(ctx, ar.ID, cur.session, granted); err != nil {
			return nil, http.StatusInternalServerError, "Something went wrong. Try again."
		}
		a.logSignIn(r, store.SignIn{User: cur.user, Method: store.SignInApp, ClientID: client.ID, Success: true})
		res.Step, res.Redirect = "redirect", a.callbackURL(ar.ID)
		if ar.ResponseType == "saml" {
			res.Redirect = a.cfg.Issuer + "/saml/callback?id=" + url.QueryEscape(ar.ID)
		}
		return res, 0, ""
	}

	if promptNone {
		res.Step, res.Redirect = "redirect", a.denyURL(ar.ID, "consent_required")
		return res, 0, ""
	}
	res.Step = "consent"
	res.Scopes = &struct {
		Required []ScopeInfo `json:"required"`
		Optional []ScopeInfo `json:"optional"`
	}{describe(required), describe(optional)}
	return res, 0, ""
}

// checkAppAccess verifies that cur is allowed to sign in to client (same
// organisation for own apps, licensed for Keston products, and not disabled by
// org rules). Fails closed on store errors.
func (a *API) checkAppAccess(r *http.Request, cur *current, client *store.Client) (int, string) {
	ctx := r.Context()
	if client.OrganisationID != nil && *client.OrganisationID != cur.user.OrganisationID {
		return http.StatusForbidden, client.Name + " is only for another organisation's accounts. " +
			"Sign in with your account there, or ask the app's admins."
	}
	ok, err := a.store.Licensed(ctx, cur.user, client.ID)
	if err != nil {
		return http.StatusInternalServerError, "Something went wrong. Try again."
	}
	if !ok {
		a.logSignIn(r, store.SignIn{User: cur.user, Method: store.SignInApp, ClientID: client.ID,
			Reason: store.ReasonNoLicence})
		return http.StatusForbidden, "You don't have a licence for " + client.Name +
			". Ask one of " + cur.user.Organisation + "'s admins if you need it."
	}
	eff, err := a.store.EffectiveAppsFrom(ctx, cur.user, clientip.From(r))
	if err != nil {
		return http.StatusInternalServerError, "Something went wrong. Try again."
	}
	if eff[client.ID] == store.AppDisabled {
		a.logSignIn(r, store.SignIn{User: cur.user, Method: store.SignInApp, ClientID: client.ID,
			Reason: store.ReasonAppDisabled})
		return http.StatusForbidden, cur.user.Organisation + " has turned off " + client.Name +
			" for your account. Ask one of its admins if you need it."
	}
	return 0, ""
}

func withoutOpenID(s []string) []string {
	return slices.DeleteFunc(slices.Clone(s), func(x string) bool { return x == "openid" })
}

// callbackURL hands the finished request back to zitadel/oidc, which sends
// the code to the app.
const expiredMessage = "This sign-in link has expired. Go back to the app and try again."

// writeExpired answers a sign-in whose request from the app has expired
// (someone left the page open too long). With "restart", the app's address:
// the web UI goes there, and the app, finding nobody signed in, starts a new
// sign-in. Without it (the app is unknown or gone, or isn't a web address),
// the page says to go back to the app.
func (a *API) writeExpired(w http.ResponseWriter, r *http.Request, authRequestID string) {
	body := map[string]any{"error": "flow_expired", "message": expiredMessage}
	if restart := a.restartURL(r.Context(), authRequestID); restart != "" {
		body["restart"] = restart
	}
	writeJSON(w, http.StatusGone, body)
}

// restartURL is the home page of the app an auth request came from: the
// origin of its redirect URI, which the app registered, so it can't be used
// to send people anywhere else. Empty if the app is unknown or retired, the
// redirect URI isn't on the app's registered list any more, or it isn't
// https (http only for localhost, in development).
func (a *API) restartURL(ctx context.Context, authRequestID string) string {
	if authRequestID == "" {
		return ""
	}
	clientID, redirectURI, err := a.store.ExpiredAuthRequestApp(ctx, authRequestID)
	if err != nil {
		return ""
	}
	client, err := a.store.ClientByID(ctx, clientID)
	if err != nil || client.RetiredAt != nil || !slices.Contains(client.RedirectURIs, redirectURI) {
		return ""
	}
	u, err := url.Parse(redirectURI)
	if err != nil || u.Host == "" {
		return ""
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/"
}

func (a *API) callbackURL(id string) string {
	return a.cfg.Issuer + "/authorize/callback?id=" + url.QueryEscape(id)
}

// denyURL sends an OAuth error (access_denied, login_required…) to the app.
func (a *API) denyURL(id, reason string) string {
	return a.cfg.Issuer + "/authorize/deny?id=" + url.QueryEscape(id) + "&error=" + url.QueryEscape(reason)
}

func (a *API) respondNext(w http.ResponseWriter, r *http.Request, cur *current, authRequestID string) {
	res, status, msg := a.next(r, cur, authRequestID)
	if res == nil {
		if status == http.StatusForbidden && cur != nil && a.writeAppRefused(w, r, cur, authRequestID, msg) {
			return
		}
		if msg == expiredMessage {
			// They'd just picked or signed in to an account (a POST): when the
			// app sends them back, carry on as it rather than asking again.
			if r.Method == http.MethodPost && cur != nil {
				a.rememberChoice(w, r, cur, authRequestID)
			}
			a.writeExpired(w, r, authRequestID)
			return
		}
		writeError(w, status, "flow_error", msg)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// GET /api/flow?authRequestID=…: what the web UI should show now.
func (a *API) flow(w http.ResponseWriter, r *http.Request) {
	authRequestID := r.URL.Query().Get("authRequestID")
	cur := a.current(r)
	if c := a.useHintedAccount(w, r, authRequestID); c != nil {
		cur = c
	} else {
		a.resumeChoice(w, r, cur, authRequestID)
	}
	a.respondNext(w, r, cur, authRequestID)
}

// resumeCookie: "<session ID> <client ID>", for a few minutes after an app's
// sign-in expired just as someone chose an account (or signed in) for it.
const resumeCookie = "keston_id_resume"

// rememberChoice: the sign-in request expired as they acted on it. The app
// starts a new one (restart); resumeChoice then carries on as the same
// account without asking which again.
func (a *API) rememberChoice(w http.ResponseWriter, r *http.Request, cur *current, authRequestID string) {
	clientID, _, err := a.store.ExpiredAuthRequestApp(r.Context(), authRequestID)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: resumeCookie, Value: cur.session.ID + " " + clientID, Path: "/api/", HttpOnly: true,
		Secure: a.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode, MaxAge: 300})
}

// resumeChoice: the app's new sign-in after rememberChoice. If it's the same
// app and that account is still the active one, it counts as chosen. Used
// once, then forgotten.
func (a *API) resumeChoice(w http.ResponseWriter, r *http.Request, cur *current, authRequestID string) {
	c, err := r.Cookie(resumeCookie)
	if err != nil || authRequestID == "" {
		return
	}
	ar, err := a.store.AuthRequestByID(r.Context(), authRequestID)
	sessionID, clientID, _ := strings.Cut(c.Value, " ")
	if err != nil || ar.ClientID != clientID {
		return // Another app's sign-in: leave it for the right one.
	}
	http.SetCookie(w, &http.Cookie{Name: resumeCookie, Value: "", Path: "/api/", HttpOnly: true,
		Secure: a.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode, MaxAge: -1})
	if !ar.AccountChosen && !slices.Contains(ar.Prompt, "select_account") && cur != nil && cur.session.ID == sessionID {
		_ = a.store.ChooseAccount(r.Context(), ar.ID)
	}
}

// useHintedAccount: when an app suggests an account (login_hint, e.g. the
// one you're using in the Keston app you came from) and it's signed in to
// this browser, carry on as it without asking which account. It becomes the
// active account. Not when the app asks to choose (prompt=select_account).
func (a *API) useHintedAccount(w http.ResponseWriter, r *http.Request, authRequestID string) *current {
	if authRequestID == "" {
		return nil
	}
	ar, err := a.store.AuthRequestByID(r.Context(), authRequestID)
	if err != nil || ar.LoginHint == "" || ar.AccountChosen || slices.Contains(ar.Prompt, "select_account") {
		return nil
	}
	all := a.signedIn(r)
	for i, c := range all {
		if !hintMatches(ar.LoginHint, c.user) {
			continue
		}
		// In the organisation the hint names, if any.
		a.useHintedOrganisation(r, c, ar.LoginHint)
		tokens := []string{c.token}
		for j, other := range all {
			if j != i {
				tokens = append(tokens, other.token)
			}
		}
		a.writeTokens(w, tokens)
		_ = a.store.ChooseAccount(r.Context(), ar.ID)
		return c
	}
	return nil
}

// POST /api/sign-in
func (a *API) signIn(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email         string `json:"email"`
		Password      string `json:"password"`
		AuthRequestID string `json:"authRequestID"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Email = strings.TrimSpace(body.Email)
	if body.Email == "" {
		writeFieldError(w, "email", "Enter your email address")
		return
	}
	if body.Password == "" {
		writeFieldError(w, "password", "Enter your password")
		return
	}
	ctx := r.Context()
	user, err := a.store.UserByEmail(ctx, body.Email)
	if err != nil {
		if !isNotFound(err) {
			serverError(w, r, err)
			return
		}
		secret.DummyCheck(body.Password)
		a.logSignIn(r, store.SignIn{Email: body.Email, Method: store.SignInPassword, AuthRequestID: body.AuthRequestID,
			Reason: store.ReasonUnknownUser})
		writeFieldError(w, "password", "Incorrect email or password")
		return
	}
	if user.LockedUntil != nil && user.LockedUntil.After(time.Now()) {
		a.logSignIn(r, store.SignIn{User: user, Method: store.SignInPassword, AuthRequestID: body.AuthRequestID,
			Reason: store.ReasonLocked})
		writeError(w, http.StatusTooManyRequests, "locked",
			"Too many attempts. Wait 15 minutes, or reset your password.")
		return
	}
	// Support accounts have no password: they're only opened by Keston staff
	// from their own account (see SupportSignIn).
	if user.IsSupport() {
		secret.DummyCheck(body.Password)
		a.logSignIn(r, store.SignIn{User: user, Method: store.SignInPassword, AuthRequestID: body.AuthRequestID,
			Reason: store.ReasonSupportAccount})
		writeFieldError(w, "password", "Incorrect email or password")
		return
	}
	ok, err := secret.CheckPassword(user.PasswordHash, body.Password)
	if err != nil {
		serverError(w, r, err)
		return
	}
	// Right password, but their organisation isn't verified yet: say so
	// (only to someone who proved who they are).
	if ok && user.Status == "active" && !user.OrganisationVerified {
		a.logSignIn(r, store.SignIn{User: user, Method: store.SignInPassword, AuthRequestID: body.AuthRequestID,
			Reason: store.ReasonUnverifiedOrg})
		writeUnverified(w)
		return
	}
	if !ok || !user.Usable() {
		_ = a.store.RecordLogin(ctx, user.ID, false)
		why := store.ReasonWrongPassword
		if ok {
			why = failReason(user)
		}
		a.logSignIn(r, store.SignIn{User: user, Method: store.SignInPassword, AuthRequestID: body.AuthRequestID,
			Reason: why})
		writeFieldError(w, "password", "Incorrect email or password")
		return
	}
	a.logSignIn(r, store.SignIn{User: user, Method: store.SignInPassword, AuthRequestID: body.AuthRequestID,
		Success: true})
	// Without MFA: straight to required actions, if any (next() settles
	// the stage, and runs signedInFully once there are none). With MFA (an
	// authenticator app or a passkey), that comes first and resets the
	// failed-login counter only once MFA succeeds.
	stage := store.StageActions
	hasMFA, err := a.store.HasMFA(ctx, user)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if hasMFA {
		stage = store.StagePassword
	} else {
		_ = a.store.RecordLogin(ctx, user.ID, true)
	}
	token, sess, err := a.store.CreateSession(ctx, user.ID, stage, []string{"pwd"}, r.UserAgent(), clientip.From(r),
		a.cfg.SessionTTL)
	if err != nil {
		serverError(w, r, err)
		return
	}
	// Added to this browser's signed-in accounts, as the active one.
	a.addSession(w, r, token, user.ID)
	if body.AuthRequestID != "" {
		_ = a.store.ChooseAccount(ctx, body.AuthRequestID)
	}
	a.respondNext(w, r, &current{session: sess, user: user, token: token}, body.AuthRequestID)
}

// POST /api/mfa: a code from an authenticator app, or a backup code.
func (a *API) mfa(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code          string `json:"code"`
		Kind          string `json:"kind"` // "app" (default) or "backup"
		AuthRequestID string `json:"authRequestID"`
	}
	if !decode(w, r, &body) {
		return
	}
	cur := a.current(r)
	if cur == nil || cur.session.Stage != store.StagePassword {
		writeError(w, http.StatusUnauthorized, "signed_out", "Sign in again to continue.")
		return
	}
	ctx := r.Context()
	logMethod := store.SignInMFA
	if body.Kind == "backup" {
		logMethod = store.SignInBackupCode
	}
	if cur.user.LockedUntil != nil && cur.user.LockedUntil.After(time.Now()) {
		a.logSignIn(r, store.SignIn{User: cur.user, Method: logMethod, AuthRequestID: body.AuthRequestID,
			Reason: store.ReasonLocked})
		writeError(w, http.StatusTooManyRequests, "locked", "Too many attempts. Wait 15 minutes and try again.")
		return
	}
	code := strings.ReplaceAll(strings.TrimSpace(body.Code), " ", "")
	ok := false
	method := "otp"
	if body.Kind == "backup" {
		method = "backup"
		used, err := a.store.UseBackupCode(ctx, cur.user.ID, secret.Hash(normaliseBackup(code)))
		if err != nil {
			serverError(w, r, err)
			return
		}
		ok = used
	} else if cur.user.TOTPEnabled && cur.user.TOTPSecret != nil {
		key, err := a.store.Box.Open(cur.user.TOTPSecret)
		if err != nil {
			serverError(w, r, err)
			return
		}
		ok = totp.Validate(code, string(key))
	}
	if !ok {
		_ = a.store.RecordLogin(ctx, cur.user.ID, false)
		a.logSignIn(r, store.SignIn{User: cur.user, Method: logMethod, AuthRequestID: body.AuthRequestID,
			Reason: store.ReasonMFAFailed})
		field := "code"
		msg := "That code didn't work. Check it and try again."
		if body.Kind == "backup" {
			msg = "That backup code didn't work, or has been used."
		}
		writeFieldError(w, field, msg)
		return
	}
	_ = a.store.RecordLogin(ctx, cur.user.ID, true)
	a.logSignIn(r, store.SignIn{User: cur.user, Method: logMethod, AuthRequestID: body.AuthRequestID, Success: true})
	sess, err := a.store.VerifySession(ctx, cur.session.ID, method)
	if err != nil {
		serverError(w, r, err)
		return
	}
	cur.session = sess
	a.respondNext(w, r, cur, body.AuthRequestID)
}

func normaliseBackup(code string) string {
	return strings.ToLower(strings.ReplaceAll(code, "-", ""))
}

// POST /api/consent: Allow, with the optional scopes left ticked.
func (a *API) consent(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AuthRequestID string   `json:"authRequestID"`
		Scopes        []string `json:"scopes"`
	}
	if !decode(w, r, &body) {
		return
	}
	cur := a.current(r)
	if cur == nil || cur.session.Stage != store.StageVerified {
		writeError(w, http.StatusUnauthorized, "signed_out", "Sign in again to continue.")
		return
	}
	ctx := r.Context()
	ar, err := a.store.AuthRequestByID(ctx, body.AuthRequestID)
	if err != nil || ar.Done {
		a.writeExpired(w, r, body.AuthRequestID)
		return
	}
	client, err := a.store.ClientByID(ctx, ar.ClientID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if client.RetiredAt != nil {
		writeError(w, http.StatusGone, "flow_error", "This app is no longer registered with Keston ID.")
		return
	}
	actions, err := a.settle(ctx, cur, store.SignInContext{IP: clientip.From(r), ClientID: client.ID})
	if err != nil {
		serverError(w, r, err)
		return
	}
	if len(actions) > 0 {
		a.respondNext(w, r, cur, ar.ID)
		return
	}
	if status, msg := a.checkAppAccess(r, cur, client); status != 0 {
		if status == http.StatusForbidden && a.writeAppRefused(w, r, cur, ar.ID, msg) {
			return
		}
		writeError(w, status, "flow_error", msg)
		return
	}
	// What the app asked for and must have, plus the optional ones still ticked.
	granted := intersect(ar.Scopes, client.RequiredScopes)
	granted = append(granted, intersect(intersect(ar.Scopes, client.OptionalScopes), body.Scopes)...)
	if slices.Contains(ar.Scopes, "openid") && !slices.Contains(granted, "openid") {
		granted = append([]string{"openid"}, granted...)
	}
	if err := a.store.SaveGrant(ctx, cur.user.ID, client.ID, granted); err != nil {
		serverError(w, r, err)
		return
	}
	if err := a.store.CompleteAuthRequest(ctx, ar.ID, cur.session, granted); err != nil {
		serverError(w, r, err)
		return
	}
	a.logSignIn(r, store.SignIn{User: cur.user, Method: store.SignInApp, ClientID: client.ID, Success: true})
	writeJSON(w, http.StatusOK, flowResponse{Step: "redirect", Redirect: a.callbackURL(ar.ID)})
}

var _ = store.ErrNotFound

// rulesFor: the organisation's password rules, when a new password is among the actions.
func (a *API) rulesFor(ctx context.Context, cur *current, actions []string) []policy.Rule {
	if !slices.Contains(actions, ActionPassword) {
		return nil
	}
	return a.store.PolicyFor(ctx, cur.user.OrganisationID).Rules()
}

// graceFor: when MFA is among the actions and can still be put off, until when.
func (a *API) graceFor(ctx context.Context, cur *current, actions []string) *time.Time {
	if !slices.Contains(actions, ActionMFA) {
		return nil
	}
	return a.mfaGraceUntil(ctx, cur)
}

// optionalFor: when MFA is among the actions, whether it's only suggested.
func (a *API) optionalFor(ctx context.Context, cur *current, actions []string) bool {
	return slices.Contains(actions, ActionMFA) && a.mfaOptional(ctx, cur)
}
