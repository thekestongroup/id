package api

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/thekestongroup/id/internal/clientip"
	"github.com/thekestongroup/id/internal/legal"
	kmail "github.com/thekestongroup/id/internal/mail"
	"github.com/thekestongroup/id/internal/policy"
	"github.com/thekestongroup/id/internal/profile"
	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

// Personal accounts: anyone can create one with their own email address
// (confirmed with a code), and reset its password by email. Organisation
// accounts are made by their organisation, which also resets their
// passwords.
//
// Neither flow reveals whether an address has an account: the same answers
// come back either way, and the email says what happened.

func (a *API) personalRoutes(r chi.Router) {
	starts := newLimiter(10, time.Hour) // per address, on this replica
	checks := newLimiter(30, 10*time.Minute)
	r.Get("/public-settings", a.publicSettings)
	r.With(starts.middleware).Post("/sign-up/start", a.signUpStart)
	r.With(checks.middleware).Post("/sign-up/verify", a.signUpVerify)
	r.With(checks.middleware).Post("/sign-up/complete", a.signUpComplete)
	// Checked as they type (after a pause), so more than the other checks.
	handles := newLimiter(300, 10*time.Minute)
	r.With(handles.middleware).Get("/handle-available", a.publicHandleAvailable)
	r.With(starts.middleware).Post("/password-reset/start", a.resetStart)
	r.With(checks.middleware).Post("/password-reset/verify", a.resetVerify)
	r.With(checks.middleware).Post("/password-reset/complete", a.resetComplete)
}

// GET /api/public-settings: what the sign-in pages need before anyone signs in.
func (a *API) publicSettings(w http.ResponseWriter, r *http.Request) {
	site := ""
	if a.cfg.Turnstile.Enabled() {
		site = a.cfg.Turnstile.SiteKey
	}
	// The rules a personal account's password must meet (shown as it's typed).
	rules := []policy.Rule{}
	if orgID, err := a.store.PersonalOrganisationID(r.Context()); err == nil {
		rules = a.store.PolicyFor(r.Context(), orgID).Rules()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"personalSignUp":   a.cfg.PersonalSignUp,
		"turnstileSiteKey": site,
		"passwordRules":    rules,
		"termsUrl":         legal.TermsURL,
		"privacyUrl":       legal.PrivacyURL,
	})
}

// Codes per address per hour (any replica), so no one can flood an inbox.
const codesPerHour = 5

type startBody struct {
	Email          string `json:"email"`
	TurnstileToken string `json:"turnstileToken"`
}

// startChecks: the feature is on, the address looks like one, the bot check
// passed and the address hasn't had too many codes. Returns the address.
func (a *API) startChecks(w http.ResponseWriter, r *http.Request, body startBody) (string, bool) {
	if !a.cfg.PersonalSignUp {
		writeError(w, http.StatusNotFound, "not_available", "This isn't available yet.")
		return "", false
	}
	email, ok := personalEmail(body.Email)
	if !ok {
		writeFieldError(w, "email", "Enter an email address, like name@example.com")
		return "", false
	}
	if !a.cfg.Turnstile.Check(r.Context(), body.TurnstileToken, clientip.From(r)) {
		writeError(w, http.StatusBadRequest, "bot_check", "We couldn't check you're not a robot. Try again.")
		return "", false
	}
	n, err := a.store.RecentChallenges(r.Context(), email, time.Now().Add(-time.Hour))
	if err != nil {
		serverError(w, r, err)
		return "", false
	}
	if n >= codesPerHour {
		writeError(w, http.StatusTooManyRequests, "too_many",
			"We've sent several codes to this address. Wait an hour, then try again.")
		return "", false
	}
	return email, true
}

// personalEmail: a plain address (no display name), lower-cased domain.
func personalEmail(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 254 || strings.ContainsAny(raw, " <>\"\r\n") {
		return "", false
	}
	addr, err := mail.ParseAddress(raw)
	if err != nil || addr.Address != raw {
		return "", false
	}
	at := strings.LastIndex(raw, "@")
	domain := strings.ToLower(raw[at+1:])
	if !strings.Contains(domain, ".") || strings.HasSuffix(domain, ".invalid") {
		return "", false
	}
	return raw[:at+1] + domain, true
}

// orgDomain: the address is at a domain an organisation has verified, so it
// belongs to that organisation's accounts.
func (a *API) orgDomain(ctx context.Context, email string) (*store.Organisation, bool) {
	org, err := a.store.OrganisationByDomain(ctx, email[strings.LastIndex(email, "@")+1:])
	return org, err == nil && !org.IsPersonal
}

// newCode is six random digits.
func newCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// send sends an email, logging (not returning) failures for notices.
func (a *API) send(ctx context.Context, m kmail.Message) error {
	sender := a.cfg.Mail
	if sender == nil {
		sender = kmail.Log{}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err := sender.Send(ctx, m)
	if err != nil {
		slog.Error("email not sent", "to", m.To, "subject", m.Subject, "err", err)
	}
	return err
}

// ── Creating a personal account ──────────────────────────────────────────

// POST /api/sign-up/start {email, turnstileToken}: email a code. If the
// address already has an account, that email says so instead (and the code
// page works the same, but no code will do).
func (a *API) signUpStart(w http.ResponseWriter, r *http.Request) {
	var body startBody
	if !decode(w, r, &body) {
		return
	}
	email, ok := a.startChecks(w, r, body)
	if !ok {
		return
	}
	ctx := r.Context()
	if org, ok := a.orgDomain(ctx, email); ok {
		writeFieldError(w, "email", "This address is part of "+org.Name+". Sign in with the account "+org.Name+
			" gave you, or use a personal email address.")
		return
	}
	code := newCode()
	msg := kmail.SignUpCode(email, code, a.cfg.Issuer)
	if _, err := a.store.UserByEmail(ctx, email); err == nil {
		code = newCode() // stored, never sent
		msg = kmail.AlreadyRegistered(email, a.cfg.Issuer)
	} else if !isNotFound(err) {
		serverError(w, r, err)
		return
	}
	id, err := a.store.CreateEmailChallenge(ctx, store.ChallengeSignUp, email, nil, code, clientip.From(r))
	if err != nil {
		serverError(w, r, err)
		return
	}
	if err := a.send(ctx, msg); err != nil {
		writeError(w, http.StatusBadGateway, "not_sent", "We couldn't send the email. Try again in a minute.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challengeId": id})
}

type verifyBody struct {
	ChallengeID string `json:"challengeId"`
	Code        string `json:"code"`
}

func (a *API) verifyCode(w http.ResponseWriter, r *http.Request, purpose string) {
	var body verifyBody
	if !decode(w, r, &body) {
		return
	}
	code := strings.Join(strings.Fields(body.Code), "")
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		writeFieldError(w, "code", "Enter the 6-digit code from the email")
		return
	}
	_, err := a.store.VerifyEmailChallenge(r.Context(), body.ChallengeID, purpose, code)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, store.ErrWrongCode):
		writeFieldError(w, "code", "That code isn't right. Check the email and try again.")
	case errors.Is(err, store.ErrTooManyAttempts), errors.Is(err, store.ErrChallengeExpired):
		writeError(w, http.StatusGone, "expired", "That code has expired. Start again to get a new one.")
	default:
		if isInvalidUUID(err) {
			writeError(w, http.StatusGone, "expired", "That code has expired. Start again to get a new one.")
			return
		}
		serverError(w, r, err)
	}
}

func (a *API) signUpVerify(w http.ResponseWriter, r *http.Request) {
	a.verifyCode(w, r, store.ChallengeSignUp)
}

// POST /api/sign-up/complete {challengeId, name, handle, password,
// acceptTerms, authRequestID}: create the account and sign in to it. handle:
// their username ("": one from their email).
func (a *API) signUpComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID   string `json:"challengeId"`
		Name          string `json:"name"`
		Handle        string `json:"handle"`
		Password      string `json:"password"`
		AcceptTerms   bool   `json:"acceptTerms"`
		AuthRequestID string `json:"authRequestID"`
	}
	if !decode(w, r, &body) {
		return
	}
	ctx := r.Context()
	c, err := a.store.VerifiedChallenge(ctx, body.ChallengeID, store.ChallengeSignUp)
	if err != nil {
		if errors.Is(err, store.ErrChallengeExpired) || isInvalidUUID(err) {
			writeError(w, http.StatusGone, "expired", "This took too long. Start again to get a new code.")
			return
		}
		serverError(w, r, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if !profile.ValidName(name) {
		writeFieldError(w, "name", "Enter your name")
		return
	}
	var handle string
	if body.Handle != "" {
		check := a.checkHandle(r, body.Handle, "", c.Email)
		if !check.Available {
			writeFieldError(w, "handle", check.Message)
			return
		}
		handle = check.Handle
	}
	orgID, err := a.store.PersonalOrganisationID(ctx)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if failed := a.store.PolicyFor(ctx, orgID).Check(body.Password, username(c.Email), name); len(failed) > 0 {
		writeFieldError(w, "password", policy.Message(failed))
		return
	}
	needTerms := a.cfg.TermsVersion != "" || a.cfg.PrivacyVersion != ""
	if needTerms && !body.AcceptTerms {
		writeFieldError(w, "acceptTerms", "To create an account, agree to the terms and privacy policy")
		return
	}
	user, err := a.store.CreatePersonalAccount(ctx, c.ID, name, handle, secret.HashPassword(body.Password))
	if err != nil {
		var pgErr interface{ SQLState() string }
		if errors.As(err, &pgErr) && pgErr.SQLState() == "23505" {
			if handle != "" && a.store.HandleTaken(ctx, handle, "") {
				writeFieldError(w, "handle", "Someone else already has that username.")
				return
			}
			writeError(w, http.StatusConflict, "exists", "There's already an account with this address. Sign in instead.")
			return
		}
		if errors.Is(err, store.ErrChallengeExpired) {
			writeError(w, http.StatusGone, "expired", "This took too long. Start again to get a new code.")
			return
		}
		serverError(w, r, err)
		return
	}
	if needTerms {
		versions := map[string]string{}
		if a.cfg.TermsVersion != "" {
			versions[legal.Terms] = a.cfg.TermsVersion
		}
		if a.cfg.PrivacyVersion != "" {
			versions[legal.Privacy] = a.cfg.PrivacyVersion
		}
		if err := a.store.AcceptLegal(ctx, user.ID, versions, clientip.From(r)); err != nil {
			serverError(w, r, err)
			return
		}
	}
	slog.Info("personal account created", "user", user.ID, "ip", clientip.From(r))
	a.logSignIn(r, store.SignIn{User: user, Method: store.SignInPassword, AuthRequestID: body.AuthRequestID, Success: true})
	// Signed in straight away, as if they'd just entered their password.
	token, sess, err := a.store.CreateSession(ctx, user.ID, store.StageActions, []string{"pwd"}, r.UserAgent(),
		clientip.From(r), a.cfg.SessionTTL)
	if err != nil {
		serverError(w, r, err)
		return
	}
	// Suggest MFA once, before going on; they can skip it.
	if err := a.store.SuggestMFA(ctx, sess.ID); err != nil {
		serverError(w, r, err)
		return
	}
	sess.MFASuggested = true
	a.addSession(w, r, token, user.ID)
	if body.AuthRequestID != "" {
		_ = a.store.ChooseAccount(ctx, body.AuthRequestID)
	}
	a.respondNext(w, r, &current{session: sess, user: user, token: token}, body.AuthRequestID)
}

// ── Resetting a personal account's password ──────────────────────────────

// POST /api/password-reset/start {email, turnstileToken}: email a code if
// the address has a personal account. An organisation's address gets
// {"organisation": name} instead: its admins reset passwords.
func (a *API) resetStart(w http.ResponseWriter, r *http.Request) {
	var body startBody
	if !decode(w, r, &body) {
		return
	}
	email, ok := a.startChecks(w, r, body)
	if !ok {
		return
	}
	ctx := r.Context()
	if org, ok := a.orgDomain(ctx, email); ok {
		writeJSON(w, http.StatusOK, map[string]any{"organisation": org.Name})
		return
	}
	code := newCode()
	var userID *string
	if u, err := a.store.UserByEmail(ctx, email); err == nil {
		if !u.IsSupport() && u.Status == "active" && a.store.IsPersonal(ctx, u) {
			userID = &u.ID
		}
	} else if !isNotFound(err) {
		serverError(w, r, err)
		return
	}
	id, err := a.store.CreateEmailChallenge(ctx, store.ChallengeReset, email, userID, code, clientip.From(r))
	if err != nil {
		serverError(w, r, err)
		return
	}
	// No personal account: nothing is sent, and the page looks the same.
	if userID != nil {
		if err := a.send(ctx, kmail.ResetCode(email, code, a.cfg.Issuer)); err != nil {
			writeError(w, http.StatusBadGateway, "not_sent", "We couldn't send the email. Try again in a minute.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"challengeId": id})
}

func (a *API) resetVerify(w http.ResponseWriter, r *http.Request) {
	a.verifyCode(w, r, store.ChallengeReset)
}

// POST /api/password-reset/complete {challengeId, password}: set the new
// password. They're signed out everywhere and sign in again with it (and
// their two-step verification, if they have it).
func (a *API) resetComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID string `json:"challengeId"`
		Password    string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	ctx := r.Context()
	c, err := a.store.VerifiedChallenge(ctx, body.ChallengeID, store.ChallengeReset)
	if err != nil || c.UserID == nil {
		if err == nil || errors.Is(err, store.ErrChallengeExpired) || isInvalidUUID(err) {
			writeError(w, http.StatusGone, "expired", "This took too long. Start again to get a new code.")
			return
		}
		serverError(w, r, err)
		return
	}
	u, err := a.store.UserByID(ctx, *c.UserID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if failed := a.store.PolicyFor(ctx, u.OrganisationID).Check(body.Password, username(u.Email), u.Name); len(failed) > 0 {
		writeFieldError(w, "password", policy.Message(failed))
		return
	}
	if ok, _ := secret.CheckPassword(u.PasswordHash, body.Password); ok {
		writeFieldError(w, "password", "Choose a password you haven't used here")
		return
	}
	// Their apps are signed out too (back-channel logout), before the
	// sessions go.
	if sessions, err := a.store.SessionsForUser(ctx, u.ID); err == nil {
		for _, s := range sessions {
			a.end(ctx, s.ID)
		}
	}
	if _, err := a.store.ResetPasswordWithChallenge(ctx, c.ID, secret.HashPassword(body.Password)); err != nil {
		if errors.Is(err, store.ErrChallengeExpired) {
			writeError(w, http.StatusGone, "expired", "This took too long. Start again to get a new code.")
			return
		}
		serverError(w, r, err)
		return
	}
	slog.Info("password reset by email", "user", u.ID, "ip", clientip.From(r))
	_ = a.send(ctx, kmail.PasswordChanged(u.Email, a.cfg.Issuer))
	w.WriteHeader(http.StatusNoContent)
}

// isInvalidUUID: a challenge ID that isn't a UUID (Postgres 22P02).
func isInvalidUUID(err error) bool {
	var pgErr interface{ SQLState() string }
	return errors.As(err, &pgErr) && pgErr.SQLState() == "22P02"
}

// ── Rate limiting ────────────────────────────────────────────────────────

// limiter allows n requests per window per address, on this replica.
type limiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	seen   map[string][]time.Time
}

func newLimiter(n int, window time.Duration) *limiter {
	return &limiter{n: n, window: window, seen: map[string][]time.Time{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	recent := l.seen[key][:0]
	for _, t := range l.seen[key] {
		if now.Sub(t) < l.window {
			recent = append(recent, t)
		}
	}
	if len(recent) >= l.n {
		l.seen[key] = recent
		return false
	}
	l.seen[key] = append(recent, now)
	if len(l.seen) > 10000 {
		for k, times := range l.seen {
			kept := times[:0]
			for _, t := range times {
				if now.Sub(t) < l.window {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(l.seen, k)
			} else {
				l.seen[k] = kept
			}
		}
		for k := range l.seen {
			if len(l.seen) <= 10000 {
				break
			}
			if k != key {
				delete(l.seen, k)
			}
		}
	}
	return true
}

func (l *limiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(clientip.From(r)) {
			writeError(w, http.StatusTooManyRequests, "too_many", "Too many attempts. Wait a few minutes, then try again.")
			return
		}
		next.ServeHTTP(w, r)
	})
}
