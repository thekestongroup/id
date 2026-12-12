// Package server puts Keston ID together: zitadel/oidc's endpoints, the web
// UI's JSON API, the web UI itself and health checks.
package server

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"

	"github.com/thekestongroup/id/internal/adminapi"
	"github.com/thekestongroup/id/internal/api"
	"github.com/thekestongroup/id/internal/config"
	"github.com/thekestongroup/id/internal/db"
	"github.com/thekestongroup/id/internal/oidcstore"
	"github.com/thekestongroup/id/internal/principal"
	"github.com/thekestongroup/id/internal/samlidp"
	"github.com/thekestongroup/id/internal/store"
	"github.com/thekestongroup/id/kit/auth"
)

func New(cfg *config.Config, st *store.Store, storage *oidcstore.Storage, webFS fs.FS) (http.Handler, error) {
	opts := []op.Option{op.WithLogger(slog.Default())}
	if cfg.Insecure {
		opts = append(opts, op.WithAllowInsecure())
	}
	provider, err := op.NewProvider(&op.Config{
		CryptoKey:                cfg.SecretKey,
		DefaultLogoutRedirectURI: "/signed-out",
		CodeMethodS256:           true,
		AuthMethodPost:           true,
		GrantTypeRefreshToken:    true,
		// Signing out of Keston ID signs out of apps: see oidcstore.EndSession.
		BackChannelLogoutSupported:        true,
		BackChannelLogoutSessionSupported: true,
		SupportedUILocales:                []language.Tag{language.BritishEnglish},
		SupportedScopes:                   []string{"openid", "profile", "email", "phone", "keston.profile", "offline_access"},
		SupportedClaims: []string{"sub", "aud", "exp", "iat", "iss", "auth_time", "nonce", "acr", "amr", "c_hash",
			"at_hash", "name", "preferred_username", "email", "email_verified", "organisation", "updated_at", "picture"},
	}, storage, op.StaticIssuer(cfg.Issuer), opts...)
	if err != nil {
		return nil, err
	}

	a := api.New(st, cfg, storage.EndSession)
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.Recoverer, requestLog, securityHeaders)

	// Liveness and readiness for docker / the load balancer / Kubernetes / Keston status.
	r.With(statusCORS).Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	r.With(statusCORS).Options("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	r.With(statusCORS).Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := storage.Health(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	r.With(statusCORS).Options("/readyz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	r.Mount("/api", a.Routes())

	// SAML 2.0 sign-in for organisations' SAML apps (internal/samlidp).
	saml := samlidp.New(st, cfg, a.ActiveSessionID)
	saml.SetEndSession(a.EndBrowserSession)
	if err := db.WithLock(context.Background(), st.DB, 4_441_950, func() error {
		return saml.EnsureCertificate(context.Background())
	}); err != nil {
		return nil, err
	}
	r.Mount("/saml", saml.Routes())
	r.Post("/csp-report", cspReport)
	// Opening a Keston support account, from Keston Admin.
	r.Get("/support-sign-in", a.SupportSignIn)

	// Profile pictures, for Keston ID, Keston Admin and apps (the userinfo
	// "picture" claim). The ?v= in their URLs changes with the picture, so
	// they can be cached for a long time.
	r.Get("/pictures/{userID}", func(w http.ResponseWriter, r *http.Request) {
		data, contentType, err := st.Picture(r.Context(), chi.URLParam(r, "userID"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Write(data)
	})

	// Keston ID's API, /v1: the same endpoints for every app. Keston Admin
	// reaches it directly (KESTON_ID_API_ORIGINS lets its site call it; locally,
	// at admin.keston.localhost/api/… through Caddy), the account
	// pages here with the session cookie, other apps with access tokens.
	// Tokens are checked with kit/auth like every Keston API, against Keston
	// ID's own keys (no HTTP round trip to itself).
	ownKeys := auth.KeysFunc(func(ctx context.Context) ([]jose.JSONWebKey, error) {
		keys, err := storage.KeySet(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]jose.JSONWebKey, len(keys))
		for i, k := range keys {
			out[i] = jose.JSONWebKey{Key: k.Key(), KeyID: k.ID(), Algorithm: string(k.Algorithm()), Use: k.Use()}
		}
		return out, nil
	})
	verifier := auth.NewVerifier(cfg.Issuer, auth.AudienceKestonID, ownKeys)
	admin := adminapi.New(st, cfg.Issuer)
	admin.SetSAML(saml)
	admin.SetEndSession(storage.EndSession)
	r.Route("/v1", func(r chi.Router) {
		// Other sites (Keston Admin) calling directly, with a token: see cors.go.
		r.Use(apiCORS(cfg.APIOrigins))
		// Self-service sign-up: no sign-in (rate limited).
		r.Mount("/public", admin.PublicRoutes())
		// Apps' own servers, with their client ID and secret.
		r.Mount("/app", a.AppRoutes())
		r.Group(func(r chi.Router) {
			r.Use(principal.Middleware(st, verifier, a.CookieSession))
			r.Mount("/me", a.MeRoutes())
			r.Mount("/", admin.Routes())
		})
	})

	// Cancel on the consent prompt, or prompt=none that needs interaction:
	// send the OAuth error back to the app.
	r.Get("/authorize/deny", func(w http.ResponseWriter, r *http.Request) {
		authReq, err := storage.AuthRequestByID(r.Context(), r.URL.Query().Get("id"))
		if err != nil {
			op.AuthRequestError(w, r, nil, err, provider)
			return
		}
		var reason error
		switch r.URL.Query().Get("error") {
		case "login_required":
			reason = oidc.ErrLoginRequired()
		case "consent_required":
			e := oidc.ErrInteractionRequired()
			e.ErrorType = "consent_required" // the library has no constructor for it
			reason = e
		default:
			reason = oidc.ErrAccessDenied().WithDescription("The user didn't allow access.")
		}
		_ = storage.DeleteAuthRequest(r.Context(), authReq.GetID())
		op.AuthRequestError(w, r, authReq, reason, provider)
	})

	// Signing out of an app through end_session also signs the browser out
	// of Keston ID.
	oidcHandler := http.Handler(provider)
	r.HandleFunc("/end_session", func(w http.ResponseWriter, r *http.Request) {
		a.EndBrowserSession(w, r)
		oidcHandler.ServeHTTP(w, r)
	})

	// OIDC: discovery, /authorize (+ /authorize/callback), /oauth/token,
	// /userinfo, /keys, /revoke, /oauth/introspect.
	for _, p := range []string{"/.well-known/*", "/authorize", "/authorize/callback", "/oauth/*", "/userinfo",
		"/keys", "/revoke"} {
		r.Handle(p, oidcHandler)
	}

	// Everything else is the web UI.
	if cfg.DevWebURL != "" {
		target, err := url.Parse(cfg.DevWebURL)
		if err != nil {
			return nil, err
		}
		r.Handle("/*", httputil.NewSingleHostReverseProxy(target))
	} else {
		r.Handle("/*", spa(webFS))
	}
	return r, nil
}

// spa serves built files, and index.html for the UI's own routes.
func spa(files fs.FS) http.Handler {
	fileServer := http.FileServerFS(files)
	index, err := fs.ReadFile(files, "index.html")
	if err != nil {
		index = []byte("Keston ID: the web UI hasn't been built. Run pnpm build in web/.")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" && name != "index.html" {
			if _, err := fs.Stat(files, name); err == nil {
				if strings.HasPrefix(name, "assets/") {
					// Hashed file names: safe to cache for a year.
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			} else if !errors.Is(err, fs.ErrNotExist) || path.Ext(name) != "" {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(index)
	})
}

func isStatusOrigin(origin string) bool {
	if origin == "https://status.keston.co" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Path != "" {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1"
}

// statusCORS allows Keston Status (status.keston.co) to read /healthz and
// /readyz status codes without cookies or credentials.
func statusCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if isStatusOrigin(origin) {
			h := w.Header()
			h.Add("Vary", "Origin")
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		// The sign-in pages must never be framed (clickjacking).
		h.Set("X-Frame-Options", "DENY")
		// SAML sign-in answers with a page that posts to the app and submits
		// itself with an inline script, so it cannot meet the strict policy; it
		// is only kept from being framed.
		if strings.HasPrefix(r.URL.Path, "/saml/") {
			h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		} else {
			h.Set("Content-Security-Policy", csp)
		}
		next.ServeHTTP(w, r)
	})
}

// csp is the policy for Keston ID's own pages: scripts, styles and requests
// only from this origin, no plugins, no inline script. Images may also come
// from any https:// address, for the logo of the app someone is signing in
// to (set by its admins in Keston Admin, https only); the page loads it with
// no referrer. Cloudflare Turnstile (the bot check on creating an account
// and resetting a password) loads its script and frame from
// challenges.cloudflare.com. Violations are POSTed to /csp-report and logged.
const csp = "default-src 'none'; script-src 'self' https://challenges.cloudflare.com; style-src 'self'; " +
	"img-src 'self' data: blob: https:; frame-src https://challenges.cloudflare.com; " +
	"font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; " +
	"base-uri 'none'; object-src 'none'; frame-ancestors 'none'; report-uri /csp-report"

// cspReport logs a browser's report of something the policy blocked.
func cspReport(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
	slog.Warn("csp violation", "report", string(body), "request_id", middleware.GetReqID(r.Context()))
	w.WriteHeader(http.StatusNoContent)
}

func requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			return
		}
		slog.Info("request", "method", r.Method, "path", r.URL.Path, "status", ww.Status(),
			"duration_ms", time.Since(start).Milliseconds(), "request_id", middleware.GetReqID(r.Context()))
	})
}
