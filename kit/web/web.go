// Package web serves built Keston web apps (the SPA files in a folder):
// index.html for the app's own routes, immutable caching for hashed assets,
// /config.json for Keston ID's address, /csp-report logging, and gzip
// compression that avoids corrupting 204/304 responses.
package web

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Options configures a static SPA handler.
type Options struct {
	// Dir is the directory holding the built web app (index.html, assets/, …).
	Dir string
	// IDURL is Keston ID's public address, served in /config.json and allowed in
	// DefaultCSP's connect-src.
	IDURL string
	// CSP overrides DefaultCSP(opts.IDURL) when non-empty.
	CSP string
}

// Handler serves the app described by opts.
func Handler(opts Options) http.Handler {
	config, _ := json.Marshal(map[string]string{"idUrl": strings.TrimRight(opts.IDURL, "/"), "apiUrl": ""})
	policy := opts.CSP
	if policy == "" {
		policy = DefaultCSP(opts.IDURL)
	}
	return gzipped(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/csp-report" {
			body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
			slog.Warn("csp violation", "report", string(body))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", policy)

		p := path.Clean("/" + r.URL.Path)
		switch {
		case p == "/config.json":
			h.Set("Content-Type", "application/json")
			h.Set("Cache-Control", "no-store")
			_, _ = w.Write(config)
			return
		case p == "/sw.js" || p == "/manifest.webmanifest":
			if p == "/manifest.webmanifest" {
				h.Set("Content-Type", "application/manifest+json")
			}
			if serveFile(w, r, filepath.Join(opts.Dir, filepath.FromSlash(p)), "no-cache") {
				return
			}
			http.NotFound(w, r)
			return
		case strings.HasPrefix(p, "/assets/"):
			if serveFile(w, r, filepath.Join(opts.Dir, filepath.FromSlash(p)), "public, max-age=31536000, immutable") {
				return
			}
			http.NotFound(w, r)
			return
		}
		if p != "/" && p != "/index.html" && serveFile(w, r, filepath.Join(opts.Dir, filepath.FromSlash(p)), "") {
			return
		}
		serveFile(w, r, filepath.Join(opts.Dir, "index.html"), "no-cache")
	}))
}

// DefaultCSP returns the baseline Content-Security-Policy for Keston web apps.
func DefaultCSP(idURL string) string {
	id := "https:"
	if u, err := url.Parse(idURL); err == nil && u.Scheme != "" && u.Host != "" {
		id = u.Scheme + "://" + u.Host
	}
	return "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob: https:; " +
		"font-src 'self'; connect-src 'self' " + id + "; manifest-src 'self'; worker-src 'self'; form-action 'self'; " +
		"base-uri 'none'; object-src 'none'; frame-ancestors 'none'; report-uri /csp-report"
}

func serveFile(w http.ResponseWriter, r *http.Request, name, cacheControl string) bool {
	f, err := os.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		return false
	}
	if ct := mime.TypeByExtension(filepath.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if cacheControl != "" {
		w.Header().Set("Cache-Control", cacheControl)
	}
	http.ServeContent(w, r, name, st.ModTime(), f)
	return true
}

type gzipWriter struct {
	http.ResponseWriter
	gz         *gzip.Writer
	wroteBody  bool
	skipGzip   bool
	headerSent bool
}

func (g *gzipWriter) Write(b []byte) (int, error) {
	if !g.headerSent {
		g.WriteHeader(http.StatusOK)
	}
	if g.skipGzip {
		return g.ResponseWriter.Write(b)
	}
	g.wroteBody = true
	return g.gz.Write(b)
}

func (g *gzipWriter) WriteHeader(code int) {
	if g.headerSent {
		return
	}
	g.headerSent = true
	if code == http.StatusNoContent || code == http.StatusNotModified || code < 200 {
		g.skipGzip = true
		g.ResponseWriter.WriteHeader(code)
		return
	}
	h := g.Header()
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	h.Add("Vary", "Accept-Encoding")
	g.ResponseWriter.WriteHeader(code)
}

func gzipped(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") || r.Method == http.MethodHead ||
			!compressible(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		gz := gzip.NewWriter(w)
		gw := &gzipWriter{ResponseWriter: w, gz: gz}
		defer func() {
			if gw.wroteBody && !gw.skipGzip {
				_ = gz.Close()
			}
		}()
		next.ServeHTTP(gw, r)
	})
}

func compressible(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case "", ".html", ".js", ".css", ".json", ".svg", ".txt", ".map":
		return true
	}
	return false
}
