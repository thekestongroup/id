package web

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type lockingRecorder struct {
	*httptest.ResponseRecorder
	locked bool
	snap   http.Header
}

func (l *lockingRecorder) WriteHeader(code int) {
	if !l.locked {
		l.snap = l.ResponseRecorder.Header().Clone()
		l.locked = true
	}
	l.ResponseRecorder.WriteHeader(code)
}

func (l *lockingRecorder) Write(b []byte) (int, error) {
	if !l.locked {
		l.WriteHeader(http.StatusOK)
	}
	return l.ResponseRecorder.Write(b)
}

func site(t *testing.T, customCSP string) http.Handler {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "assets"), 0o755)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>app</html>"), 0o644)
	os.WriteFile(filepath.Join(dir, "favicon.svg"), []byte("<svg/>"), 0o644)
	os.WriteFile(filepath.Join(dir, "assets", "app-abc.js"), []byte("console.log(1)"), 0o644)
	return Handler(Options{Dir: dir, IDURL: "https://id.example.com/", CSP: customCSP})
}

func TestHandlerAndImmutableAssets(t *testing.T) {
	h := site(t, "")
	rec := &lockingRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/assets/app-abc.js", nil))
	if rec.Code != 200 || !strings.Contains(rec.snap.Get("Cache-Control"), "immutable") {
		t.Fatalf("code=%d Cache-Control=%q", rec.Code, rec.snap.Get("Cache-Control"))
	}

	missing := httptest.NewRecorder()
	h.ServeHTTP(missing, httptest.NewRequest("GET", "/assets/missing.js", nil))
	if missing.Code != 404 {
		t.Fatalf("missing asset status=%d, want 404", missing.Code)
	}

	cfg := httptest.NewRecorder()
	h.ServeHTTP(cfg, httptest.NewRequest("GET", "/config.json", nil))
	if cfg.Body.String() != `{"apiUrl":"","idUrl":"https://id.example.com"}` || cfg.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("config=%q headers=%v", cfg.Body.String(), cfg.Header())
	}

	spa := httptest.NewRecorder()
	h.ServeHTTP(spa, httptest.NewRequest("GET", "/some/route", nil))
	if spa.Code != 200 || spa.Body.String() != "<html>app</html>" || spa.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("spa=%d %q %q", spa.Code, spa.Body.String(), spa.Header().Get("Cache-Control"))
	}
}

func TestGzipAnd304(t *testing.T) {
	h := site(t, "")
	first := httptest.NewRecorder()
	h.ServeHTTP(first, httptest.NewRequest("GET", "/assets/app-abc.js", nil))

	req304 := httptest.NewRequest("GET", "/assets/app-abc.js", nil)
	req304.Header.Set("Accept-Encoding", "gzip")
	req304.Header.Set("If-Modified-Since", first.Header().Get("Last-Modified"))
	rec304 := &lockingRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 || rec304.snap.Get("Content-Encoding") != "" {
		t.Fatalf("304 broken: code=%d body=%d enc=%q", rec304.Code, rec304.Body.Len(), rec304.snap.Get("Content-Encoding"))
	}

	reqGz := httptest.NewRequest("GET", "/assets/app-abc.js", nil)
	reqGz.Header.Set("Accept-Encoding", "gzip")
	recGz := &lockingRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(recGz, reqGz)
	zr, err := gzip.NewReader(recGz.Body)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	if string(b) != "console.log(1)" || recGz.snap.Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip body=%q enc=%q", b, recGz.snap.Get("Content-Encoding"))
	}
}

func TestCustomCSPAndReport(t *testing.T) {
	h := site(t, "default-src 'self'")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if got := rec.Header().Get("Content-Security-Policy"); got != "default-src 'self'" {
		t.Fatalf("CSP=%q", got)
	}
	rep := httptest.NewRecorder()
	h.ServeHTTP(rep, httptest.NewRequest("POST", "/csp-report", strings.NewReader(`{}`)))
	if rep.Code != http.StatusNoContent {
		t.Fatalf("csp-report=%d", rep.Code)
	}
}
