package turnstile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("secret") == "s" && r.Form.Get("response") == "good" && r.Form.Get("remoteip") == "203.0.113.1" {
			w.Write([]byte(`{"success":true}`))
			return
		}
		w.Write([]byte(`{"success":false}`))
	}))
	defer srv.Close()
	c := New("site", "s")
	c.endpoint, c.client = srv.URL, srv.Client()
	ctx := context.Background()
	if !c.Check(ctx, "good", "203.0.113.1") {
		t.Fatal("good token refused")
	}
	if c.Check(ctx, "bad", "203.0.113.1") || c.Check(ctx, "", "203.0.113.1") {
		t.Fatal("bad token accepted")
	}
	// Cloudflare unreachable: refused.
	c.endpoint = "http://127.0.0.1:1"
	if c.Check(ctx, "good", "203.0.113.1") {
		t.Fatal("accepted without Cloudflare")
	}
	// Not configured: no check.
	if !New("", "").Check(ctx, "", "") {
		t.Fatal("unconfigured checker refused")
	}
}
