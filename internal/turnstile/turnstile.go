// Package turnstile checks Cloudflare Turnstile tokens: the bot check on
// pages anyone can use without signing in (creating an account, resetting
// a password). It is one small HTTP call, so replacing it with another
// check means replacing this package only.
package turnstile

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Checker struct {
	// Public: the page needs it to show the widget.
	SiteKey string
	secret  string
	client  *http.Client
	// For tests.
	endpoint string
}

// FromEnv: KESTON_ID_TURNSTILE_SITE_KEY and KESTON_ID_TURNSTILE_SECRET.
// Neither set: no check (local development and tests).
func FromEnv() *Checker {
	return New(os.Getenv("KESTON_ID_TURNSTILE_SITE_KEY"), os.Getenv("KESTON_ID_TURNSTILE_SECRET"))
}

func New(siteKey, secret string) *Checker {
	return &Checker{SiteKey: strings.TrimSpace(siteKey), secret: strings.TrimSpace(secret),
		client: &http.Client{Timeout: 10 * time.Second}}
}

// Enabled: tokens are checked (both keys are set).
func (c *Checker) Enabled() bool { return c != nil && c.SiteKey != "" && c.secret != "" }

// Check: the token from the page is valid for this visitor. Always true when
// not enabled. Fails closed: if Cloudflare can't be reached, it's false.
func (c *Checker) Check(ctx context.Context, token, ip string) bool {
	if !c.Enabled() {
		return true
	}
	if token == "" || len(token) > 2048 {
		return false
	}
	form := url.Values{"secret": {c.secret}, "response": {token}}
	if ip != "" {
		form.Set("remoteip", ip)
	}
	endpoint := c.endpoint
	if endpoint == "" {
		endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var out struct {
		Success bool `json:"success"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&out) != nil {
		return false
	}
	return out.Success
}
