//go:build e2e

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thekestongroup/id/internal/principal"
	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

const socialSettings = `{
	"policies": [{
		"key": "messages.edit",
		"title": {"en-GB": "Editing messages", "es": "Editar mensajes"},
		"question": "Who can edit their messages",
		"allowLabel": "Can edit", "denyLabel": "Can't edit",
		"default": false,
		"choices": [{"key": "messages.editWindow", "title": "How long they can edit for", "default": "1h",
			"options": [{"value": "15m", "label": "15 minutes"}, {"value": "1h", "label": "1 hour"}]}]
	}, {
		"key": "posts.public", "title": "Public posts", "question": "Who can post publicly",
		"allowLabel": "Can post publicly", "denyLabel": "Can't post publicly", "default": true
	}]
}`

// An app declares its settings with its client ID and secret, an
// organisation sets them, and the app asks for a person's answers with
// their access token.
func TestAppSettings(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	app := "settings-" + strings.ToLower(secret.Token()[:8])
	appSecret := secret.Token()
	if _, err := e.st.DB.Exec(ctx, `INSERT INTO clients (id, name, publisher, redirect_uris, secret_hash, native)
		VALUES ($1, $1, 'Someone Else', '{}', $2, TRUE)`, app, secret.HashPassword(appSecret)); err != nil {
		t.Fatal(err)
	}

	declare := func(id, pass, body string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, e.srv.URL+"/v1/app/settings", strings.NewReader(body))
		if id != "" {
			req.SetBasicAuth(id, pass)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := declare("", "", socialSettings); c != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", c)
	}
	if c := declare(app, "wrong", socialSettings); c != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d", c)
	}
	if c := declare(app, appSecret, `{"policies": [{"key": "Bad Key"}]}`); c != http.StatusBadRequest {
		t.Fatalf("bad key: %d", c)
	}
	bad := strings.Replace(socialSettings, `"default": "1h"`, `"default": "2h"`, 1)
	if c := declare(app, appSecret, bad); c != http.StatusBadRequest {
		t.Fatalf("default not an option: %d", c)
	}
	if c := declare(app, appSecret, socialSettings); c != http.StatusOK {
		t.Fatalf("declare: %d", c)
	}
	decl, _, err := e.st.AppSettingsFor(ctx, app)
	if err != nil || decl == nil || decl.Policy("messages.edit") == nil || decl.Choice("messages.editWindow") == nil ||
		decl.Policy("posts.public").Title["en"] != "Public posts" {
		t.Fatalf("declared: %+v, %v", decl, err)
	}

	ann, bob := e.user("ann"), e.user("bob")
	editors, err := e.st.CreateGroup(ctx, e.orgID, "Editors")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.AddGroupMember(ctx, editors.ID, ann.ID); err != nil {
		t.Fatal(err)
	}

	mine := func(u *store.User, clientID string) (int, store.ResolvedAppSettings) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/me/app-settings", nil)
		req = req.WithContext(principal.With(ctx, &principal.Caller{User: u, ClientID: clientID}))
		rec := httptest.NewRecorder()
		e.api.myAppSettings(rec, req)
		var out store.ResolvedAppSettings
		_ = json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&out)
		return rec.Code, out
	}
	if c, _ := mine(ann, ""); c != http.StatusForbidden {
		t.Fatalf("no app: %d", c)
	}
	// Nothing set: nothing said (the app's defaults).
	if c, out := mine(ann, app); c != http.StatusOK || len(out.Policies) != 0 || len(out.Choices) != 0 {
		t.Fatalf("unset: %d %+v", c, out)
	}

	// Custom: the Editors can; everyone else can't. Public posts: nobody.
	if err := e.st.SetAppPolicyMode(ctx, e.orgID, app, "messages.edit", store.AppPolicyMode{Mode: store.PolicyCustom}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SaveAppSettingRule(ctx, e.orgID, app, store.AppSettingRule{PolicyKey: "messages.edit",
		Name: "Editors", Enabled: true, Allow: true, Users: []string{}, Groups: []string{editors.ID}, IPRanges: []string{}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetAppPolicyMode(ctx, e.orgID, app, "posts.public", store.AppPolicyMode{Mode: store.PolicyNobody}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetAppSettingValue(ctx, e.orgID, app, "messages.editWindow", "15m"); err != nil {
		t.Fatal(err)
	}
	if _, out := mine(ann, app); !out.Policies["messages.edit"] || out.Policies["posts.public"] ||
		out.Choices["messages.editWindow"] != "15m" {
		t.Fatalf("ann: %+v", out)
	}
	if _, out := mine(bob, app); out.Policies["messages.edit"] {
		t.Fatalf("bob can edit: %+v", out)
	}
	// Another app sees none of it.
	if _, out := mine(ann, "admin"); len(out.Policies) != 0 || len(out.Choices) != 0 {
		t.Fatalf("other app: %+v", out)
	}
}
