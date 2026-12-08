//go:build e2e

package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

// Apps → an app → Settings: what the app declared, the organisation's modes,
// rules (in order) and choices; only settings the app declared.
func TestAppSettingsAdmin(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	admin := e.admin()
	app := "app" + secret.Hash(secret.Token())[:8]
	addApp(t, e, app)
	base := "/apps/" + app + "/settings"

	// Nothing declared yet.
	code, raw := e.do(admin, http.MethodGet, base, nil)
	var got struct {
		Declared *store.AppSettings `json:"declared"`
		Policies map[string]struct {
			Mode         string
			EveryoneElse bool
			Rules        []struct{ ID, Name string }
		} `json:"policies"`
		Choices map[string]string `json:"choices"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil || got.Declared != nil {
		t.Fatalf("undeclared: %d %s", code, raw)
	}
	if code, _ := e.do(admin, http.MethodPut, base+"/policies/messages.edit", map[string]any{"mode": "everyone"}); code != http.StatusNotFound {
		t.Fatalf("undeclared policy: %d", code)
	}

	decl := store.AppSettings{Policies: []store.AppPolicyDecl{{Key: "messages.edit",
		Title: store.LocalText{"en": "Editing messages"}, Question: store.LocalText{"en": "Who can edit"},
		AllowLabel: store.LocalText{"en": "Can edit"}, DenyLabel: store.LocalText{"en": "Can't edit"},
		Choices: []store.AppChoiceDecl{{Key: "messages.editWindow", Title: store.LocalText{"en": "How long"}, Default: "1h",
			Options: []store.AppChoiceOption{{Value: "1h", Label: store.LocalText{"en": "1 hour"}},
				{Value: "always", Label: store.LocalText{"en": "Always"}}}}}}}}
	if err := decl.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetAppSettings(ctx, app, &decl); err != nil {
		t.Fatal(err)
	}

	if code, raw := e.do(admin, http.MethodPut, base+"/policies/messages.edit", map[string]any{"mode": "sometimes"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("bad mode: %d %s", code, raw)
	}
	if code, raw := e.do(admin, http.MethodPut, base+"/policies/messages.edit",
		map[string]any{"mode": "custom", "everyoneElse": true}); code != http.StatusOK {
		t.Fatalf("mode: %d %s", code, raw)
	}
	var ids []string
	for _, name := range []string{"First", "Second"} {
		code, raw := e.do(admin, http.MethodPost, base+"/policies/messages.edit/rules",
			map[string]any{"name": name, "allow": false})
		var rule struct{ ID string }
		if code != http.StatusCreated || json.Unmarshal(raw, &rule) != nil {
			t.Fatalf("add %s: %d %s", name, code, raw)
		}
		ids = append(ids, rule.ID)
	}
	if code, _ := e.do(admin, http.MethodPut, base+"/policies/messages.edit/rules/order", map[string]any{"ids": ids[:1]}); code != http.StatusBadRequest {
		t.Fatalf("partial order: %d", code)
	}
	if code, raw := e.do(admin, http.MethodPut, base+"/policies/messages.edit/rules/order",
		map[string]any{"ids": []string{ids[1], ids[0]}}); code != http.StatusOK {
		t.Fatalf("order: %d %s", code, raw)
	}
	if code, _ := e.do(admin, http.MethodPut, base+"/choices/messages.editWindow", map[string]any{"value": "2h"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("not an option: %d", code)
	}
	if code, raw := e.do(admin, http.MethodPut, base+"/choices/messages.editWindow", map[string]any{"value": "always"}); code != http.StatusOK {
		t.Fatalf("choice: %d %s", code, raw)
	}
	if code, _ := e.do(admin, http.MethodDelete, base+"/policies/messages.edit/rules/"+ids[0], nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}

	code, raw = e.do(admin, http.MethodGet, base, nil)
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil {
		t.Fatalf("get: %d %s", code, raw)
	}
	p := got.Policies["messages.edit"]
	if p.Mode != "custom" || !p.EveryoneElse || len(p.Rules) != 1 || p.Rules[0].Name != "Second" ||
		got.Choices["messages.editWindow"] != "always" {
		t.Fatalf("settings: %s", raw)
	}

	// Members can't.
	member := e.user("mem", "member")
	if code, _ := e.do(member, http.MethodGet, base, nil); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("member: %d", code)
	}
}
