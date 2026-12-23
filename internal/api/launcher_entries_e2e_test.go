//go:build e2e

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/thekestongroup/id/internal/secret"
	"github.com/thekestongroup/id/internal/store"
)

// One of Keston's own apps puts things in people's launchers: only on its own
// site, only for the people it names, and only while they can use the app.
func TestLauncherEntries(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	tag := strings.ToLower(secret.Token()[:8])
	tag = strings.NewReplacer("_", "x", "-", "x").Replace(tag)
	appSecret := secret.Token()
	add := func(name, verification string) string {
		id := name + "-" + tag
		hash := secret.HashPassword(appSecret)
		if err := e.st.UpsertClient(ctx, &store.Client{ID: id, Name: id, Publisher: "Someone", Verification: verification,
			RedirectURIs: []string{"https://" + id + ".test/callback"}, RequiredScopes: []string{"openid"},
			OptionalScopes: []string{}, PostLogoutRedirectURIs: []string{}}, &hash); err != nil {
			t.Fatal(err)
		}
		return id
	}
	app, other, outside := add("builds", "owned"), add("builds-too", "owned"), add("outside", "verified")

	send := func(method, client, pass, entry string, body any) int {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, e.srv.URL+"/v1/app/launcher/"+entry, bytes.NewReader(b))
		if client != "" {
			req.SetBasicAuth(client, pass)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	has, hasnt := e.user("entry-has"), e.user("entry-hasnt")
	entry := func(change map[string]any) map[string]any {
		m := map[string]any{"label": "Todos", "href": "https://" + app + ".test/a/1", "logoUrl": "https://" + app + ".test/emoji/1.svg", "people": []string{has.ID}}
		for k, v := range change {
			m[k] = v
		}
		return m
	}
	for name, c := range map[string]struct {
		client, pass, entry string
		body                any
		want                int
	}{
		"no credentials":        {"", "", "1", entry(nil), 401},
		"wrong secret":          {app, "wrong", "1", entry(nil), 401},
		"not one of ours":       {outside, appSecret, "1", entry(map[string]any{"href": "https://" + outside + ".test/", "logoUrl": "https://" + outside + ".test/i.svg"}), 403},
		"bad ID":                {app, appSecret, "a.b", entry(nil), 400},
		"no name":               {app, appSecret, "1", entry(map[string]any{"label": " "}), 400},
		"another site":          {app, appSecret, "1", entry(map[string]any{"href": "https://evil.test/"}), 400},
		"a site that starts so": {app, appSecret, "1", entry(map[string]any{"href": "https://" + app + ".test.evil.test/"}), 400},
		"with a user in it":     {app, appSecret, "1", entry(map[string]any{"href": "https://" + app + ".test@evil.test/"}), 400},
		"a script":              {app, appSecret, "1", entry(map[string]any{"href": "javascript:alert(1)"}), 400},
		"picture elsewhere":     {app, appSecret, "1", entry(map[string]any{"logoUrl": "https://evil.test/i.svg"}), 400},
		"not a user ID":         {app, appSecret, "1", entry(map[string]any{"people": []string{"jo"}}), 400},
	} {
		if got := send("PUT", c.client, c.pass, c.entry, c.body); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}

	in := func(u *store.User) *browser {
		b := e.browser()
		b.signIn(u.Email, goodPassword, "")
		return b
	}
	hers, his := in(has), in(hasnt)
	id := app + ":1"
	check := func(when string, b *browser, want bool) {
		t.Helper()
		if got := launcherIDs(t, b); slices.Contains(got, id) != want {
			t.Errorf("%s: %v, want it there: %v", when, got, want)
		}
	}
	check("before", hers, false)
	// Someone who's gone is left out, not an error.
	nobody := "3a032d47-fc69-45f6-b991-14b604d219d6"
	if c := send("PUT", app, appSecret, "1", entry(map[string]any{"people": []string{has.ID, has.ID, nobody}})); c != 204 {
		t.Fatalf("add: %d", c)
	}
	check("added", hers, true)
	check("someone else", his, false)

	// Another app can't touch it, even with the same ID.
	if c := send("DELETE", other, appSecret, "1", nil); c != 204 {
		t.Fatalf("another app's delete: %d", c)
	}
	check("after another app's delete", hers, true)

	// Someone else's now, with a new name.
	if c := send("PUT", app, appSecret, "1", entry(map[string]any{"label": "Jobs", "people": []string{hasnt.ID}})); c != 204 {
		t.Fatalf("change: %d", c)
	}
	check("taken away", hers, false)
	check("given", his, true)
	var apps []launcherApp
	his.do("GET", "/v1/me/launcher", nil, &apps)
	if i := slices.IndexFunc(apps, func(a launcherApp) bool { return a.ID == id }); apps[i].Label != "Jobs" || !apps[i].SignsIn {
		t.Errorf("entry: %+v", apps[i])
	}

	// Not for anyone who can't use the app itself.
	if _, err := e.st.DB.Exec(ctx, `UPDATE clients SET retired_at = now() WHERE id = $1`, app); err != nil {
		t.Fatal(err)
	}
	check("app retired", his, false)
	if _, err := e.st.DB.Exec(ctx, `UPDATE clients SET retired_at = NULL WHERE id = $1`, app); err != nil {
		t.Fatal(err)
	}
	check("app back", his, true)
	if err := e.st.SetAppPolicy(ctx, e.orgID, app, store.AppDisabled); err != nil {
		t.Fatal(err)
	}
	check("turned off by their organisation", his, false)
	if err := e.st.SetAppPolicy(ctx, e.orgID, app, store.AppEnabled); err != nil {
		t.Fatal(err)
	}
	check("turned on again", his, true)
	// Tidying the app itself out of the launcher leaves what they have in it.
	if c := his.do("DELETE", "/v1/me/apps/"+app, nil, nil); c != 204 {
		t.Fatalf("remove the app: %d", c)
	}
	check("app removed from their launcher", his, true)
	if slices.Contains(launcherIDs(t, his), app) {
		t.Error("the app they removed is still listed")
	}
	if c := send("DELETE", app, appSecret, "1", nil); c != 204 {
		t.Fatalf("delete: %d", c)
	}
	check("deleted", his, false)
}
