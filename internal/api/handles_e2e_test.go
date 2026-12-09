//go:build e2e

package api

import (
	"regexp"
	"testing"
)

type meHandle struct {
	User struct {
		Handle string `json:"handle"`
	} `json:"user"`
}

// Usernames: everyone gets a random one (never made from their email); they
// can change it to one that's free, in the right format, and not their email.
func TestHandles(t *testing.T) {
	e := setup(t)
	ann := e.user("handle-ann")
	ben := e.user("handle-ben")

	a := e.browser()
	a.signIn(ann.Email, goodPassword, "")
	var me meHandle
	if c := a.do("GET", "/v1/me", nil, &me); c != 200 || !regexp.MustCompile(`^user[0-9]{7}$`).MatchString(me.User.Handle) {
		t.Fatalf("me: %d, handle %q, want a random user1234567", c, me.User.Handle)
	}
	var fe struct {
		Field string `json:"field"`
	}
	if c := a.do("PATCH", "/v1/me", map[string]string{"handle": "handle_ann2"}, &fe); c != 422 || fe.Field != "handle" {
		t.Fatalf("their email (handle-ann@…): %d %+v, want 422 on handle", c, fe)
	}
	if c := a.do("PATCH", "/v1/me", map[string]string{"handle": " @Annie_K "}, nil); c != 200 {
		t.Fatalf("change handle: %d", c)
	}
	if a.do("GET", "/v1/me", nil, &me); me.User.Handle != "annie_k" {
		t.Fatalf("handle %q, want annie_k", me.User.Handle)
	}
	if c := a.do("PATCH", "/v1/me", map[string]string{"handle": "no"}, nil); c != 422 {
		t.Fatalf("too short: %d, want 422", c)
	}

	b := e.browser()
	b.signIn(ben.Email, goodPassword, "")
	if c := b.do("PATCH", "/v1/me", map[string]string{"handle": "annie_k"}, &fe); c != 422 || fe.Field != "handle" {
		t.Fatalf("taken: %d %+v, want 422 on handle", c, fe)
	}
	if c := b.do("PATCH", "/v1/me", map[string]string{"handle": "support"}, &fe); c != 422 || fe.Field != "handle" {
		t.Fatalf("reserved: %d %+v, want 422 on handle", c, fe)
	}

	// Checking as they type: theirs is free for them, not for others.
	var check struct {
		Available bool   `json:"available"`
		Reason    string `json:"reason"`
	}
	for _, tc := range []struct {
		who          *browser
		path, reason string
		available    bool
	}{
		{a, "/v1/me/handle-available?handle=Annie_K", "", true},
		{a, "/v1/me/handle-available?handle=handle.ann", "format", false},
		{a, "/v1/me/handle-available?handle=handleann", "email", false},
		{b, "/v1/me/handle-available?handle=annie_k", "taken", false},
		{b, "/v1/me/handle-available?handle=no", "format", false},
		{b, "/v1/me/handle-available?handle=admin", "reserved", false},
		{e.browser(), "/handle-available?handle=annie_k", "taken", false},
		{e.browser(), "/handle-available?handle=free_one", "", true},
	} {
		check.Available, check.Reason = false, ""
		if c := tc.who.do("GET", tc.path, nil, &check); c != 200 || check.Available != tc.available || check.Reason != tc.reason {
			t.Errorf("%s: %d %+v, want available %v reason %q", tc.path, c, check, tc.available, tc.reason)
		}
	}
}

// Nicknames: yours for other people, only for you.
func TestNicknames(t *testing.T) {
	e := setup(t)
	ann := e.user("nick-ann")
	ben := e.user("nick-ben")

	a := e.browser()
	a.signIn(ann.Email, goodPassword, "")
	var n struct {
		UserID   string `json:"userId"`
		Nickname string `json:"nickname"`
	}
	if c := a.do("PUT", "/v1/me/nicknames/"+ben.ID, map[string]string{"nickname": "  Big   Ben "}, &n); c != 200 || n.Nickname != "Big Ben" {
		t.Fatalf("set: %d %+v", c, n)
	}
	var list []struct {
		UserID   string `json:"userId"`
		Nickname string `json:"nickname"`
	}
	if c := a.do("GET", "/v1/me/nicknames", nil, &list); c != 200 || len(list) != 1 || list[0].UserID != ben.ID || list[0].Nickname != "Big Ben" {
		t.Fatalf("list: %d %+v", c, list)
	}
	if c := a.do("PUT", "/v1/me/nicknames/"+ann.ID, map[string]string{"nickname": "Me"}, nil); c != 404 {
		t.Fatalf("yourself: %d, want 404", c)
	}
	if c := a.do("PUT", "/v1/me/nicknames/00000000-0000-0000-0000-000000000000", map[string]string{"nickname": "X"}, nil); c != 404 {
		t.Fatalf("no one: %d, want 404", c)
	}

	// Ben doesn't see Ann's nicknames.
	b := e.browser()
	b.signIn(ben.Email, goodPassword, "")
	if c := b.do("GET", "/v1/me/nicknames", nil, &list); c != 200 || len(list) != 0 {
		t.Fatalf("ben's list: %d %+v", c, list)
	}

	// "" takes it off.
	if c := a.do("PUT", "/v1/me/nicknames/"+ben.ID, map[string]string{"nickname": ""}, nil); c != 200 {
		t.Fatalf("remove: %d", c)
	}
	if a.do("GET", "/v1/me/nicknames", nil, &list); len(list) != 0 {
		t.Fatalf("after removing: %+v", list)
	}
}
