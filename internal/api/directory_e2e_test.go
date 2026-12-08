//go:build e2e

package api

import (
	"context"
	"testing"
)

type directoryPage struct {
	People []struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"people"`
	More bool `json:"more"`
}

// The directory: active people in your own organisation, by name, with a
// search and pages. Not disabled people.
func TestDirectory(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	ann := e.user("dir-ann")
	e.user("dir-ben")
	gone := e.user("dir-cat")
	if err := e.st.SetUserStatus(ctx, gone.ID, "disabled"); err != nil {
		t.Fatal(err)
	}

	b := e.browser()
	b.signIn(ann.Email, goodPassword, "")
	var page directoryPage
	if c := b.do("GET", "/v1/me/directory?q=dir-", nil, &page); c != 200 {
		t.Fatalf("directory: %d", c)
	}
	names := []string{}
	for _, p := range page.People {
		names = append(names, p.Name)
	}
	if len(names) != 2 || names[0] != "dir-ann" || names[1] != "dir-ben" || page.More {
		t.Fatalf("directory: %v (more %v), want dir-ann, dir-ben", names, page.More)
	}

	// Pages, and LIKE's wildcards are only themselves.
	if c := b.do("GET", "/v1/me/directory?q=dir-&limit=1", nil, &page); c != 200 || len(page.People) != 1 || !page.More {
		t.Fatalf("first page: %d %+v", c, page)
	}
	if c := b.do("GET", "/v1/me/directory?q=dir-&limit=1&offset=1", nil, &page); c != 200 || len(page.People) != 1 ||
		page.People[0].Name != "dir-ben" || page.More {
		t.Fatalf("second page: %d %+v", c, page)
	}
	if c := b.do("GET", "/v1/me/directory?q=%25", nil, &page); c != 200 || len(page.People) != 0 {
		t.Fatalf("q=%%: %d %+v, want no one", c, page)
	}
}
