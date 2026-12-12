package store

import "testing"

func TestSelectBrandingProfile(t *testing.T) {
	profiles := []BrandingProfile{
		{ID: "default", Name: "Default", IsDefault: true},
		{ID: "domain-only", Name: "Domain", Domains: []string{"sub.example.com"}},
		{ID: "client-only", Name: "Client", ClientIDs: []string{"app-1"}},
		{ID: "exact", Name: "Exact", Domains: []string{"sub.example.com"}, ClientIDs: []string{"app-1"}},
	}

	if got := SelectBrandingProfile(profiles, "app-1", "SUB.EXAMPLE.COM"); got == nil || got.ID != "exact" {
		t.Fatalf("both match: got %#v, want exact", got)
	}
	if got := SelectBrandingProfile(profiles, "app-1", "other.example.com"); got == nil || got.ID != "client-only" {
		t.Fatalf("client match: got %#v, want client-only", got)
	}
	if got := SelectBrandingProfile(profiles, "app-2", "sub.example.com"); got == nil || got.ID != "domain-only" {
		t.Fatalf("domain match: got %#v, want domain-only", got)
	}
	if got := SelectBrandingProfile(profiles, "app-2", "other.example.com"); got == nil || got.ID != "default" {
		t.Fatalf("fallback default: got %#v, want default", got)
	}
	if got := SelectBrandingProfile([]BrandingProfile{{ID: "only-app", ClientIDs: []string{"app-1"}}}, "app-2", ""); got != nil {
		t.Fatalf("unmatched without default: got %#v, want nil", got)
	}
}
