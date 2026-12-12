package adminapi

import "testing"

func TestValidateBrandingHelpers(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "", true},
		{"https://cdn.example.com/logo.png", "https://cdn.example.com/logo.png", true},
		{"http://cdn.example.com/logo.png", "", false},
		{"javascript:alert(1)", "", false},
		{"not-a-url", "", false},
	} {
		got, ok := validateBrandingHTTPSURL(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("validateBrandingHTTPSURL(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "", true},
		{"#f5f5f4", "#F5F5F4", true},
		{"2448ff", "#2448FF", true},
		{"#xyz123", "", false},
		{"#fff", "", false},
	} {
		got, ok := normalizeHexColor(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("normalizeHexColor(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
