package store

import "testing"

func TestEvaluateConditionalAccess(t *testing.T) {
	policies := []ConditionalAccessPolicy{
		{
			ID:      "p-disabled",
			Name:    "Disabled block",
			Enabled: false,
			Action:  CABlock,
		},
		{
			ID:              "p-office-allow",
			Name:            "Trusted office allow",
			Enabled:         true,
			Action:          CAAllow,
			IPRanges:        []string{"10.0.0.0/8"},
			ExcludeIPRanges: []string{"10.9.0.0/16"},
		},
		{
			ID:      "p-admin-passkey",
			Name:    "Admins need passkey",
			Enabled: true,
			Action:  CARequirePasskey,
			Groups:  []string{"grp-admins"},
			Apps:    []string{"admin"},
		},
		{
			ID:      "p-default-mfa",
			Name:    "Require MFA outside office",
			Enabled: true,
			Action:  CARequireMFA,
		},
	}

	// Priority: disabled skipped, trusted office IP matches allow before default MFA.
	got := EvaluateConditionalAccess(policies, "u1", []string{"grp-admins"}, SignInContext{IP: "10.1.2.3", ClientID: "admin"})
	if got == nil || got.ID != "p-office-allow" {
		t.Fatalf("office IP got %#v, want p-office-allow", got)
	}

	// ExcludeIPRanges prevents p-office-allow from matching, falling through to p-admin-passkey.
	got = EvaluateConditionalAccess(policies, "u1", []string{"grp-admins"}, SignInContext{IP: "10.9.1.5", ClientID: "admin"})
	if got == nil || got.ID != "p-admin-passkey" {
		t.Fatalf("excluded office IP got %#v, want p-admin-passkey", got)
	}

	// Non-admin user on non-office IP matches fallback p-default-mfa.
	got = EvaluateConditionalAccess(policies, "u2", []string{"grp-staff"}, SignInContext{IP: "198.51.100.2", ClientID: "social"})
	if got == nil || got.ID != "p-default-mfa" {
		t.Fatalf("regular user got %#v, want p-default-mfa", got)
	}

	// Block policy test.
	blockFirst := []ConditionalAccessPolicy{{
		ID:      "p-block-user",
		Name:    "Blocked user",
		Enabled: true,
		Action:  CABlock,
		Users:   []string{"u3"},
	}}
	if got := EvaluateConditionalAccess(blockFirst, "u3", nil, SignInContext{}); got == nil || got.Action != CABlock {
		t.Fatalf("expected block policy, got %#v", got)
	}
	if got := EvaluateConditionalAccess(blockFirst, "u4", nil, SignInContext{}); got != nil {
		t.Fatalf("expected nil for unmatched user, got %#v", got)
	}
}
