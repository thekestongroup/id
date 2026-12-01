package adminapi

import "testing"

func TestAccentColour(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"", "", true},                 // Keston's own colour
		{"#2448ff", "#2448FF", true},   // Keston ID cobalt: 6.1:1 with white
		{"023750", "#023750", true},    // Keston navy, without the #
		{" #0F7A55 ", "#0F7A55", true}, // green, spaces trimmed
		{"#F7CF55", "", false},         // light mustard: white text unreadable
		{"#FFFFFF", "", false},
		{"#12345", "", false}, // too short
		{"blue", "", false},
	} {
		got, problem := accentColour(tc.in)
		if (problem == "") != tc.ok || got != tc.want {
			t.Errorf("accentColour(%q) = %q, %q; want %q, ok=%v", tc.in, got, problem, tc.want, tc.ok)
		}
	}
}
