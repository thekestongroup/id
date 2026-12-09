package profile

import "testing"

func TestHandles(t *testing.T) {
	for in, want := range map[string]string{" @Ben_K ": "ben_k", "ben": "ben", "@@x": "@x"} {
		if got := NormaliseHandle(in); got != want {
			t.Errorf("NormaliseHandle(%q) = %q, want %q", in, got, want)
		}
	}
	for h, ok := range map[string]bool{
		"ben": true, "ben_keston_2": true, "abcdefghijklmnopqrstuvwxyz1234": true,
		"be": false, "ben.k": false, "ben-k": false, "Ben": false, "abcdefghijklmnopqrstuvwxyz12345": false, "": false,
	} {
		if ValidHandle(h) != ok {
			t.Errorf("ValidHandle(%q) = %v, want %v", h, !ok, ok)
		}
	}
}

func TestReservedHandles(t *testing.T) {
	if !ReservedHandle("admin") || !ReservedHandle("support") || ReservedHandle("ben") {
		t.Fatal("reserved handles")
	}
}

func TestHandleIsEmail(t *testing.T) {
	for _, c := range []struct {
		handle, email string
		want          bool
	}{
		{"ben_blissett", "ben.blissett@example.com", true},
		{"benblissett2", "ben.blissett@example.com", true},
		{"ben", "ben@example.com", true},
		{"ben7", "ben42@example.com", true},
		{"benb", "ben.blissett@example.com", false},
		{"user4821937", "ben@example.com", false},
		{"ab_c", "ab@example.com", false}, // too short to give anything away
	} {
		if got := HandleIsEmail(c.handle, c.email); got != c.want {
			t.Errorf("HandleIsEmail(%q, %q) = %v", c.handle, c.email, got)
		}
	}
}
