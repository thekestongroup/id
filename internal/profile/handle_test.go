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
