package config

import "testing"

func TestMaxConns(t *testing.T) {
	const name = "TEST_MAX_CONNS"
	for v, want := range map[string]int{"": 10, "4": 4, "2": 2, "100": 100} {
		t.Setenv(name, v)
		if n, err := maxConns(name, 2); err != nil || n != want {
			t.Errorf("%q: got %d, %v; want %d", v, n, err, want)
		}
	}
	for _, v := range []string{"0", "1", "-1", "101", "four", "4.5"} {
		t.Setenv(name, v)
		if n, err := maxConns(name, 2); err == nil {
			t.Errorf("%q: got %d, want an error", v, n)
		}
	}
}
