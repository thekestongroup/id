package samlidp

import "testing"

func TestPublicOnly(t *testing.T) {
	blocked := []string{
		"127.0.0.1:443",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"169.254.169.254:443",
		"100.64.0.1:443",
		"100.100.0.10:443",
		"[::1]:443",
		"[fc00::1]:443",
		"[fe80::1]:443",
		"[::ffff:100.64.0.1]:443",
	}
	for _, addr := range blocked {
		if err := publicOnly("", addr, nil); err == nil {
			t.Errorf("expected %s to be blocked", addr)
		}
	}
	allowed := []string{
		"1.1.1.1:443",
		"93.184.216.34:443",
		"[2606:4700:4700::1111]:443",
	}
	for _, addr := range allowed {
		if err := publicOnly("", addr, nil); err != nil {
			t.Errorf("expected %s to be allowed, got %v", addr, err)
		}
	}
}
