package adminapi

import (
	"encoding/csv"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/thekestongroup/id/internal/store"
)

func TestCSVSafe(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"alice@example.com", "alice@example.com"},
		{"=cmd|'/C calc'!A0", "'=cmd|'/C calc'!A0"},
		{"+SUM(A1:A2)", "'+SUM(A1:A2)"},
		{"-1+2", "'-1+2"},
		{"@SUM(1,2)", "'@SUM(1,2)"},
		{"\tcmd", "'\tcmd"},
		{"\rcmd", "'\rcmd"},
	} {
		if got := csvSafe(tc.in); got != tc.want {
			t.Errorf("csvSafe(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWriteAuditAndSignInsCSV(t *testing.T) {
	staff := "=Bob"
	target := "Target"
	ts := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	rec := httptest.NewRecorder()
	err := writeAuditCSV(rec, []store.AuditRecord{{
		ID:               42,
		Action:           store.ActionUserCreated,
		ActorName:        "+Alice",
		ActorEmail:       "alice@example.com",
		SupportStaffName: &staff,
		TargetType:       "user",
		TargetName:       target,
		Summary:          "@summary",
		IP:               "192.0.2.1",
		CreatedAt:        ts,
	}})
	if err != nil {
		t.Fatalf("writeAuditCSV: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse audit CSV: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("audit CSV rows = %d, want 2", len(rows))
	}
	if rows[1][3] != "'+Alice" || rows[1][5] != "'=Bob" || rows[1][8] != "'@summary" {
		t.Fatalf("unexpected audit CSV row: %#v", rows[1])
	}

	client := "-App"
	rec2 := httptest.NewRecorder()
	err = writeSignInsCSV(rec2, []store.SignInRecord{{
		ID:         7,
		UserName:   "=Eve",
		Email:      "eve@example.com",
		Method:     "password",
		ClientName: &client,
		Success:    false,
		Reason:     "wrong_password",
		IP:         "192.0.2.2",
		UserAgent:  "UA",
		CreatedAt:  ts,
	}})
	if err != nil {
		t.Fatalf("writeSignInsCSV: %v", err)
	}
	rows2, err := csv.NewReader(strings.NewReader(rec2.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse sign-in CSV: %v", err)
	}
	if len(rows2) != 2 || rows2[1][2] != "'=Eve" || rows2[1][5] != "'-App" {
		t.Fatalf("unexpected sign-in CSV rows: %#v", rows2)
	}
}
