package mssql

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestLoginFailureFloodRateLimiting_KeepsFirst100AndSummarizesExcess(t *testing.T) {
	var b strings.Builder
	// 250 paired Error: 18456 + Login failed lines for (sa, 198.51.100.10) in minute 16:05.
	for i := 0; i < 250; i++ {
		sec := i % 60
		fmt.Fprintf(&b, "2026-10-21 16:05:%02d.10 Logon       Error: 18456, Severity: 14, State: 8.\r\n", sec)
		fmt.Fprintf(&b, "2026-10-21 16:05:%02d.10 Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 198.51.100.10]\r\n", sec)
	}
	// 5 failures for a distinct user in the same minute must ALL be kept.
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "2026-10-21 16:05:%02d.20 Logon       Login failed for user 'bob'. Reason: Password did not match that for the login provided. [CLIENT: 198.51.100.10]\r\n", i)
	}
	// 10 failures for (sa, 198.51.100.10) in the NEXT minute must ALL be kept.
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "2026-10-21 16:06:%02d.10 Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 198.51.100.10]\r\n", i)
	}
	// Login succeeded must never be suppressed.
	b.WriteString("2026-10-21 16:06:15.00 Logon       Login succeeded for user 'sa'. [CLIENT: 198.51.100.10]\r\n")

	path := filepath.Join(t.TempDir(), "ERRORLOG")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	pc := parsers.ParseContext{EvidencePath: "MSSQL/Log/ERRORLOG", TimeBasis: jakartaBasis()}
	legacy, err := New().ParseWithContext(path, pc)
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	var streamed parsers.ParseResult
	cov, err := New().ParseStream(context.Background(), path, pc, func(batch parsers.ParseResult) error {
		streamed.Events = append(streamed.Events, batch.Events...)
		streamed.Raw = append(streamed.Raw, batch.Raw...)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if !reflect.DeepEqual(streamed, legacy) {
		t.Fatalf("ParseStream (%d events) and ParseWithContext (%d events) disagree", len(streamed.Events), len(legacy.Events))
	}

	// Count emitted events by category.
	sa1605Fails, bob1605Fails, sa1606Fails, err18456, successes := 0, 0, 0, 0, 0
	var loginSummary, errSummary *model.Event
	for i := range streamed.Events {
		ev := &streamed.Events[i]
		if ev.Extra["summary"] == "true" {
			switch ev.Extra["flood_kind"] {
			case "login_failed":
				loginSummary = ev
			case "error_18456":
				errSummary = ev
			}
			continue
		}
		switch ev.EventType {
		case model.EventSQLLoginFailed:
			min := eventMinuteKey(ev)
			if ev.User == "sa" && min == "2026-10-21 16:05" {
				sa1605Fails++
			} else if ev.User == "bob" && min == "2026-10-21 16:05" {
				bob1605Fails++
			} else if ev.User == "sa" && min == "2026-10-21 16:06" {
				sa1606Fails++
			}
		case model.EventSQLLoginSuccess:
			successes++
		case model.EventSQLMessage:
			if ev.Extra["error_number"] == "18456" {
				err18456++
			}
		}
	}

	if sa1605Fails != 100 {
		t.Errorf("sa 16:05 login_failed = %d, want 100", sa1605Fails)
	}
	if bob1605Fails != 5 {
		t.Errorf("bob 16:05 login_failed = %d, want 5", bob1605Fails)
	}
	if sa1606Fails != 10 {
		t.Errorf("sa 16:06 login_failed = %d, want 10", sa1606Fails)
	}
	if err18456 != 100 {
		t.Errorf("error_18456 emitted = %d, want 100", err18456)
	}
	if successes != 1 {
		t.Errorf("login_succeeded = %d, want 1", successes)
	}
	if loginSummary == nil {
		t.Fatal("missing login_failed flood summary event")
	}
	if loginSummary.Extra["suppressed_count"] != "150" || loginSummary.Extra["total_in_minute"] != "250" {
		t.Errorf("loginSummary = %v", loginSummary.Extra)
	}
	if loginSummary.User != "sa" || loginSummary.NetworkSource != "198.51.100.10" {
		t.Errorf("loginSummary identity user=%q client=%q", loginSummary.User, loginSummary.NetworkSource)
	}
	if loginSummary.Timestamp.IsZero() {
		t.Error("loginSummary timestamp should be converted when TimeBasis is provided")
	}
	if errSummary == nil {
		t.Fatal("missing error_18456 flood summary event")
	}
	if errSummary.Extra["suppressed_count"] != "150" || errSummary.Extra["total_in_minute"] != "250" {
		t.Errorf("errSummary = %v", errSummary.Extra)
	}
	// Total raw records read = 250*2 + 5 + 10 + 1 = 516; 218 emitted (216 + 2 summaries), 298 collapsed.
	if cov.RecordsRead != 516 || cov.Mapped != len(streamed.Events) || cov.Unmapped != cov.RecordsRead-cov.Mapped {
		t.Errorf("coverage = %+v, want RecordsRead=516 Mapped=%d Unmapped=%d", cov, len(streamed.Events), 516-len(streamed.Events))
	}
	if !strings.Contains(strings.Join(cov.Notes, " | "), "collapsed 300 repeated") {
		t.Errorf("coverage notes missing collapse count: %v", cov.Notes)
	}
}
