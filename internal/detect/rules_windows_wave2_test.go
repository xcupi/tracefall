package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWindowsWave2Rules(t *testing.T) {
	ts := time.Date(2026, 4, 15, 18, 0, 0, 0, time.UTC)

	t.Run("windows-wer-suspicious-crash positive and benign ignored", func(t *testing.T) {
		r := windowsWERSuspiciousCrashRule{}
		events := []model.Event{
			// Positive HIGH: LSASS crash
			{
				ID: "1", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:   model.EventApplicationCrash,
				ProcessName: "lsass.exe",
				ProcessPath: `C:\Windows\System32\lsass.exe`,
				Extra:       map[string]string{"wer_event_type": "APPCRASH", "faulting_module": "evilssp.dll"},
			},
			// Positive HIGH: offensive tool crash
			{
				ID: "2", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:   model.EventApplicationCrash,
				ProcessName: "mimikatz.exe",
				ProcessPath: `C:\Tools\mimikatz.exe`,
				Extra:       map[string]string{"wer_event_type": "APPCRASH"},
			},
			// Positive MEDIUM: binary crashing from C:\Users\Public\
			{
				ID: "3", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:   model.EventApplicationCrash,
				ProcessName: "updater.exe",
				ProcessPath: `C:\Users\Public\updater.exe`,
				Extra:       map[string]string{"wer_event_type": "BEX64"},
			},
			// Anti-FP: normal Chrome / VS Code crash in standard install folder
			{
				ID: "4", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:   model.EventApplicationCrash,
				ProcessName: "Code.exe",
				ProcessPath: `C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\Code.exe`,
				Extra:       map[string]string{"wer_event_type": "APPCRASH"},
			},
			{
				ID: "5", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:   model.EventApplicationCrash,
				ProcessName: "explorer.exe",
				ProcessPath: `C:\Windows\explorer.exe`,
				Extra:       map[string]string{"wer_event_type": "APPCRASH"},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 3 {
			t.Fatalf("got %d findings, want 3: %+v", len(got), got)
		}
		if got[0].Severity != model.SeverityHigh || got[1].Severity != model.SeverityHigh || got[2].Severity != model.SeverityMedium {
			t.Errorf("unexpected severities: %q, %q, %q", got[0].Severity, got[1].Severity, got[2].Severity)
		}
	})

	t.Run("hosts-file-tampering positive and baseline/intranet ignored", func(t *testing.T) {
		r := hostsFileTamperingRule{}
		events := []model.Event{
			// Positive HIGH: Windows Update / EDR sinkholed
			{
				ID: "1", CaseID: "c1", Host: "WKSTN01",
				EventType:   model.EventHostsEntry,
				NetworkDest: "127.0.0.1",
				Extra: map[string]string{
					"hosts_file":     `C/Windows/System32/drivers/etc/hosts`,
					"hostname":       "windowsupdate.microsoft.com",
					"all_hostnames":  "windowsupdate.microsoft.com",
					"hosts_baseline": "false",
				},
			},
			// Positive HIGH: public identity provider hijacked
			{
				ID: "2", CaseID: "c1", Host: "WKSTN01",
				EventType:   model.EventHostsEntry,
				NetworkDest: "203.0.113.44",
				Extra: map[string]string{
					"hosts_file":     `C/Windows/System32/drivers/etc/hosts`,
					"hostname":       "login.microsoftonline.com",
					"all_hostnames":  "login.microsoftonline.com",
					"hosts_baseline": "false",
				},
			},
			// Anti-FP: stock localhost baseline
			{
				ID: "3", CaseID: "c1", Host: "WKSTN01",
				EventType:   model.EventHostsEntry,
				NetworkDest: "127.0.0.1",
				Extra: map[string]string{
					"hostname":       "localhost",
					"all_hostnames":  "localhost",
					"hosts_baseline": "true",
				},
			},
			// Anti-FP: normal internal dev server mapping
			{
				ID: "4", CaseID: "c1", Host: "WKSTN01",
				EventType:   model.EventHostsEntry,
				NetworkDest: "10.0.0.50",
				Extra: map[string]string{
					"hostname":       "db01.corp.local",
					"all_hostnames":  "db01.corp.local",
					"hosts_baseline": "false",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 2 {
			t.Fatalf("got %d findings, want 2: %+v", len(got), got)
		}
		for _, f := range got {
			if f.Severity != model.SeverityHigh {
				t.Errorf("finding %q severity = %q, want high", f.Title, f.Severity)
			}
		}
	})
}
