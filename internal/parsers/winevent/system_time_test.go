package winevent_test

import (
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers/winevent"
)

func TestSystemTimeChanged_4616AndKernelGeneral1(t *testing.T) {
	t.Run("Security 4616", func(t *testing.T) {
		var ev model.Event
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "Security",
			Provider: "Microsoft-Windows-Security-Auditing",
			EventID:  4616,
			Data: map[string]string{
				"SubjectUserName":   "analyst",
				"SubjectDomainName": "WORKSTATION",
				"SubjectUserSid":    "S-1-5-21-1-2-3-1001",
				"SubjectLogonId":    "0x1a2b3",
				"PreviousTime":      "2024-05-10T12:00:00.0000000Z",
				"NewTime":           "2024-05-10T11:55:00.0000000Z",
				"ProcessId":         "0x1040",
				"ProcessName":       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			},
		})
		if !ok {
			t.Fatal("expected Security 4616 to map")
		}
		if ev.EventType != model.EventSystemTimeChanged {
			t.Fatalf("EventType = %q, want %q", ev.EventType, model.EventSystemTimeChanged)
		}
		if ev.User != "analyst" || ev.ProcessName != "powershell.exe" || ev.PID != 0x1040 {
			t.Fatalf("unexpected fields: user=%q proc=%q pid=%d", ev.User, ev.ProcessName, ev.PID)
		}
		if ev.Extra["previous_time"] != "2024-05-10T12:00:00.0000000Z" || ev.Extra["new_time"] != "2024-05-10T11:55:00.0000000Z" {
			t.Fatalf("unexpected time extras: %+v", ev.Extra)
		}
	})

	t.Run("System Kernel-General 1", func(t *testing.T) {
		var ev model.Event
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "System",
			Provider: "Microsoft-Windows-Kernel-General",
			EventID:  1,
			Data: map[string]string{
				"NewTime": "2024-05-10T11:55:00.0000000Z",
				"OldTime": "2024-05-10T12:00:00.0000000Z",
				"Reason":  "1",
			},
		})
		if !ok {
			t.Fatal("expected Kernel-General 1 to map")
		}
		if ev.EventType != model.EventSystemTimeChanged {
			t.Fatalf("EventType = %q, want %q", ev.EventType, model.EventSystemTimeChanged)
		}
		if ev.Extra["previous_time"] != "2024-05-10T12:00:00.0000000Z" || ev.Extra["new_time"] != "2024-05-10T11:55:00.0000000Z" || ev.Extra["change_reason"] != "1" {
			t.Fatalf("unexpected extras: %+v", ev.Extra)
		}
	})
}
