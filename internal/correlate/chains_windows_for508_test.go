package correlate

import (
	"testing"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

func TestBuildWindowsFOR508Chains(t *testing.T) {
	t0 := time.Date(2026, 2, 10, 10, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID:        "ev-collab-dl",
			Host:      "WKSTN-01",
			User:      "alice",
			Timestamp: t0,
			EventType: model.EventCollabFileTransfer,
			Extra: map[string]string{
				"app":      "msteams",
				"filename": "RemoteFix.msi",
				"url":      "https://drop.trycloudflare.com/RemoteFix.msi",
			},
		},
		{
			ID:          "ev-proc-exec",
			Host:        "WKSTN-01",
			User:        "alice",
			Timestamp:   t0.Add(4 * time.Minute),
			EventType:   model.EventProcessCreate,
			ProcessName: "msiexec.exe",
			CommandLine: `msiexec.exe /i C:\Users\alice\Downloads\RemoteFix.msi /qn`,
		},
		{
			ID:          "ev-vss-del",
			Host:        "WKSTN-01",
			User:        "SYSTEM",
			Timestamp:   t0.Add(15 * time.Minute),
			EventType:   model.EventProcessCreate,
			ProcessName: "vssadmin.exe",
			CommandLine: "vssadmin.exe delete shadows /all /quiet",
		},
		{
			ID:          "ev-bde-on",
			Host:        "WKSTN-01",
			User:        "SYSTEM",
			Timestamp:   t0.Add(22 * time.Minute),
			EventType:   model.EventProcessCreate,
			ProcessName: "manage-bde.exe",
			CommandLine: "manage-bde -on C: -UsedSpaceOnly -RecoveryPassword",
		},
	}

	reg := hostid.Build(events)
	chains := BuildWindowsFOR508Chains("case-1", events, reg)

	var sawCollab, sawVSS bool
	for _, c := range chains {
		if c.Type == corrCollabDeliveryToExecution && len(c.EventIDs) == 2 {
			sawCollab = true
		}
		if c.Type == corrVSSTamperToRansomware && len(c.EventIDs) == 2 {
			sawVSS = true
		}
	}
	if !sawCollab || !sawVSS {
		t.Fatalf("expected both FOR508 chains (collab=%v, vss=%v), got %+v", sawCollab, sawVSS, chains)
	}
}
