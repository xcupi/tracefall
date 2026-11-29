package defendermplog

import (
	"testing"
	"time"
)

// A real case (redacted): dozens of blocked cmd.exe creations stayed undated,
// so the core of the incident was absent from the timeline and from every
// time-based correlation. The record carries the blocked process's
// ProcessCreationTime as a FILETIME, which is UTC
// by definition. When that reading agrees with the zone-less prefix to within
// the widest real UTC offset it anchors the event; the prefix itself is still
// never converted, and the record is still not a process start.
func TestBlockedCreation_DatedByProcessCreationFiletime(t *testing.T) {
	line := `2026-10-21T06:49:55.883 [RTP] Process creation blocked: ProcessName: cmd.exe, ProcessId: 13336, ProcessCreationTime:134370389945438162, Parent Pid: 8384, ParentProcessCreationTime:134324123769452670, Reason: 3`
	res, err := New().Parse(write(t, "MPLog-20261017-221630.log", enc16([]string{line}, "\r\n", true)))
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("events=%d err=%v", len(res.Events), err)
	}
	e := res.Events[0]
	want := time.Date(2026, 10, 21, 6, 49, 54, 543816200, time.UTC)
	if !e.Timestamp.Equal(want) {
		t.Fatalf("Timestamp = %v, want %v (ProcessCreationTime FILETIME)", e.Timestamp, want)
	}
	if e.Extra["timestamp_source"] == "" {
		t.Error("the instant's source must be stated")
	}
	if e.PID != 0 || e.PPID != 0 {
		t.Errorf("blocked record must not become a PID join key: pid=%d ppid=%d", e.PID, e.PPID)
	}
	if e.Extra["timestamp_local"] != "2026-10-21T06:49:55.883" {
		t.Errorf("prefix not kept as written: %q", e.Extra["timestamp_local"])
	}
}

// A FILETIME that disagrees with the prefix by more than any UTC offset is not
// trusted as the event time: the event stays undated, as before.
func TestBlockedCreation_InconsistentFiletimeStaysUndated(t *testing.T) {
	line := `2026-10-21T06:49:55.883 [RTP] Process creation blocked: ProcessName: cmd.exe, ProcessId: 1, ProcessCreationTime:134000000000000000, Parent Pid: 2, ParentProcessCreationTime:133900000000000000, Reason: 3`
	res, err := New().Parse(write(t, "MPLog-20261017-221630.log", enc16([]string{line}, "\r\n", true)))
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("events=%d err=%v", len(res.Events), err)
	}
	if !res.Events[0].Timestamp.IsZero() {
		t.Errorf("inconsistent FILETIME became the event time: %v", res.Events[0].Timestamp)
	}
}
