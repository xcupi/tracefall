package winevent_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"tracefall/internal/evtx/evtxgen"
	"tracefall/internal/model"
	native "tracefall/internal/parsers/evtx"
	"tracefall/internal/parsers/winevent"
)

// The fixture is a redacted stand-in for real records: TEST-NET addresses, a
// fictional workstation and a fictional SID. See testdata/rdpclient_operational_redacted.json.

type rdpClientFixtureRecord struct {
	RecordID  uint64            `json:"record_id"`
	Time      time.Time         `json:"time"`
	EventID   int               `json:"event_id"`
	Level     int               `json:"level"`
	Task      int               `json:"task"`
	Opcode    int               `json:"opcode"`
	Keywords  string            `json:"keywords"`
	ProcessID int               `json:"process_id"`
	ThreadID  int               `json:"thread_id"`
	UserSID   string            `json:"user_sid"`
	Data      map[string]string `json:"data"`
}

func rdpClientFixture(t *testing.T) []rdpClientFixtureRecord {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "rdpclient_operational_redacted.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Records []rdpClientFixtureRecord `json:"records"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Records) != 4 {
		t.Fatalf("fixture has %d records, want 4", len(f.Records))
	}
	return f.Records
}

// The whole redacted fixture through the native EVTX parser: every record is
// mapped, the recorded target/reason survives verbatim, and the System fields
// that belong to the emitting client process stay distinguishable from the
// authenticated user (there is none on these records).
func TestRDPClient_NativeParserMapsRedactedFixture(t *testing.T) {
	recs := rdpClientFixture(t)
	var evs []evtxgen.Event
	for _, r := range recs {
		evs = append(evs, evtxgen.Event{RecordID: r.RecordID, Timestamp: r.Time, Computer: "WS01.example.test",
			Channel: rdpClientChannel, Provider: rdpClientProvider, EventID: r.EventID, Level: r.Level,
			Task: r.Task, Opcode: r.Opcode, Keywords: r.Keywords, ProcessID: r.ProcessID, ThreadID: r.ThreadID,
			UserID: r.UserSID, Data: r.Data})
	}
	p := filepath.Join(t.TempDir(), "Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx")
	if err := os.WriteFile(p, evtxgen.Build(evs), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := native.New().Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != len(recs) {
		t.Fatalf("native mapped %d of %d records", len(res.Events), len(recs))
	}
	if res.Coverage == nil || res.Coverage.Unmapped != 0 {
		t.Fatalf("coverage = %+v, want 0 unmapped", res.Coverage)
	}
	seen := map[string]bool{}
	for i, e := range res.Events {
		want := recs[i]
		if e.EventType != model.EventRDPClientActivity {
			t.Errorf("record %d type = %q", want.RecordID, e.EventType)
		}
		if e.User != "" {
			t.Errorf("record %d user = %q; these records name no authenticated user", want.RecordID, e.User)
		}
		if e.NetworkSource != "" || e.NetworkDest != "" {
			t.Errorf("record %d endpoints = %q/%q", want.RecordID, e.NetworkSource, e.NetworkDest)
		}
		switch want.EventID {
		case 1024:
			if e.Extra["action"] != "client_connection_attempt" || e.Extra["target_server"] != want.Data["Value"] {
				t.Errorf("record %d = action %q target %q", want.RecordID, e.Extra["action"], e.Extra["target_server"])
			}
			if _, ok := e.Extra["disconnect_reason"]; ok {
				t.Errorf("record %d carries a disconnect reason", want.RecordID)
			}
		case 1026:
			if e.Extra["action"] != "client_disconnect_notification" || e.Extra["disconnect_reason"] != want.Data["Value"] {
				t.Errorf("record %d = action %q reason %q", want.RecordID, e.Extra["action"], e.Extra["disconnect_reason"])
			}
			if _, ok := e.Extra["target_server"]; ok {
				t.Errorf("record %d carries a target", want.RecordID)
			}
		}
		if e.Extra["evtx_record_id"] != strconv.FormatUint(want.RecordID, 10) {
			t.Errorf("record %d evtx_record_id = %q", want.RecordID, e.Extra["evtx_record_id"])
		}
		if e.Extra["evtx_process_id"] != strconv.FormatUint(uint64(want.ProcessID), 10) {
			t.Errorf("record %d evtx_process_id = %q, want the emitting PID", want.RecordID, e.Extra["evtx_process_id"])
		}
		if e.Extra["evtx_security_user_id"] != want.UserSID {
			t.Errorf("record %d evtx_security_user_id = %q", want.RecordID, e.Extra["evtx_security_user_id"])
		}
		h := e.ComputeDedupHash()
		if seen[h] {
			t.Errorf("record %d collapses into another", want.RecordID)
		}
		seen[h] = true
	}
}

// Native and EvtxECmd CSV must normalize one record to the same event and the
// same dedup identity, or re-collecting the same evidence would double-count.
func TestRDPClient_NativeAndCSVParity(t *testing.T) {
	for _, in := range []winevent.Input{
		rdpClientInput(1024, "Server Name", "192.0.2.10"),
		rdpClientInput(1026, "Disconnect Reason", "263"),
	} {
		e := g02Parity(t, in)
		if e.EventType != model.EventRDPClientActivity {
			t.Errorf("parity event type = %q", e.EventType)
		}
	}
}

// Existing Windows mappings the RDP client change must not disturb.
func TestRDPClient_ExistingMappingsUnchanged(t *testing.T) {
	cases := []struct {
		name string
		in   winevent.Input
		typ  string
	}{
		{"RCM 1149", winevent.Input{Channel: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", Provider: "Microsoft-Windows-TerminalServices-RemoteConnectionManager", EventID: 1149, Data: map[string]string{"Param1": "alice", "Param2": "EXAMPLE", "Param3": "192.0.2.20"}}, model.EventRemoteAuthentication},
		{"LSM 21", winevent.Input{Channel: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", Provider: "Microsoft-Windows-TerminalServices-LocalSessionManager", EventID: 21, Data: map[string]string{"User": "alice", "Address": "192.0.2.20"}}, model.EventSessionStart},
		{"LSM 24", winevent.Input{Channel: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", Provider: "Microsoft-Windows-TerminalServices-LocalSessionManager", EventID: 24, Data: map[string]string{"User": "alice", "Address": "192.0.2.20"}}, model.EventSessionChange},
		{"Security 4624", winevent.Input{Channel: "Security", Provider: "Microsoft-Windows-Security-Auditing", EventID: 4624, Data: map[string]string{"TargetUserName": "alice", "LogonType": "10"}}, model.EventLogonSuccess},
		{"Security 4625", winevent.Input{Channel: "Security", Provider: "Microsoft-Windows-Security-Auditing", EventID: 4625, Data: map[string]string{"TargetUserName": "alice", "Status": "0xc000006d"}}, model.EventLogonFailure},
		{"Security 4648", winevent.Input{Channel: "Security", Provider: "Microsoft-Windows-Security-Auditing", EventID: 4648, Data: map[string]string{"SubjectUserName": "alice"}}, model.EventLogonExplicitCreds},
		{"Security 4672", winevent.Input{Channel: "Security", Provider: "Microsoft-Windows-Security-Auditing", EventID: 4672, Data: map[string]string{"SubjectUserName": "SYSTEM"}}, model.EventPrivilegedLogon},
	}
	for _, c := range cases {
		e, ok := g02Direct(c.in)
		if !ok || e.EventType != c.typ {
			t.Errorf("%s: ok=%v type=%q want %q", c.name, ok, e.EventType, c.typ)
		}
	}
}
