package winevent_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/evtx/evtxgen"
	native "tracefall/internal/parsers/evtx"
	"tracefall/internal/parsers/winevent"
)

// SMB client Security log 31001 / 31002 / 31010. The fixture is a REDACTED
// copy of real records (field names, order, value shapes and System values
// as recorded; identities replaced). See testdata/smbclient_security_redacted.json.

const (
	smbClientChannel  = "Microsoft-Windows-SmbClient/Security"
	smbClientProvider = "Microsoft-Windows-SMBClient"
)

type smbClientFixtureRecord struct {
	RecordID  uint64            `json:"record_id"`
	Time      time.Time         `json:"time"`
	EventID   int               `json:"event_id"`
	Level     int               `json:"level"`
	Keywords  string            `json:"keywords"`
	ProcessID int               `json:"process_id"`
	ThreadID  int               `json:"thread_id"`
	UserSID   string            `json:"user_sid"`
	Data      map[string]string `json:"data"`
}

func smbClientFixture(t *testing.T) []smbClientFixtureRecord {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "smbclient_security_redacted.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Records []smbClientFixtureRecord `json:"records"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Records) != 4 {
		t.Fatalf("fixture has %d records, want 4", len(f.Records))
	}
	return f.Records
}

func smbClientIn(r smbClientFixtureRecord) winevent.Input {
	d := map[string]string{}
	for k, v := range r.Data {
		d[k] = v
	}
	return winevent.Input{Channel: smbClientChannel, Provider: smbClientProvider, EventID: r.EventID, Data: d}
}

func TestSMBClient31010_ShareConnectFailure(t *testing.T) {
	in := smbClientIn(smbClientFixture(t)[0])
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("31010 not mapped")
	}
	g02Expect(t, e, "smb_security_event", "", "", map[string]string{
		"action": "smb_client_share_connect_failed", "outcome": "failure", "direction": "outbound",
		"share_name": `\192.0.2.10\c$`, "object_name": "", "reason_code": "12",
		"status": "3221225506", "status_hex": "0xc0000022",
	}, "server_name", "principal_name", "security_status", "logon_id", "client_address_recorded")
	if e.NetworkDest != "192.0.2.10" {
		t.Errorf("NetworkDest = %q, want the UNC host as recorded", e.NetworkDest)
	}
	for _, c := range []string{"not a logon", "does not establish", "lateral movement"} {
		if !strings.Contains(e.Extra["limitations"], c) {
			t.Errorf("limitations lacks %q: %q", c, e.Extra["limitations"])
		}
	}
	g02Parity(t, in)
	g02Gate(t, in)
}

func TestSMBClient31002_OutboundAuthenticationFailure(t *testing.T) {
	in := smbClientIn(smbClientFixture(t)[1])
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("31002 not mapped")
	}
	g02Expect(t, e, "smb_security_event", "", "", map[string]string{
		"action": "smb_client_outbound_authentication_failed", "outcome": "failure", "direction": "outbound",
		"server_name": `\SERVER01`, "reason_code": "11", "status": "3221225506", "status_hex": "0xc0000022",
	}, "share_name", "principal_name", "security_status", "logon_id")
	if e.NetworkDest != "SERVER01" {
		t.Errorf("NetworkDest = %q", e.NetworkDest)
	}
	g02Parity(t, in)
	g02Gate(t, in)
}

func TestSMBClient31001_AuthenticationFailure(t *testing.T) {
	recs := smbClientFixture(t)
	in := smbClientIn(recs[2])
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("31001 not mapped")
	}
	g02Expect(t, e, "smb_security_event", "", "", map[string]string{
		"action": "smb_client_authentication_failed", "outcome": "failure", "direction": "outbound",
		"server_name": `\dc01.example.test`, "reason_code": "10",
		"principal_name": "cifs/dc01.example.test/example.test@example.test1UWhRGBAAAAAAAAAoAAAAAAAAAAAAAAAAAAAAAexample.testACAAAA",
		"status":         "3221225581", "status_hex": "0xc000006d",
		"security_status": "2148074252", "security_status_hex": "0x8009030c",
		"logon_id": "254000000001", "user_name": "",
	}, "share_name")
	if e.NetworkDest != "dc01.example.test" {
		t.Errorf("NetworkDest = %q", e.NetworkDest)
	}
	g02Parity(t, in)
	g02Gate(t, in)

	e4, ok := g02Direct(smbClientIn(recs[3]))
	if !ok || e4.Extra["logon_id"] != "999" || e4.Extra["security_status_hex"] != "0x80090322" || e4.Extra["status_hex"] != "0x80090322" {
		t.Errorf("second 31001 = %v %+v", ok, e4.Extra)
	}
	// A recorded user name becomes the event user; "-" is not a name.
	d := smbClientIn(recs[2])
	d.Data["UserName"] = "alice"
	if e, _ := g02Direct(d); e.User != "alice" {
		t.Errorf("user = %q", e.User)
	}
}

// Under-specified records (no target at all) are not mapped, and a status that
// is not a decimal number is kept literally without a hex rendering.
func TestSMBClient_UnderSpecifiedAndUnparsedStatus(t *testing.T) {
	for id, keep := range map[int]string{31010: "ShareName", 31002: "ServerName"} {
		d := map[string]string{"Reason": "12", "Status": "3221225506"}
		if e, ok := g02Direct(winevent.Input{Channel: smbClientChannel, Provider: smbClientProvider, EventID: id, Data: d}); ok || e.EventType != "" {
			t.Errorf("%d without %s mapped: %+v", id, keep, e)
		}
	}
	if _, ok := g02Direct(winevent.Input{Channel: smbClientChannel, Provider: smbClientProvider, EventID: 31001, Data: map[string]string{"Status": "3221225581", "UserName": ""}}); ok {
		t.Error("31001 with neither server nor principal mapped")
	}
	in := smbClientIn(smbClientFixture(t)[0])
	in.Data["Status"] = "0xC0000022"
	e, ok := g02Direct(in)
	if !ok || e.Extra["status"] != "0xC0000022" {
		t.Fatalf("status not kept literally: %v %+v", ok, e.Extra)
	}
	if _, rec := e.Extra["status_hex"]; rec {
		t.Error("status_hex invented for a non-decimal status")
	}
	in.Data["ShareName"] = "not-a-unc"
	if e, ok := g02Direct(in); !ok || e.NetworkDest != "" || e.Extra["share_name"] != "not-a-unc" {
		t.Errorf("malformed share: ok=%v dest=%q share=%q", ok, e.NetworkDest, e.Extra["share_name"])
	}
}

// Other SMB client ids stay unmapped (only 31001/31002/31010 have verified layouts).
func TestSMBClient_OtherIDsStayUnmapped(t *testing.T) {
	for _, id := range []int{31000, 31003, 31011, 31017, 30803} {
		in := winevent.Input{Channel: smbClientChannel, Provider: smbClientProvider, EventID: id,
			Data: map[string]string{"Reason": "12", "Status": "3221225506", "ShareName": `\192.0.2.10\c$`, "ServerName": `\SERVER01`}}
		if e, ok := g02Direct(in); ok || e.EventType != "" {
			t.Errorf("%d mapped: %+v", id, e)
		}
	}
}

// The whole redacted fixture through the native EVTX parser: every record is
// mapped and none collapses into another.
func TestSMBClient_NativeParserMapsEveryFixtureRecord(t *testing.T) {
	recs := smbClientFixture(t)
	var evs []evtxgen.Event
	for _, r := range recs {
		evs = append(evs, evtxgen.Event{RecordID: r.RecordID, Timestamp: r.Time, Computer: "host01.example.test", Channel: smbClientChannel,
			Provider: smbClientProvider, EventID: r.EventID, Level: r.Level, Keywords: r.Keywords, ProcessID: r.ProcessID, ThreadID: r.ThreadID, UserID: r.UserSID, Data: r.Data})
	}
	p := filepath.Join(t.TempDir(), "Microsoft-Windows-SmbClient%4Security.evtx")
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
	seen := map[string]bool{}
	for _, e := range res.Events {
		if e.EventType != "smb_security_event" || e.Extra["outcome"] != "failure" {
			t.Errorf("record %s: %q/%q", e.Extra["evtx_record_id"], e.EventType, e.Extra["outcome"])
		}
		h := e.ComputeDedupHash()
		if seen[h] {
			t.Errorf("record %s collapses into another", e.Extra["evtx_record_id"])
		}
		seen[h] = true
	}
}
