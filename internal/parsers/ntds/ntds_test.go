package ntds_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/ese/esegen"
	"tracefall/internal/model"
	"tracefall/internal/parsers/ntds"
)

// encodeADSID encodes a Windows SID in NTDS.dit ATTr589970 format where the
// final sub-authority (RID) is stored big-endian.
func encodeADSID(subs ...uint32) []byte {
	b := []byte{1, byte(len(subs)), 0, 0, 0, 0, 0, 5}
	for i, s := range subs {
		var buf [4]byte
		if i == len(subs)-1 {
			binary.BigEndian.PutUint32(buf[:], s)
		} else {
			binary.LittleEndian.PutUint32(buf[:], s)
		}
		b = append(b, buf[:]...)
	}
	return b
}

func TestNTDS_ReadOnlyPostureAudit(t *testing.T) {
	created := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	createdADSec := uint64(created.Unix() + 11644473600)

	tables := []esegen.Table{
		{
			Name: "datatable",
			Columns: []esegen.Column{
				{ID: 1, Name: "DNT_col", Type: esegen.Int32},
				{ID: 2, Name: "ATTj589832", Type: esegen.Int32},                      // userAccountControl
				{ID: 3, Name: "ATTj589974", Type: esegen.Int32},                      // adminCount
				{ID: 4, Name: "ATTl131074", Type: esegen.Int64},                      // whenCreated (sec since 1601)
				{ID: 256, Name: "ATTm590045", Type: esegen.LongText, Codepage: 1200}, // sAMAccountName
				{ID: 257, Name: "ATTr589970", Type: esegen.LongBinary},               // objectSid
				{ID: 258, Name: "ATTm590595", Type: esegen.LongText, Codepage: 1200}, // servicePrincipalName
				{ID: 259, Name: "ATTr590433", Type: esegen.LongBinary},               // sIDHistory
				{ID: 260, Name: "ATTb591994", Type: esegen.LongBinary},               // msDS-KeyCredentialLink
				{ID: 261, Name: "ATTk589914", Type: esegen.LongBinary},               // unicodePwd (MUST NEVER be read/stored)
			},
			Records: []esegen.Record{
				{
					Fixed: map[uint32][]byte{
						1: esegen.Le32(2048),
						2: esegen.Le32(0x00400200), // NORMAL_ACCOUNT | DONT_REQ_PREAUTH
						3: esegen.Le32(1),          // adminCount=1
						4: esegen.Le64(createdADSec),
					},
					Tagged: []esegen.Tagged{
						{ID: 256, Data: esegen.UTF16("svc_backup")},
						{ID: 257, Data: encodeADSID(21, 100, 200, 300, 1105)},
						{ID: 258, Data: esegen.UTF16("MSSQLSvc/sql01.corp.local:1433")},
						{ID: 259, Data: encodeADSID(21, 100, 200, 300, 519)},
						{ID: 260, Data: []byte("B:32:DEADBEEF")},
						{ID: 261, Data: []byte("TOP_SECRET_HASH_MUST_NOT_APPEAR")},
					},
				},
				// Non-account schema row without sAMAccountName -> skipped.
				{
					Fixed: map[uint32][]byte{1: esegen.Le32(100)},
				},
			},
		},
	}

	dbBytes := esegen.Build(tables, esegen.Options{})
	path := filepath.Join(t.TempDir(), "ntds.dit")
	if err := os.WriteFile(path, dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	p := ntds.New()
	if !p.Detect(`Windows\NTDS\ntds.dit`) {
		t.Fatal("Detect failed for ntds.dit")
	}
	if !p.ConfirmContent(dbBytes[:64]) {
		t.Fatal("ConfirmContent returned false for ESE ntds.dit")
	}

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventADAccountRecord || ev.ArtifactType != model.ArtifactWindowsNTDSDit {
		t.Fatalf("unexpected types: %q / %q", ev.EventType, ev.ArtifactType)
	}
	if ev.User != "svc_backup" {
		t.Errorf("User = %q, want svc_backup", ev.User)
	}
	if ev.Extra["object_sid"] != "S-1-5-21-100-200-300-1105" {
		t.Errorf("object_sid = %q, want S-1-5-21-100-200-300-1105", ev.Extra["object_sid"])
	}
	if ev.Extra["sid_history"] != "S-1-5-21-100-200-300-519" || ev.Extra["has_sid_history"] != "true" {
		t.Errorf("sid_history = %q / %q", ev.Extra["has_sid_history"], ev.Extra["sid_history"])
	}
	if ev.Extra["dont_req_preauth"] != "true" || ev.Extra["has_shadow_credentials"] != "true" || ev.Extra["admin_count"] != "1" {
		t.Errorf("unexpected posture flags: %+v", ev.Extra)
	}
	if !ev.Timestamp.Equal(created) {
		t.Errorf("Timestamp = %s, want %s", ev.Timestamp, created)
	}
	if strings.Contains(res.Raw[0].Raw, "TOP_SECRET_HASH_MUST_NOT_APPEAR") {
		t.Fatal("password column bytes leaked into Raw evidence!")
	}
}
