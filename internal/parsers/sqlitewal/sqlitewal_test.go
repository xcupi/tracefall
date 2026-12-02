package sqlitewal

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestSQLiteWALParser_DetectConfirmAndParse(t *testing.T) {
	p := New()
	if !p.Detect("Users/alice/AppData/Local/Google/Chrome/User Data/Default/History-wal") {
		t.Fatal("expected History-wal to be detected")
	}
	if p.Detect("Users/alice/AppData/Local/Google/Chrome/User Data/Default/History") {
		t.Fatal("should not detect non-wal History file")
	}

	const pageSize = 4096
	var buf bytes.Buffer
	hdr := make([]byte, 32)
	binary.BigEndian.PutUint32(hdr[0:4], walMagicLE)
	binary.BigEndian.PutUint32(hdr[4:8], walFormat)
	binary.BigEndian.PutUint32(hdr[8:12], pageSize)
	binary.BigEndian.PutUint32(hdr[16:20], 0x01020304)
	binary.BigEndian.PutUint32(hdr[20:24], 0x05060708)
	buf.Write(hdr)

	if !p.ConfirmContent(hdr) {
		t.Fatal("expected valid WAL header to be confirmed")
	}
	if p.ConfirmContent([]byte("not a wal header at all")) {
		t.Fatal("should reject non-WAL header")
	}

	// Historical salt-mismatched frame containing exfil URL + secret token that must be redacted.
	fh := make([]byte, 24)
	binary.BigEndian.PutUint32(fh[0:4], 4)
	binary.BigEndian.PutUint32(fh[8:12], 0xDEADBEEF)
	binary.BigEndian.PutUint32(fh[12:16], 0xCAFEBABE)
	buf.Write(fh)

	page := make([]byte, pageSize)
	copy(page[64:], "https://drop.example.org/upload?token=supersecret123456")
	buf.Write(page)

	tmp := filepath.Join(t.TempDir(), "History-wal")
	if err := os.WriteFile(tmp, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := p.ParseWithContext(tmp, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Google/Chrome/User Data/Default/History-wal",
	})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) == 0 {
		t.Fatal("expected carved WAL events")
	}
	ev := res.Events[0]
	if ev.ArtifactType != model.ArtifactSQLiteWAL || ev.EventType != model.EventSQLiteWALCarved {
		t.Fatalf("unexpected event types: %s / %s", ev.ArtifactType, ev.EventType)
	}
	if ev.User != "alice" {
		t.Errorf("User = %q, want alice", ev.User)
	}
	if ev.Extra["wal_historical"] != "true" {
		t.Errorf("wal_historical = %q, want true", ev.Extra["wal_historical"])
	}
	if strings.Contains(ev.Extra["extracted_text"], "supersecret123456") {
		t.Errorf("secret token was not redacted: %q", ev.Extra["extracted_text"])
	}
	if !strings.Contains(ev.Extra["extracted_text"], "[REDACTED]") {
		t.Errorf("expected [REDACTED] marker in %q", ev.Extra["extracted_text"])
	}
}
