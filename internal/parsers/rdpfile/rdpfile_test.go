package rdpfile

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func encodeUTF16LEBOM(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(u)*2)
	out[0], out[1] = 0xFF, 0xFE
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[2+i*2:], v)
	}
	return out
}

func TestParseUTF16DefaultRDP(t *testing.T) {
	raw := encodeUTF16LEBOM("screen mode id:i:2\r\n" +
		"desktopwidth:i:1920\r\n" +
		"desktopheight:i:1080\r\n" +
		"session bpp:i:32\r\n" +
		"full address:s:10.20.30.40\r\n" +
		"username:s:CORP\\jdoe\r\n" +
		"redirectdrives:i:1\r\n" +
		"redirectclipboard:i:1\r\n")

	p := New()
	if !p.Detect(`Users\alice\Documents\Default.rdp`) {
		t.Fatal("Detect failed for Default.rdp")
	}
	if !p.ConfirmContent(raw) {
		t.Fatal("ConfirmContent rejected UTF-16LE Default.rdp")
	}

	path := filepath.Join(t.TempDir(), "Default.rdp")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.ParseWithContext(path, parsers.ParseContext{
		EvidencePath: "Users/alice/Documents/Default.rdp",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventRDPConnectionProfile {
		t.Errorf("EventType = %q", ev.EventType)
	}
	if ev.ArtifactType != model.ArtifactRDPProfile {
		t.Errorf("ArtifactType = %q", ev.ArtifactType)
	}
	if !ev.Timestamp.IsZero() {
		t.Errorf("Timestamp must stay zero, got %v", ev.Timestamp)
	}
	if ev.NetworkDest != "10.20.30.40" {
		t.Errorf("NetworkDest = %q", ev.NetworkDest)
	}
	if ev.User != `CORP\jdoe` {
		t.Errorf("User = %q", ev.User)
	}
	if ev.Extra["resolution"] != "1920x1080" || ev.Extra["desktop_width"] != "1920" || ev.Extra["desktop_height"] != "1080" {
		t.Errorf("resolution fields = %v", ev.Extra)
	}
	if ev.Extra["profile_owner"] != "alice" || ev.Extra["redirect_drives"] != "1" {
		t.Errorf("owner/redirect = %v", ev.Extra)
	}
}

func TestParseRejectsNonRDPText(t *testing.T) {
	p := New()
	if p.ConfirmContent([]byte("hello world: not an rdp file\n")) {
		t.Fatal("ConfirmContent accepted arbitrary text")
	}
	path := filepath.Join(t.TempDir(), "fake.rdp")
	if err := os.WriteFile(path, []byte("just plain notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Parse(path); err == nil {
		t.Fatal("expected error for non-RDP content")
	}
}
