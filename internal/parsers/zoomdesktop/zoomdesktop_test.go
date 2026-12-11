package zoomdesktop

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeZoomFile(t *testing.T, dir, rel string, data []byte) string {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	return full
}

func encryptedBlob(n int, seed int64) []byte {
	b := make([]byte, n)
	r := rand.New(rand.NewSource(seed))
	r.Read(b) //nolint:errcheck // deterministic test fixture
	return b
}

func TestParserIdentity(t *testing.T) {
	p := New()
	if p.Name() != "zoomdesktop@1" {
		t.Fatalf("Name = %q", p.Name())
	}
	if p.ArtifactType() != "zoom_desktop" {
		t.Fatalf("ArtifactType = %q", p.ArtifactType())
	}
	var _ parsers.ContentConfirmer = p
	var _ parsers.ContextualParser = p
}

func TestDetect(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{`Users/alice/AppData/Roaming/Zoom/data/Zoom.us.ini`, true},
		{`Users/alice/Library/Application Support/zoom.us/data/zoom.us.ini`, true},
		{`Users/alice/AppData/Roaming/Zoom/data/zoomus.enc.db`, true},
		{`Users/alice/AppData/Roaming/Zoom/data/zoommeeting.enc.db`, true},
		{`Users/alice/AppData/Roaming/Zoom/data/calendar-history-meeting.enc.db`, true},
		{`Users/alice/AppData/Roaming/Zoom/data/1234567890@xmpp.zoom.us/foo.encks.db`, true},
		{`Users/alice/AppData/Roaming/Zoom/data/1234567890@xmpp.zoom.us/client.config`, true},
		{`Users/alice/AppData/Roaming/Zoom/data/client.config`, false},
		{`Users/alice/AppData/Roaming/Zoom/data/zoom_meeting.db`, false},
		{`Users/alice/Documents/notes.ini`, false},
		{`Users/alice/AppData/Roaming/Slack/storage/root-state.json`, false},
		{``, false},
	}
	p := New()
	for _, tc := range cases {
		if got := p.Detect(tc.path); got != tc.want {
			t.Errorf("Detect(%q) = %t, want %t", tc.path, got, tc.want)
		}
	}
}

func TestConfirmContent(t *testing.T) {
	cases := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"zoom chat section", []byte("[General]\r\n[ZoomChat]\r\nfoo=bar\r\n"), true},
		{"dpapi key", []byte("win_osencrypt_key=ZWOSKEYabc\r\n"), true},
		{"com.zoom preference", []byte("config=com.zoom.conf\r\n"), true},
		{"new im profile", []byte("[zoom_new_im]\r\nlast_im_selected_page=1\r\n"), true},
		{"plain sqlite", append([]byte("SQLite format 3\x00"), make([]byte, 600)...), false},
		{"encrypted", encryptedBlob(512, 7), true},
		{"too short", encryptedBlob(64, 9), false},
		{"plain prose", []byte(strings.Repeat("hello world, this is an ordinary text file. ", 20)), false},
		{"empty", nil, false},
	}
	p := New()
	for _, tc := range cases {
		if got := p.ConfirmContent(tc.header); got != tc.want {
			t.Errorf("%s: ConfirmContent = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestParseZoomINIInventory(t *testing.T) {
	const rel = `Users/alice/AppData/Roaming/Zoom/data/Zoom.us.ini`
	const blob = "ZWOSKEY" + "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA=="
	ini := "[General]\r\nlang_id=1033\r\n" + "win_osencrypt_key=" + blob + "\r\n[ZoomChat]\r\nfoo=bar\r\n"
	dir := t.TempDir()
	full := writeZoomFile(t, dir, rel, []byte(ini))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.ArtifactType != "zoom_desktop" || ev.EventType != model.EventCollabSession {
		t.Fatalf("artifact/event = %q/%q", ev.ArtifactType, ev.EventType)
	}
	if ev.User != "alice" {
		t.Fatalf("User = %q", ev.User)
	}
	if ev.Extra["has_dpapi_osencrypt_key"] != "true" {
		t.Fatalf("has_dpapi_osencrypt_key = %q", ev.Extra["has_dpapi_osencrypt_key"])
	}
	if ev.Extra["key_prefix"] != "ZWOSKEY" {
		t.Fatalf("key_prefix = %q", ev.Extra["key_prefix"])
	}
	if ev.Extra["lang_id"] != "1033" {
		t.Fatalf("lang_id = %q", ev.Extra["lang_id"])
	}
	if want := "Users/alice/AppData/Roaming/Zoom/data"; ev.Extra["data_directory"] != want {
		t.Fatalf("data_directory = %q, want %q", ev.Extra["data_directory"], want)
	}
	if !strings.Contains(ev.Extra["sections"], "ZoomChat") {
		t.Fatalf("sections = %q, want ZoomChat listed", ev.Extra["sections"])
	}
	assertNoKeyMaterial(t, blob, fmt.Sprintf("%+v", ev), res.Raw)
}

func TestParseZoomININoKey(t *testing.T) {
	const rel = `Users/alice/Library/Application Support/zoom.us/data/Zoom.us.ini`
	dir := t.TempDir()
	full := writeZoomFile(t, dir, rel, []byte("[General]\r\nlang_id=1033\r\n[ZoomChat]\r\n"))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["has_dpapi_osencrypt_key"] != "false" {
		t.Fatalf("has_dpapi_osencrypt_key = %q", ev.Extra["has_dpapi_osencrypt_key"])
	}
	if _, ok := ev.Extra["key_prefix"]; ok {
		t.Fatalf("key_prefix must be absent when no key is stored, got %q", ev.Extra["key_prefix"])
	}
}

func TestParseEncryptedDBInventory(t *testing.T) {
	const rel = `Users/alice/AppData/Roaming/Zoom/data/987654321@xmpp.zoom.us/zoomus.enc.db`
	dir := t.TempDir()
	blob := encryptedBlob(4096, 11)
	full := writeZoomFile(t, dir, rel, blob)

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["db_name"] != "zoomus.enc.db" {
		t.Fatalf("db_name = %q", ev.Extra["db_name"])
	}
	if ev.Extra["file_size_bytes"] != "4096" {
		t.Fatalf("file_size_bytes = %q", ev.Extra["file_size_bytes"])
	}
	if ev.Extra["encryption_format"] != "sqlcipher_dpapi_protected" {
		t.Fatalf("encryption_format = %q", ev.Extra["encryption_format"])
	}
	if ev.Extra["xmpp_jid"] != "987654321@xmpp.zoom.us" {
		t.Fatalf("xmpp_jid = %q", ev.Extra["xmpp_jid"])
	}
	if ev.User != "alice" {
		t.Fatalf("User = %q", ev.User)
	}
	if len(res.Raw) != 1 || len(res.Raw[0].Raw) > 256 {
		t.Fatalf("raw evidence should be a short inventory row, got %d rows", len(res.Raw))
	}
}

func TestParseEncryptedDBRejectsPlaintextSQLite(t *testing.T) {
	const rel = `Users/alice/AppData/Roaming/Zoom/data/zoommeeting.enc.db`
	dir := t.TempDir()
	full := writeZoomFile(t, dir, rel, append([]byte("SQLite format 3\x00"), make([]byte, 4096)...))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 0 || len(res.Raw) != 0 {
		t.Fatalf("plaintext SQLite must not be inventoried as encrypted: %d events", len(res.Events))
	}
}

func TestParseEncryptedDBRejectsTinyFile(t *testing.T) {
	const rel = `Users/alice/AppData/Roaming/Zoom/data/zoommeeting.enc.db`
	dir := t.TempDir()
	full := writeZoomFile(t, dir, rel, encryptedBlob(512, 13))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("truncated placeholder must not be inventoried: %d events", len(res.Events))
	}
}

func TestParseClientConfigProfile(t *testing.T) {
	const rel = `Users/alice/AppData/Roaming/Zoom/data/123456789@xmpp.zoom.us/client.config`
	ini := "[zoom_new_im]\r\nlast_im_selected_page=2\r\nis_start_with_video=1\r\n"
	dir := t.TempDir()
	full := writeZoomFile(t, dir, rel, []byte(ini))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["xmpp_jid"] != "123456789@xmpp.zoom.us" {
		t.Fatalf("xmpp_jid = %q", ev.Extra["xmpp_jid"])
	}
	if ev.Extra["last_im_selected_page"] != "2" {
		t.Fatalf("last_im_selected_page = %q", ev.Extra["last_im_selected_page"])
	}
	if ev.Extra["is_start_with_video"] != "1" {
		t.Fatalf("is_start_with_video = %q", ev.Extra["is_start_with_video"])
	}
}

func TestParseRejectsUnconfirmedContent(t *testing.T) {
	const rel = `Users/alice/AppData/Roaming/Zoom/data/Zoom.us.ini`
	dir := t.TempDir()
	full := writeZoomFile(t, dir, rel, []byte("this is not a zoom configuration file\n"))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("unconfirmed content must yield zero events, got %d", len(res.Events))
	}
}

func TestParseRejectsOversizedFile(t *testing.T) {
	const rel = `Users/alice/AppData/Roaming/Zoom/data/Zoom.us.ini`
	dir := t.TempDir()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	f, err := os.Create(full)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := f.Truncate(maxFileBytes + 1); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	f.Close()

	if _, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel}); err == nil {
		t.Fatal("expected size-limit error")
	}
}

// assertNoKeyMaterial fails if the DPAPI blob shows up anywhere in the event
// or raw-evidence output. This is the parser's core safety property.
func assertNoKeyMaterial(t *testing.T, blob, evText string, raw []model.RawEvidence) {
	t.Helper()
	if strings.Contains(evText, blob) || strings.Contains(evText, blob[len("ZWOSKEY"):]) {
		t.Fatalf("event leaked the DPAPI blob: %s", evText)
	}
	for _, r := range raw {
		if strings.Contains(r.Raw, blob) || strings.Contains(r.Raw, blob[len("ZWOSKEY"):]) {
			t.Fatalf("raw evidence leaked the DPAPI blob: %s", r.Raw)
		}
	}
}
