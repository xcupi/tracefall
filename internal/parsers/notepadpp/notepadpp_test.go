package notepadpp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestDetectPaths(t *testing.T) {
	p := New()
	wantTrue := []string{
		`Users/alice/AppData/Roaming/Notepad++/session.xml`,
		`Users\alice\AppData\Roaming\Notepad++\config.xml`,
		`Users/alice/AppData/Roaming/Notepad++/backup/new 1@2026-04-10_142233`,
		`Users/alice/AppData/Roaming/NOTEPAD++/backup/notes.ps1@2026-04-10_090000`,
		`Notepad++/backup/scratch.txt`,
	}
	for _, path := range wantTrue {
		if !p.Detect(path) {
			t.Errorf("Detect(%q) = false, want true", path)
		}
	}

	wantFalse := []string{
		`Users/alice/AppData/Roaming/OtherApp/session.xml`,
		`Users/alice/AppData/Roaming/Notepad++/shortcuts.xml`,
		`Users/alice/AppData/Roaming/Notepad++/backup/desktop.ini`,
		`Windows/System32/config.xml`,
	}
	for _, path := range wantFalse {
		if p.Detect(path) {
			t.Errorf("Detect(%q) = true, want false", path)
		}
	}
}

func TestParseSessionXML(t *testing.T) {
	dir := t.TempDir()
	nppDir := filepath.Join(dir, "Users", "alice", "AppData", "Roaming", "Notepad++")
	if err := os.MkdirAll(nppDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 2026-04-10T12:00:00Z in Windows FILETIME = 134202960000000000
	// high = 134202960000000000 >> 32 = 31246558, low = 134202960000000000 & 0xffffffff = 2905055232
	const targetFT uint64 = (1775822400 + 11644473600) * 10_000_000
	_ = targetFT
	xmlBody := `<?xml version="1.0" encoding="UTF-8" ?>
<NotepadPlus>
    <Session activeView="0">
        <mainView activeIndex="0">
            <File firstVisibleLine="0" lang="PowerShell" encoding="-1" filename="C:\Users\alice\Desktop\deploy.ps1" backupFilePath="C:\Users\alice\AppData\Roaming\Notepad++\backup\deploy.ps1@2026-04-10_120000" originalFileLastModifTimestamp="1775822400" />
            <File firstVisibleLine="0" lang="Normal Text" encoding="-1" filename="new 1" backupFilePath="C:\Users\alice\AppData\Roaming\Notepad++\backup\new 1@2026-04-10_120500" originalFileLastModifTimestamp="0" />
        </mainView>
        <subView activeIndex="0">
            <File firstVisibleLine="0" lang="Batch" encoding="-1" filename="C:\Temp\run.bat" originalFileLastModifTimestamp="1775826000" />
        </subView>
    </Session>
</NotepadPlus>`

	sessPath := filepath.Join(nppDir, "session.xml")
	if err := os.WriteFile(sessPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(sessPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Roaming/Notepad++/session.xml",
	})
	if err != nil {
		t.Fatalf("ParseWithContext session.xml failed: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(res.Events))
	}

	e0 := res.Events[0]
	if e0.EventType != model.EventEditorSession || e0.ArtifactType != model.ArtifactNotepadPP {
		t.Errorf("types = %s/%s", e0.EventType, e0.ArtifactType)
	}
	if e0.User != "alice" {
		t.Errorf("User = %q, want alice", e0.User)
	}
	if e0.FilePath != `C:\Users\alice\Desktop\deploy.ps1` {
		t.Errorf("FilePath = %q", e0.FilePath)
	}
	if e0.Extra["entry_kind"] != "session_tab" || e0.Extra["language"] != "PowerShell" {
		t.Errorf("unexpected extras: %+v", e0.Extra)
	}
	if !e0.Timestamp.Equal(time.Unix(1775822400, 0).UTC()) {
		t.Errorf("Timestamp = %v, want 2026-04-10T12:00:00Z", e0.Timestamp)
	}
	if !res.Events[1].Timestamp.IsZero() {
		t.Errorf("unsaved tab with 0 timestamp should be undated, got %v", res.Events[1].Timestamp)
	}
	if e0.ComputeDedupHash() == res.Events[1].ComputeDedupHash() {
		t.Error("distinct session tabs collapsed to same dedup hash")
	}
}

func TestParseSessionXML_NegativeSigned32BitFiletimeLowWord(t *testing.T) {
	dir := t.TempDir()
	nppDir := filepath.Join(dir, "Users", "alice", "AppData", "Roaming", "Notepad++")
	if err := os.MkdirAll(nppDir, 0o755); err != nil {
		t.Fatal(err)
	}

	xmlBody := `<?xml version="1.0" encoding="UTF-8" ?>
<NotepadPlus>
    <Session activeView="0">
        <mainView activeIndex="0">
            <File firstVisibleLine="0" lang="Normal Text" encoding="-1" filename="C:\Users\alice\Desktop\notes.txt" originalFileLastModifTimestamp="-1354503710" originalFileLastModifTimestampHigh="31047188" />
            <File firstVisibleLine="0" lang="Normal Text" encoding="-1" filename="C:\Users\alice\Desktop\overflow.txt" originalFileLastModifTimestamp="-9999999999999" originalFileLastModifTimestampHigh="31047188" />
        </mainView>
    </Session>
</NotepadPlus>`

	sessPath := filepath.Join(nppDir, "session.xml")
	if err := os.WriteFile(sessPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(sessPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Roaming/Notepad++/session.xml",
	})
	if err != nil {
		t.Fatalf("ParseWithContext session.xml failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}

	got := res.Events[0].Timestamp.UTC().Truncate(time.Second)
	want := time.Date(2023, 7, 24, 9, 53, 23, 0, time.UTC)
	if !got.Equal(want) {
		t.Errorf("decoded negative FILETIME low word = %v (exact %v), want %v", got, res.Events[0].Timestamp.UTC(), want)
	}
	if res.Events[0].Extra["timestamp_basis"] != "Windows FILETIME (UTC) originalFileLastModifTimestamp" {
		t.Errorf("timestamp_basis = %q", res.Events[0].Extra["timestamp_basis"])
	}
	if !res.Events[1].Timestamp.IsZero() {
		t.Errorf("out-of-range int32 low word unexpectedly decoded to %v", res.Events[1].Timestamp)
	}
}

func TestParseConfigXML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.xml")
	xmlBody := `<?xml version="1.0" encoding="UTF-8" ?>
<NotepadPlus>
    <FindHistory nbMaxFindHistoryPath="10">
        <Path name="C:\Users\alice\Documents" />
        <Find name="AdminToken" />
        <Find name="10.0.0.5" />
        <Replace name="REDACTED" />
    </FindHistory>
    <History nbMaxFile="10">
        <File filename="C:\Users\alice\Desktop\notes.txt" />
        <File filename="C:\Temp\script.ps1" />
    </History>
</NotepadPlus>`
	if err := os.WriteFile(cfgPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(cfgPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Roaming/Notepad++/config.xml",
	})
	if err != nil {
		t.Fatalf("ParseWithContext config.xml failed: %v", err)
	}
	if len(res.Events) != 6 {
		t.Fatalf("got %d events, want 6 (2 history + 2 find + 1 replace + 1 find_path)", len(res.Events))
	}

	kinds := map[string]int{}
	hashes := map[string]bool{}
	for _, ev := range res.Events {
		kinds[ev.Extra["entry_kind"]]++
		h := ev.ComputeDedupHash()
		if hashes[h] {
			t.Errorf("duplicate dedup hash across config.xml entries: %+v", ev)
		}
		hashes[h] = true
	}
	if kinds["recent_file"] != 2 || kinds["find_history"] != 2 || kinds["replace_history"] != 1 || kinds["find_path"] != 1 {
		t.Errorf("unexpected kind counts: %+v", kinds)
	}
}

func TestParseBackupFilePreviewAndTimestamps(t *testing.T) {
	dir := t.TempDir()
	bdir := filepath.Join(dir, "Users", "bob", "AppData", "Roaming", "Notepad++", "backup")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Long content > 2048 runes to test bounded preview truncation.
	longBody := "operator scratchpad: internal host 198.51.100.77\n" + strings.Repeat("A", 2500)
	bPath := filepath.Join(bdir, "new 1@2026-04-10_142233")
	if err := os.WriteFile(bPath, []byte(longBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without TimeBasis: stays undated with backup_timestamp + local_time_recorded preserved.
	res, err := New().ParseWithContext(bPath, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Roaming/Notepad++/backup/new 1@2026-04-10_142233",
	})
	if err != nil {
		t.Fatalf("ParseWithContext backup failed: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.User != "bob" || ev.FilePath != "new 1" {
		t.Errorf("user/filepath = %q/%q, want bob / new 1", ev.User, ev.FilePath)
	}
	if !ev.Timestamp.IsZero() {
		t.Errorf("Timestamp without TimeBasis = %v, want zero", ev.Timestamp)
	}
	if ev.Extra["backup_timestamp"] != "2026-04-10 14:22:33" {
		t.Errorf("backup_timestamp = %q", ev.Extra["backup_timestamp"])
	}
	if len([]rune(ev.Extra["content_preview"])) != maxPreviewChars {
		t.Errorf("content_preview length = %d runes, want %d", len([]rune(ev.Extra["content_preview"])), maxPreviewChars)
	}
	if ev.Extra["content_preview_truncated"] != "true" {
		t.Errorf("content_preview_truncated = %q, want true", ev.Extra["content_preview_truncated"])
	}
	if !strings.Contains(ev.Extra["content_preview"], "198.51.100.77") {
		t.Errorf("content_preview missing expected snippet: %q", ev.Extra["content_preview"])
	}

	// With TimeBasis (UTC+7 -> ActiveBiasMinutes = -420 -> UTC = local - 7h).
	basis := &parsers.TimeBasis{ActiveBiasMinutes: -420, KeyName: "SE Asia Standard Time", Source: "SYSTEM"}
	resTZ, err := New().ParseWithContext(bPath, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Roaming/Notepad++/backup/new 1@2026-04-10_142233",
		TimeBasis:    basis,
	})
	if err != nil {
		t.Fatalf("ParseWithContext with TimeBasis failed: %v", err)
	}
	wantUTC := time.Date(2026, 4, 10, 7, 22, 33, 0, time.UTC)
	if !resTZ.Events[0].Timestamp.Equal(wantUTC) {
		t.Errorf("Timestamp with TimeBasis = %v, want %v", resTZ.Events[0].Timestamp, wantUTC)
	}

	// UTF-16LE BOM backup file decodes cleanly.
	u16Path := filepath.Join(bdir, "utf16.txt@2026-04-10_150000")
	u16 := utf16.Encode([]rune("hello utf16 backup"))
	rawU16 := []byte{0xFF, 0xFE}
	for _, r := range u16 {
		rawU16 = append(rawU16, byte(r), byte(r>>8))
	}
	if err := os.WriteFile(u16Path, rawU16, 0o600); err != nil {
		t.Fatal(err)
	}
	resU16, err := New().ParseWithContext(u16Path, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Roaming/Notepad++/backup/utf16.txt@2026-04-10_150000",
	})
	if err != nil {
		t.Fatalf("UTF-16 backup parse failed: %v", err)
	}
	if resU16.Events[0].Extra["content_preview"] != "hello utf16 backup" {
		t.Errorf("UTF-16 preview = %q", resU16.Events[0].Extra["content_preview"])
	}
}
