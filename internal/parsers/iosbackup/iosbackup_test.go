package iosbackup

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/appleplist"
	"tracefall/internal/parsers"
)

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	if p.Name() != "iosbackup@1" {
		t.Fatalf("Name() = %q, want iosbackup@1", p.Name())
	}
	if p.ArtifactType() != "ios_logical_backup" {
		t.Fatalf("ArtifactType() = %q, want ios_logical_backup", p.ArtifactType())
	}

	detectCases := []struct {
		path string
		want bool
	}{
		// Positive matches
		{"Users/alice/Library/Application Support/MobileSync/Backup/00008110-ABCD/Manifest.db", true},
		{"MobileSync/Backup/UDID/Manifest.plist", true},
		{"MobileSync/Backup/UDID/Status.plist", true},
		{"Users/alice/Library/Application Support/MobileSync/Backup/UDID/Info.plist", true},
		{"evidence/ios_backup/UDID/Info.plist", true},
		{"evidence/iOSBackup/Info.plist", true},
		{"triage/iPhone_Backup_2026/Info.plist", true},
		{"triage/iPad_Backup/Info.plist", true},
		{`Users\alice\AppData\Roaming\Apple Computer\MobileSync\Backup\UDID\Manifest.db`, true},

		// Anti-collision: normal macOS app Info.plist files must NEVER match
		{"Applications/Safari.app/Contents/Info.plist", false},
		{"System/Library/CoreServices/Finder.app/Contents/Info.plist", false},
		{"Users/alice/Applications/Custom.app/Contents/Info.plist", false},
		{"MobileSync/Backup/UDID/Embedded.app/Contents/Info.plist", false},
		{"Info.plist", false},
		{"Library/Preferences/com.apple.finder.plist", false},

		// Reject AppleDouble and SQLite sidecars
		{"MobileSync/Backup/UDID/._Manifest.db", false},
		{"MobileSync/Backup/UDID/._Manifest.plist", false},
		{"MobileSync/Backup/UDID/Manifest.db-wal", false},
		{"MobileSync/Backup/UDID/Manifest.db-shm", false},
		{"MobileSync/Backup/UDID/Manifest.db-journal", false},
	}

	for _, tc := range detectCases {
		if got := p.Detect(tc.path); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	// ConfirmContent tests
	if !p.ConfirmContent([]byte("SQLite format 3\x00extra")) {
		t.Error("ConfirmContent rejected valid SQLite magic")
	}
	if !p.ConfirmContent([]byte("bplist00\x00\x01")) {
		t.Error("ConfirmContent rejected bplist00 magic")
	}
	xmlBackup := `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>IsEncrypted</key><true/></dict></plist>`
	if !p.ConfirmContent([]byte(xmlBackup)) {
		t.Error("ConfirmContent rejected valid XML iOS backup plist")
	}
	xmlAppInfo := `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.apple.Safari</string><key>CFBundleExecutable</key><string>Safari</string></dict></plist>`
	if p.ConfirmContent([]byte(xmlAppInfo)) {
		t.Error("ConfirmContent accepted macOS app CFBundleIdentifier Info.plist")
	}
	xmlLaunchd := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.evil.agent</string><key>ProgramArguments</key><array><string>/bin/sh</string></array></dict></plist>`
	if p.ConfirmContent([]byte(xmlLaunchd)) {
		t.Error("ConfirmContent accepted launchd plist")
	}
	if p.ConfirmContent([]byte("plain text not a plist or sqlite")) {
		t.Error("ConfirmContent accepted plain text")
	}
	if p.ConfirmContent(nil) {
		t.Error("ConfirmContent accepted empty header")
	}
}

func makeMBFileBlob(t *testing.T, lastMod, birth, size int64, secretSentinel string) []byte {
	t.Helper()
	mbDict := map[string]any{
		"LastModified": lastMod,
		"Birth":        birth,
		"Size":         size,
		"Mode":         int64(0100644),
		"Digest":       []byte(secretSentinel),
	}
	archive := map[string]any{
		"$archiver": "NSKeyedArchiver",
		"$version":  int64(100000),
		"$top": map[string]any{
			"root": appleplist.UID(1),
		},
		"$objects": []any{
			"$null",
			mbDict,
		},
	}
	b, err := appleplist.EncodeBinary(archive)
	if err != nil {
		t.Fatalf("EncodeBinary MBFile: %v", err)
	}
	return b
}

func TestParseManifestDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Manifest.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	_, err = db.Exec(`CREATE TABLE Files (
		fileID TEXT PRIMARY KEY,
		domain TEXT,
		relativePath TEXT,
		flags INTEGER,
		file BLOB
	)`)
	if err != nil {
		t.Fatalf("create table: %v", err)
	}

	const blobSentinel = "PRIVATE_DIGEST_SENTINEL_DO_NOT_LEAK_4411"
	tccLastMod := int64(1735689600)   // 2025-01-01T00:00:00Z
	safariBirth := int64(1735776000)  // 2025-01-02T00:00:00Z
	profileMod := int64(1735862400)   // 2025-01-03T00:00:00Z
	substrateMod := int64(1735948800) // 2025-01-04T00:00:00Z

	rows := []struct {
		id, domain, rel string
		flags           int64
		blob            []byte
	}{
		{"aaaa1111", "HomeDomain", "Library/TCC/TCC.db", 1, makeMBFileBlob(t, tccLastMod, tccLastMod-100, 32768, blobSentinel)},
		{"bbbb2222", "AppDomain-com.apple.mobilesafari", "Library/Safari/History.db", 1, makeMBFileBlob(t, 0, safariBirth, 65536, blobSentinel)},
		{"cccc3333", "SystemPreferencesDomain", "Library/ConfigurationProfiles/MDM.mobileconfig", 1, makeMBFileBlob(t, profileMod, profileMod-50, 2048, blobSentinel)},
		{"dddd4444", "RootDomain", "Library/MobileSubstrate/DynamicLibraries/evil.dylib", 1, makeMBFileBlob(t, substrateMod, substrateMod-10, 12288, blobSentinel)},
		{"eeee5555", "HomeDomain", "Library/SMS/sms.db", 1, nil},
		{"ffff6666", "HomeDomain", "Library/CallHistoryDB/CallHistory.storedata", 1, nil},
		{"7777aaaa", "HomeDomain", "Library/CoreDuet/Knowledge/knowledgeC.db", 1, nil},
		{"8888bbbb", "HomeDomain", "Library/Biome/streams/restricted/App.InFocus/00001", 1, nil},
		{"9999cccc", "KeychainDomain", "keychain-backup.plist", 1, nil},
		{"0000dddd", "HomeDomain", "Media/DCIM/100APPLE/IMG_0001.JPG", 1, nil},
	}

	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO Files(fileID, domain, relativePath, flags, file) VALUES (?, ?, ?, ?, ?)`,
			r.id, r.domain, r.rel, r.flags, r.blob); err != nil {
			t.Fatalf("insert %s: %v", r.id, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close sqlite: %v", err)
	}

	p := New()
	ctx := parsers.ParseContext{
		EvidencePath: "Users/alice/Library/Application Support/MobileSync/Backup/UDID-1/Manifest.db",
	}
	res, err := p.ParseWithContext(dbPath, ctx)
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	if len(res.Events) != len(rows) || len(res.Raw) != len(rows) {
		t.Fatalf("got %d events / %d raw, want %d", len(res.Events), len(res.Raw), len(rows))
	}
	if res.Coverage.RecordsRead != len(rows) || res.Coverage.Mapped != len(rows) {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}
	if res.Coverage.Undated != 6 {
		t.Fatalf("Coverage.Undated = %d, want 6", res.Coverage.Undated)
	}

	byID := map[string]int{}
	for i, ev := range res.Events {
		byID[ev.Extra["file_id"]] = i
		if ev.EventType != "ios_backup_entry" {
			t.Errorf("Event[%d].EventType = %q", i, ev.EventType)
		}
		if ev.ArtifactType != "ios_logical_backup" {
			t.Errorf("Event[%d].ArtifactType = %q", i, ev.ArtifactType)
		}
		if ev.Parser != "iosbackup@1" {
			t.Errorf("Event[%d].Parser = %q", i, ev.Parser)
		}
		if ev.User != "alice" {
			t.Errorf("Event[%d].User = %q, want alice", i, ev.User)
		}
		if ev.Extra["record_kind"] != "manifest_file" {
			t.Errorf("Event[%d].Extra[record_kind] = %q", i, ev.Extra["record_kind"])
		}
		if res.Raw[i].SourceReference != ev.SourceReference {
			t.Errorf("Raw[%d].SourceReference mismatch", i)
		}
		// Verify zero blob secret leakage.
		if strings.Contains(res.Raw[i].Raw, blobSentinel) {
			t.Fatalf("Raw[%d] leaked MBFile blob sentinel!", i)
		}
		for k, v := range ev.Extra {
			if strings.Contains(v, blobSentinel) {
				t.Fatalf("Extra[%q] leaked MBFile blob sentinel!", k)
			}
		}
	}

	// Verify specific categories & timestamps
	assertCat := func(id, wantCat string) {
		t.Helper()
		idx, ok := byID[id]
		if !ok {
			t.Fatalf("missing file_id %s", id)
		}
		if got := res.Events[idx].Extra["artifact_category"]; got != wantCat {
			t.Errorf("file_id %s artifact_category = %q, want %q", id, got, wantCat)
		}
	}
	assertCat("aaaa1111", "tcc")
	assertCat("bbbb2222", "safari")
	assertCat("cccc3333", "profile")
	assertCat("dddd4444", "jailbreak_or_implant")
	assertCat("eeee5555", "sms")
	assertCat("ffff6666", "call_history")
	assertCat("7777aaaa", "knowledgec")
	assertCat("8888bbbb", "biome")
	assertCat("9999cccc", "keychain")
	assertCat("0000dddd", "other")

	// TCC used LastModified + Size
	tccEv := res.Events[byID["aaaa1111"]]
	if !tccEv.Timestamp.Equal(time.Unix(tccLastMod, 0).UTC()) {
		t.Errorf("TCC timestamp = %v, want %v", tccEv.Timestamp, time.Unix(tccLastMod, 0).UTC())
	}
	if tccEv.Extra["file_size"] != "32768" {
		t.Errorf("TCC file_size = %q, want 32768", tccEv.Extra["file_size"])
	}

	// Safari fell back to Birth when LastModified == 0
	safariEv := res.Events[byID["bbbb2222"]]
	if !safariEv.Timestamp.Equal(time.Unix(safariBirth, 0).UTC()) {
		t.Errorf("Safari timestamp = %v, want %v", safariEv.Timestamp, time.Unix(safariBirth, 0).UTC())
	}
	if safariEv.Extra["file_size"] != "65536" {
		t.Errorf("Safari file_size = %q, want 65536", safariEv.Extra["file_size"])
	}
}

func TestParseManifestDBWALSidecar(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Manifest.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;`); err != nil {
		t.Fatalf("pragma wal: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO Files VALUES ('wal1', 'HomeDomain', 'Library/TCC/TCC.db', 1, NULL)`); err != nil {
		t.Fatalf("insert wal1: %v", err)
	}
	// Hold connection open while copying so WAL is not checkpointed into main DB.
	walPath := dbPath + "-wal"
	if st, err := os.Stat(walPath); err != nil || st.Size() == 0 {
		t.Fatalf("expected non-empty WAL sidecar: err=%v", err)
	}

	// Copy main + -wal (intentionally omitting -shm) into an isolated evidence dir.
	evDir := t.TempDir()
	evDB := filepath.Join(evDir, "Manifest.db")
	for _, suf := range []string{"", "-wal"} {
		data, err := os.ReadFile(dbPath + suf)
		if err != nil {
			t.Fatalf("read %s: %v", suf, err)
		}
		if err := os.WriteFile(evDB+suf, data, 0600); err != nil {
			t.Fatalf("write %s: %v", suf, err)
		}
	}
	db.Close()

	res, err := New().Parse(evDB)
	if err != nil {
		t.Fatalf("Parse WAL Manifest.db: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].Extra["file_id"] != "wal1" {
		t.Fatalf("expected WAL row wal1, got %+v", res.Events)
	}
}

func TestRejectNonManifestSQLite(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Manifest.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE unrelated (id INTEGER, note TEXT)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	db.Close()

	_, err = New().Parse(dbPath)
	if !errors.Is(err, ErrNotIOSManifestDB) {
		t.Fatalf("expected ErrNotIOSManifestDB, got %v", err)
	}
}

func TestParseManifestDBMissingFileColumnAndRowCap(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Manifest.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	// Schema variant without optional "file" BLOB column.
	if _, err := db.Exec(`CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	for _, r := range [][3]string{
		{"id1", "HomeDomain", "Library/TCC/TCC.db"},
		{"id2", "HomeDomain", "Library/SMS/sms.db"},
		{"id3", "HomeDomain", "Library/Safari/History.db"},
	} {
		if _, err := db.Exec(`INSERT INTO Files VALUES (?, ?, ?, 1)`, r[0], r[1], r[2]); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	db.Close()

	origCap := maxRows
	maxRows = 2
	defer func() { maxRows = origCap }()

	res, err := New().Parse(dbPath)
	if err != nil {
		t.Fatalf("Parse missing file col: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("expected 2 events under row cap, got %d/%d", len(res.Events), len(res.Raw))
	}
	if !res.Coverage.LimitReached {
		t.Fatalf("expected Coverage.LimitReached=true")
	}
	if res.Coverage.Undated != 2 {
		t.Fatalf("expected Coverage.Undated=2, got %d", res.Coverage.Undated)
	}
}

func TestParseManifestPlistBinaryAndXMLZeroSecretLeakage(t *testing.T) {
	const (
		keybagSentinel      = "KEYBAG_SECRET_SENTINEL_9988"
		manifestKeySentinel = "MANIFEST_KEY_SECRET_7766"
		rawSerialSentinel   = "C39SERIALSECRET1122"
		imeiSentinel        = "359999000012345"
		iccidSentinel       = "89014103211118510720"
		appBlobSentinel     = "APP_RAW_BLOB_SECRET_5544"
	)
	backupTime := time.Date(2025, 6, 15, 14, 30, 0, 0, time.UTC)

	// 1. Binary Manifest.plist (bplist00)
	bplistDict := map[string]any{
		"IsEncrypted":  true,
		"Date":         backupTime,
		"BackupKeyBag": []byte(keybagSentinel),
		"ManifestKey":  []byte(manifestKeySentinel),
		"Applications": map[string]any{
			"com.example.app": []byte(appBlobSentinel),
		},
		"Lockdown": map[string]any{
			"DeviceName":     "Alice's iPhone",
			"ProductType":    "iPhone16,2",
			"ProductVersion": "18.1.1",
			"BuildVersion":   "22B91",
			"SerialNumber":   rawSerialSentinel,
			"IMEI":           imeiSentinel,
			"ICCID":          iccidSentinel,
		},
	}
	binBytes, err := appleplist.EncodeBinary(bplistDict)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}

	dir := t.TempDir()
	binPath := filepath.Join(dir, "Manifest.plist")
	if err := os.WriteFile(binPath, binBytes, 0600); err != nil {
		t.Fatalf("write binary Manifest.plist: %v", err)
	}

	p := New()
	ctx := parsers.ParseContext{
		EvidencePath: "Users/alice/Library/Application Support/MobileSync/Backup/UDID-1/Manifest.plist",
	}
	res, err := p.ParseWithContext(binPath, ctx)
	if err != nil {
		t.Fatalf("ParseWithContext binary Manifest.plist: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1", len(res.Events), len(res.Raw))
	}
	ev := res.Events[0]
	raw := res.Raw[0].Raw

	if !ev.Timestamp.Equal(backupTime) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, backupTime)
	}
	if ev.Extra["record_kind"] != "backup_metadata" ||
		ev.Extra["plist_name"] != "Manifest.plist" ||
		ev.Extra["is_encrypted"] != "true" ||
		ev.Extra["device_name"] != "Alice's iPhone" ||
		ev.Extra["product_type"] != "iPhone16,2" ||
		ev.Extra["product_version"] != "18.1.1" ||
		ev.Extra["build_version"] != "22B91" ||
		ev.Extra["serial_number_present"] != "true" ||
		ev.Extra["plist_format"] != "bplist00" {
		t.Errorf("unexpected binary Manifest.plist Extra: %+v", ev.Extra)
	}

	sentinels := []string{keybagSentinel, manifestKeySentinel, rawSerialSentinel, imeiSentinel, iccidSentinel, appBlobSentinel}
	for _, s := range sentinels {
		if strings.Contains(raw, s) {
			t.Fatalf("RawEvidence leaked secret sentinel %q: %s", s, raw)
		}
		for k, v := range ev.Extra {
			if strings.Contains(v, s) {
				t.Fatalf("Extra[%q] leaked secret sentinel %q", k, s)
			}
		}
	}

	// Verify RawEvidence is valid JSON matching SourceReference.
	var parsedRaw map[string]any
	if err := json.Unmarshal([]byte(raw), &parsedRaw); err != nil {
		t.Fatalf("RawEvidence invalid JSON: %v", err)
	}
	if res.Raw[0].SourceReference != ev.SourceReference {
		t.Errorf("SourceReference mismatch: %q vs %q", res.Raw[0].SourceReference, ev.SourceReference)
	}

	// 2. XML Manifest.plist
	xmlManifest := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>IsEncrypted</key>
	<true/>
	<key>Date</key>
	<date>2025-06-15T14:30:00Z</date>
	<key>BackupKeyBag</key>
	<data>S0VZQkFHX1NFQ1JFVF9TRU5USU5FTF85OTg4</data>
	<key>ManifestKey</key>
	<data>TUFOSUZFU1RfS0VZX1NFQ1JFVF83NzY2</data>
	<key>Lockdown</key>
	<dict>
		<key>DeviceName</key>
		<string>Bob's iPad</string>
		<key>ProductType</key>
		<string>iPad14,3</string>
		<key>ProductVersion</key>
		<string>18.0</string>
		<key>BuildVersion</key>
		<string>22A3354</string>
		<key>SerialNumber</key>
		<string>C39SERIALSECRET1122</string>
	</dict>
</dict>
</plist>`
	xmlPath := filepath.Join(dir, "Manifest_xml.plist")
	if err := os.WriteFile(xmlPath, []byte(xmlManifest), 0600); err != nil {
		t.Fatalf("write xml Manifest.plist: %v", err)
	}
	resXML, err := p.ParseWithContext(xmlPath, parsers.ParseContext{EvidencePath: "ios_backup/UDID/Manifest.plist"})
	if err != nil {
		t.Fatalf("ParseWithContext XML Manifest.plist: %v", err)
	}
	if resXML.Events[0].Extra["plist_format"] != "xml" || resXML.Events[0].Extra["is_encrypted"] != "true" {
		t.Errorf("unexpected XML Manifest.plist Extra: %+v", resXML.Events[0].Extra)
	}
	for _, s := range sentinels {
		if strings.Contains(resXML.Raw[0].Raw, s) {
			t.Fatalf("XML RawEvidence leaked sentinel %q", s)
		}
	}
}

func TestParseInfoPlistStatusPlistAndRejectAppInfoPlist(t *testing.T) {
	dir := t.TempDir()
	p := New()

	// 1. iOS Backup Info.plist (XML)
	infoXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Device Name</key>
	<string>Corporate iPhone</string>
	<key>Product Type</key>
	<string>iPhone15,3</string>
	<key>Product Version</key>
	<string>17.6.1</string>
	<key>Build Version</key>
	<string>21G93</string>
	<key>Serial Number</key>
	<string>SENSITIVE_SERIAL_999</string>
	<key>IMEI</key>
	<string>351111222233334</string>
	<key>ICCID</key>
	<string>8901260000000000001F</string>
	<key>Unique Identifier</key>
	<string>00008110-0011223344556677</string>
	<key>Last Backup Date</key>
	<date>2025-05-01T08:15:00Z</date>
	<key>SyncSettings</key>
	<dict><key>Secret</key><string>SYNC_SECRET_XYZ</string></dict>
</dict>
</plist>`
	infoPath := filepath.Join(dir, "Info.plist")
	if err := os.WriteFile(infoPath, []byte(infoXML), 0600); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}
	resInfo, err := p.ParseWithContext(infoPath, parsers.ParseContext{
		EvidencePath: "Users/analyst/Library/Application Support/MobileSync/Backup/UDID/Info.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext Info.plist: %v", err)
	}
	evInfo := resInfo.Events[0]
	if evInfo.Extra["plist_name"] != "Info.plist" ||
		evInfo.Extra["device_name"] != "Corporate iPhone" ||
		evInfo.Extra["product_type"] != "iPhone15,3" ||
		evInfo.Extra["serial_number_present"] != "true" {
		t.Errorf("unexpected Info.plist Extra: %+v", evInfo.Extra)
	}
	wantInfoTS := time.Date(2025, 5, 1, 8, 15, 0, 0, time.UTC)
	if !evInfo.Timestamp.Equal(wantInfoTS) {
		t.Errorf("Info.plist Timestamp = %v, want %v", evInfo.Timestamp, wantInfoTS)
	}
	for _, secret := range []string{"SENSITIVE_SERIAL_999", "351111222233334", "8901260000000000001F", "SYNC_SECRET_XYZ"} {
		if strings.Contains(resInfo.Raw[0].Raw, secret) {
			t.Fatalf("Info.plist RawEvidence leaked %q", secret)
		}
	}

	// 2. Status.plist (binary)
	statusTime := time.Date(2025, 7, 1, 12, 0, 0, 0, time.UTC)
	statusBytes, err := appleplist.EncodeBinary(map[string]any{
		"BackupState":   "new",
		"SnapshotState": "finished",
		"IsFullBackup":  true,
		"Date":          statusTime,
		"Version":       "3.3",
	})
	if err != nil {
		t.Fatalf("EncodeBinary Status.plist: %v", err)
	}
	statusPath := filepath.Join(dir, "Status.plist")
	if err := os.WriteFile(statusPath, statusBytes, 0600); err != nil {
		t.Fatalf("write Status.plist: %v", err)
	}
	resStatus, err := p.ParseWithContext(statusPath, parsers.ParseContext{
		EvidencePath: "ios_backup/UDID/Status.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext Status.plist: %v", err)
	}
	evStatus := resStatus.Events[0]
	if evStatus.Extra["backup_state"] != "new" ||
		evStatus.Extra["snapshot_state"] != "finished" ||
		evStatus.Extra["is_full_backup"] != "true" ||
		evStatus.Extra["plist_name"] != "Status.plist" {
		t.Errorf("unexpected Status.plist Extra: %+v", evStatus.Extra)
	}
	if !evStatus.Timestamp.Equal(statusTime) {
		t.Errorf("Status.plist Timestamp = %v, want %v", evStatus.Timestamp, statusTime)
	}

	// 3. Reject normal macOS .app/Contents/Info.plist even if passed directly to ParseWithContext
	appInfoXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.apple.TextEdit</string>
	<key>CFBundleExecutable</key>
	<string>TextEdit</string>
	<key>CFBundleVersion</key>
	<string>400</string>
</dict>
</plist>`
	appInfoPath := filepath.Join(dir, "AppInfo.plist")
	if err := os.WriteFile(appInfoPath, []byte(appInfoXML), 0600); err != nil {
		t.Fatalf("write AppInfo.plist: %v", err)
	}
	_, err = p.ParseWithContext(appInfoPath, parsers.ParseContext{
		EvidencePath: "Applications/TextEdit.app/Contents/Info.plist",
	})
	if !errors.Is(err, ErrNotIOSBackupPlist) {
		t.Fatalf("expected ErrNotIOSBackupPlist for app Info.plist, got %v", err)
	}
}
