package androidbackup

import (
	"archive/tar"
	"bytes"
	"compress/zlib"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestAndroidBackup_AB_PackagesXML_ADBKeys_UsageStats(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. Unencrypted compressed Android .ab backup containing an app entry
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	hdr := &tar.Header{Name: "apps/com.stealth.monitor/db/logs.db", Size: 4, Mode: 0600, ModTime: time.Date(2026, 2, 10, 8, 0, 0, 0, time.UTC)}
	_ = tw.WriteHeader(hdr)
	_, _ = tw.Write([]byte("test"))
	_ = tw.Close()
	var zBuf bytes.Buffer
	zw := zlib.NewWriter(&zBuf)
	_, _ = zw.Write(tarBuf.Bytes())
	_ = zw.Close()

	abBytes := append([]byte("ANDROID BACKUP\n5\n1\nnone\n"), zBuf.Bytes()...)
	abPath := filepath.Join(dir, "device_backup.ab")
	if !p.Detect("android/device_backup.ab") || !p.ConfirmContent(abBytes[:64]) {
		t.Fatal("failed to detect/confirm .ab backup")
	}
	if err := os.WriteFile(abPath, abBytes, 0600); err != nil {
		t.Fatal(err)
	}
	resAB, err := p.ParseWithContext(abPath, parsers.ParseContext{EvidencePath: "android/device_backup.ab"})
	if err != nil || len(resAB.Events) != 2 {
		t.Fatalf("Parse .ab failed: len=%d err=%v", len(resAB.Events), err)
	}
	if resAB.Events[0].Extra["encrypted"] != "false" || resAB.Events[1].Extra["package_name"] != "com.stealth.monitor" {
		t.Fatalf("unexpected .ab events: %+v", resAB.Events)
	}

	// 2. packages.xml with sideloaded stalkerware permissions
	pkgXML := `<packages><package name="com.stealth.monitor" codePath="/data/app/com.stealth.monitor" installer="com.google.android.packageinstaller" it="19c47f45000"><perms><item name="android.permission.BIND_ACCESSIBILITY_SERVICE" granted="true"/><item name="android.permission.READ_SMS" granted="true"/><item name="android.permission.RECORD_AUDIO" granted="true"/></perms></package></packages>`
	pkgPath := filepath.Join(dir, "packages.xml")
	if err := os.WriteFile(pkgPath, []byte(pkgXML), 0600); err != nil {
		t.Fatal(err)
	}
	resPkg, err := p.ParseWithContext(pkgPath, parsers.ParseContext{EvidencePath: "data/system/packages.xml"})
	if err != nil || len(resPkg.Events) != 1 {
		t.Fatalf("Parse packages.xml failed: len=%d err=%v", len(resPkg.Events), err)
	}
	ev := resPkg.Events[0]
	if ev.EventType != model.EventMobilePackage || ev.Extra["sideloaded"] != "true" || !strings.Contains(ev.Extra["granted_high_risk"], "BIND_ACCESSIBILITY_SERVICE") {
		t.Fatalf("unexpected packages.xml event: %+v", ev)
	}

	// 3. adb_keys with redaction
	adbPath := filepath.Join(dir, "adb_keys")
	adbContent := "QAAAAExampleBase64PublicKeyMaterial analyst@forensic-host\n"
	if err := os.WriteFile(adbPath, []byte(adbContent), 0600); err != nil {
		t.Fatal(err)
	}
	resADB, err := p.ParseWithContext(adbPath, parsers.ParseContext{EvidencePath: "data/misc/adb/adb_keys"})
	if err != nil || len(resADB.Events) != 1 || resADB.Events[0].Extra["adb_host"] != "analyst@forensic-host" {
		t.Fatalf("Parse adb_keys failed: evs=%+v err=%v", resADB.Events, err)
	}
	if strings.Contains(resADB.Raw[0].Raw, "ExampleBase64PublicKeyMaterial") {
		t.Errorf("adb public key was not redacted: %q", resADB.Raw[0].Raw)
	}
}
