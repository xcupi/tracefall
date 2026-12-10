package androiddb

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestAndroidDB_SMS_Calls_Downloads_WiFi(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. mmssms.db
	smsPath := filepath.Join(dir, "mmssms.db")
	db, err := sql.Open("sqlite", smsPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE sms (_id INTEGER PRIMARY KEY, address TEXT, date INTEGER, type INTEGER, body TEXT);
		INSERT INTO sms VALUES (1, '+15550199', 1770715200000, 1, 'Urgent parcel: https://drop.trycloudflare.com/track.apk');`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	resSMS, err := p.ParseWithContext(smsPath, parsers.ParseContext{EvidencePath: "data/data/com.android.providers.telephony/databases/mmssms.db"})
	if err != nil || len(resSMS.Events) != 1 || resSMS.Events[0].EventType != model.EventMobileMessage {
		t.Fatalf("Parse mmssms.db failed: evs=%+v err=%v", resSMS.Events, err)
	}
	if resSMS.Events[0].Extra["url"] != "https://drop.trycloudflare.com/track.apk" {
		t.Errorf("url = %q", resSMS.Events[0].Extra["url"])
	}

	// 2. calllog.db
	callPath := filepath.Join(dir, "calllog.db")
	db, _ = sql.Open("sqlite", callPath)
	_, _ = db.Exec(`CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER);
		INSERT INTO calls VALUES (1, '+15550142', 1770715300000, 185, 2);`)
	db.Close()
	resCall, err := p.ParseWithContext(callPath, parsers.ParseContext{EvidencePath: "data/data/com.android.providers.contacts/databases/calllog.db"})
	if err != nil || len(resCall.Events) != 1 || resCall.Events[0].EventType != model.EventMobileCall {
		t.Fatalf("Parse calllog.db failed: evs=%+v err=%v", resCall.Events, err)
	}

	// 3. downloads.db
	dlPath := filepath.Join(dir, "downloads.db")
	db, _ = sql.Open("sqlite", dlPath)
	_, _ = db.Exec(`CREATE TABLE downloads (_id INTEGER PRIMARY KEY, uri TEXT, _data TEXT, mimetype TEXT, total_bytes INTEGER, lastmod INTEGER, notificationpackage TEXT);
		INSERT INTO downloads VALUES (1, 'https://drop.trycloudflare.com/track.apk', '/storage/emulated/0/Download/track.apk', 'application/vnd.android.package-archive', 409600, 1770715400000, 'com.android.chrome');`)
	db.Close()
	resDL, err := p.ParseWithContext(dlPath, parsers.ParseContext{EvidencePath: "data/data/com.android.providers.downloads/databases/downloads.db"})
	if err != nil || len(resDL.Events) != 1 || resDL.Events[0].EventType != model.EventMobileDownload || resDL.Events[0].Extra["filename"] != "track.apk" {
		t.Fatalf("Parse downloads.db failed: evs=%+v err=%v", resDL.Events, err)
	}

	// 4. WifiConfigStore.xml (ensure PSK never emitted)
	wifiPath := filepath.Join(dir, "WifiConfigStore.xml")
	wifiXML := `<WifiConfigStoreData><NetworkList><Network><WifiConfiguration><string name="SSID">&quot;CorpGuestWiFi&quot;</string><string name="PreSharedKey">&quot;SuperSecretWifiPass&quot;</string></WifiConfiguration></Network></NetworkList></WifiConfigStoreData>`
	if err := os.WriteFile(wifiPath, []byte(wifiXML), 0600); err != nil {
		t.Fatal(err)
	}
	resWifi, err := p.ParseWithContext(wifiPath, parsers.ParseContext{EvidencePath: "data/misc/wifi/WifiConfigStore.xml"})
	if err != nil || len(resWifi.Events) != 1 || resWifi.Events[0].Extra["ssid"] != "CorpGuestWiFi" {
		t.Fatalf("Parse WifiConfigStore.xml failed: evs=%+v err=%v", resWifi.Events, err)
	}
}

func TestAndroidDB_SharedPrefsXML_HighSignalFiltering(t *testing.T) {
	p := New()
	relPath := "data/data/com.example.syncagent/shared_prefs/agent_config.xml"
	if !p.Detect(relPath) {
		t.Fatalf("Detect(%q) = false, want true", relPath)
	}

	xmlContent := `<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="c2_server">https://telemetry.example.test/beacon</string>
    <string name="aes_key">00112233445566778899aabbccddeeff</string>
    <string name="authToken">tok_synthetic_98765</string>
    <string name="client_secret">synthetic_secret_val</string>
    <boolean name="accessibility_enabled" value="true" />
    <boolean name="deviceAdmin" value="true" />
    <set name="admin_urls">
        <string>https://panel.example.test/cmd</string>
    </set>
    <int name="theme_mode" value="2" />
    <float name="font_scale" value="1.1" />
    <int name="keyboard_height" value="320" />
    <boolean name="dark_mode" value="true" />
    <boolean name="first_run" value="false" />
</map>`

	if !p.ConfirmContent([]byte(xmlContent)) {
		t.Fatal("ConfirmContent rejected valid shared_prefs XML")
	}

	prefPath := filepath.Join(t.TempDir(), "agent_config.xml")
	if err := os.WriteFile(prefPath, []byte(xmlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.ParseWithContext(prefPath, parsers.ParseContext{EvidencePath: relPath})
	if err != nil {
		t.Fatalf("ParseWithContext shared_prefs failed: %v", err)
	}

	// Only the 7 high-signal keys must be emitted; the 5 benign UI prefs must be filtered.
	if len(res.Events) != 7 {
		t.Fatalf("got %d events, want 7 high-signal prefs: %+v", len(res.Events), res.Events)
	}

	byKey := map[string]model.Event{}
	for _, ev := range res.Events {
		if ev.EventType != EventAndroidSharedPref {
			t.Errorf("EventType = %q, want %q", ev.EventType, EventAndroidSharedPref)
		}
		if ev.ProcessName != "com.example.syncagent" || ev.Extra["package_name"] != "com.example.syncagent" {
			t.Errorf("package attribution mismatch: proc=%q pkg=%q", ev.ProcessName, ev.Extra["package_name"])
		}
		byKey[ev.Extra["pref_key"]] = ev
	}

	for _, wantKey := range []string{"c2_server", "aes_key", "authToken", "client_secret", "accessibility_enabled", "deviceAdmin", "admin_urls"} {
		if _, ok := byKey[wantKey]; !ok {
			t.Errorf("missing expected high-signal preference key %q", wantKey)
		}
	}
	for _, benignKey := range []string{"theme_mode", "font_scale", "keyboard_height", "dark_mode", "first_run"} {
		if _, ok := byKey[benignKey]; ok {
			t.Errorf("benign UI preference %q should not be emitted", benignKey)
		}
	}
	if byKey["c2_server"].Extra["url"] != "https://telemetry.example.test/beacon" {
		t.Errorf("c2_server url = %q", byKey["c2_server"].Extra["url"])
	}
	if byKey["accessibility_enabled"].Extra["pref_value"] != "true" {
		t.Errorf("accessibility_enabled value = %q", byKey["accessibility_enabled"].Extra["pref_value"])
	}
}

func buildSyntheticSimpleCacheEntry(key string, httpHeaders []byte, body []byte) []byte {
	var buf bytes.Buffer
	// SimpleFileHeader (20 bytes packed): magic (u64), version (u32), key_length (u32), key_hash (u32).
	_ = binary.Write(&buf, binary.LittleEndian, simpleCacheInitialMagic)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(5))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(key)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x12345678))
	buf.WriteString(key)
	// Stream 1: response body + EOF trailer.
	buf.Write(body)
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0xF4FA6F45970D41D8))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(body)))
	// Stream 0: serialized HTTP response info headers + EOF trailer.
	buf.Write(httpHeaders)
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0xF4FA6F45970D41D8))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(httpHeaders)))
	return buf.Bytes()
}

func TestAndroidDB_ChromeSimpleCache_PlainAndGzipHTML(t *testing.T) {
	p := New()

	// Android Chrome Simple Cache paths must be detected; desktop Windows Chrome cache paths must NOT.
	androidRel := "data/data/com.android.chrome/cache/Cache/0123456789abcdef_0"
	if !p.Detect(androidRel) {
		t.Fatalf("Detect(%q) = false, want true", androidRel)
	}
	if !p.Detect("cache/Cache/fedcba9876543210_0") {
		t.Fatal("Detect missed relative cache/Cache/*_0")
	}
	if p.Detect("Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/0123456789abcdef_0") {
		t.Error("Detect should not claim Windows desktop Chrome cache paths")
	}

	// 1. Plain HTML body with partitioned Chromium cache key.
	key := "1/0/_dk_https://portal.example.test https://portal.example.test https://portal.example.test/download.html"
	headers := []byte("HTTP/1.1 200 OK\x00Content-Type: text/html; charset=utf-8\x00Server: nginx\x00\x00")
	htmlBody := []byte("<html><head><title>Portal Update &amp; Sync</title></head><body>OK</body></html>")
	entryBytes := buildSyntheticSimpleCacheEntry(key, headers, htmlBody)

	if !p.ConfirmContent(entryBytes[:min(len(entryBytes), parsers.SniffLength)]) {
		t.Fatal("ConfirmContent rejected valid Chrome Simple Cache magic")
	}

	cacheFile := filepath.Join(t.TempDir(), "0123456789abcdef_0")
	if err := os.WriteFile(cacheFile, entryBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.ParseWithContext(cacheFile, parsers.ParseContext{EvidencePath: androidRel})
	if err != nil {
		t.Fatalf("ParseWithContext simple cache failed: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventBrowserCacheEntry || ev.ProcessName != "com.android.chrome" {
		t.Errorf("EventType/ProcessName = %q/%q", ev.EventType, ev.ProcessName)
	}
	if ev.Extra["url"] != "https://portal.example.test/download.html" || ev.NetworkDest != "portal.example.test" {
		t.Errorf("url/host = %q/%q", ev.Extra["url"], ev.NetworkDest)
	}
	if ev.Extra["http_status"] != "HTTP/1.1 200 OK" || ev.Extra["http_status_code"] != "200" {
		t.Errorf("http_status = %q (%q)", ev.Extra["http_status"], ev.Extra["http_status_code"])
	}
	if ev.Extra["html_title"] != "Portal Update & Sync" {
		t.Errorf("html_title = %q, want %q", ev.Extra["html_title"], "Portal Update & Sync")
	}
	var parsedHdrs map[string]string
	if err := json.Unmarshal([]byte(ev.Extra["http_headers"]), &parsedHdrs); err != nil || parsedHdrs["server"] != "nginx" {
		t.Errorf("http_headers = %q (err=%v)", ev.Extra["http_headers"], err)
	}

	// 2. Gzip-compressed HTML body.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("<!doctype html><html><head><title>Compressed Status Page</title></head></html>"))
	_ = gw.Close()
	gzHeaders := []byte("HTTP/1.1 200 OK\x00Content-Type: text/html\x00Content-Encoding: gzip\x00\x00")
	gzEntry := buildSyntheticSimpleCacheEntry("https://cdn.example.test/status", gzHeaders, gzBuf.Bytes())

	gzPath := filepath.Join(t.TempDir(), "fedcba9876543210_0")
	if err := os.WriteFile(gzPath, gzEntry, 0o600); err != nil {
		t.Fatal(err)
	}
	resGz, err := p.ParseWithContext(gzPath, parsers.ParseContext{EvidencePath: "cache/Cache/fedcba9876543210_0"})
	if err != nil {
		t.Fatalf("ParseWithContext gzip simple cache failed: %v", err)
	}
	if resGz.Events[0].Extra["html_title"] != "Compressed Status Page" {
		t.Errorf("gzip html_title = %q, want %q", resGz.Events[0].Extra["html_title"], "Compressed Status Page")
	}
}

func TestRuntimePermissionsXML(t *testing.T) {
	p := New()
	relPath := "data/system/users/0/runtime-permissions.xml"
	if !p.Detect(relPath) {
		t.Fatalf("Detect(%q) = false, want true", relPath)
	}
	if !p.Detect("runtime-permissions.xml") {
		t.Fatal("Detect(runtime-permissions.xml) = false, want true")
	}

	xmlContent := `<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<runtime-permissions version="10">
  <pkg name="com.example.testapp">
    <item name="android.permission.READ_SMS" granted="true" flags="3000" />
    <item name="android.permission.CAMERA" granted="true" flags="3000" />
    <item name="android.permission.RECORD_AUDIO" granted="true" flags="3000" />
    <item name="android.permission.READ_CONTACTS" granted="false" flags="1" />
    <item name="android.permission.INTERNET" granted="true" flags="0" />
    <item name="android.permission.VIBRATE" granted="true" flags="0" />
  </pkg>
  <pkg name="com.example.benign">
    <item name="android.permission.INTERNET" granted="true" flags="0" />
    <item name="android.permission.ACCESS_NETWORK_STATE" granted="true" flags="0" />
  </pkg>
  <pkg name="com.example.deniedonly">
    <item name="android.permission.SEND_SMS" granted="false" flags="1" />
    <item name="android.permission.ACCESS_FINE_LOCATION" granted="false" flags="1" />
  </pkg>
  <shared-user name="android.uid.system">
    <item name="android.permission.READ_CALL_LOG" granted="true" flags="0" />
  </shared-user>
</runtime-permissions>`

	if !p.ConfirmContent([]byte(xmlContent)) {
		t.Fatal("ConfirmContent rejected valid runtime-permissions.xml")
	}
	if p.ConfirmContent([]byte("<unrelated><item /></unrelated>")) {
		t.Error("ConfirmContent unexpectedly accepted unrelated XML")
	}

	filePath := filepath.Join(t.TempDir(), "runtime-permissions.xml")
	if err := os.WriteFile(filePath, []byte(xmlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.ParseWithContext(filePath, parsers.ParseContext{EvidencePath: relPath})
	if err != nil {
		t.Fatalf("ParseWithContext runtime-permissions.xml failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1/1: %+v", len(res.Events), len(res.Raw), res.Events)
	}

	ev := res.Events[0]
	if ev.EventType != EventAndroidRuntimePermission {
		t.Errorf("EventType = %q, want %q", ev.EventType, EventAndroidRuntimePermission)
	}
	if !ev.Timestamp.IsZero() {
		t.Errorf("expected undated event for runtime-permissions.xml, got timestamp %v", ev.Timestamp)
	}
	if ev.ProcessName != "com.example.testapp" || ev.Extra["package_name"] != "com.example.testapp" {
		t.Errorf("package mismatch: proc=%q pkg=%q", ev.ProcessName, ev.Extra["package_name"])
	}
	if ev.Extra["granted_permissions"] != "READ_SMS,RECORD_AUDIO,CAMERA" {
		t.Errorf("granted_permissions = %q, want %q", ev.Extra["granted_permissions"], "READ_SMS,RECORD_AUDIO,CAMERA")
	}
	if ev.Extra["granted_count"] != "3" {
		t.Errorf("granted_count = %q, want 3", ev.Extra["granted_count"])
	}
	if ev.Extra["total_granted"] != "5" {
		t.Errorf("total_granted = %q, want 5", ev.Extra["total_granted"])
	}
	if ev.Extra["android_user_id"] != "0" {
		t.Errorf("android_user_id = %q, want 0", ev.Extra["android_user_id"])
	}
}

func TestAppOpsXML_Android10PlusAndLegacy(t *testing.T) {
	p := New()
	if !p.Detect("data/system/appops.xml") {
		t.Fatal("Detect(data/system/appops.xml) = false, want true")
	}
	if !p.Detect("appops.xml") {
		t.Fatal("Detect(appops.xml) = false, want true")
	}

	// 1. Android 10+ format (<st ... t="..."/> and Android 11+ attribution tag <a><st .../></a>).
	modernXML := `<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<app-ops v="1">
  <pkg n="com.example.testapp">
    <uid n="10142">
      <op n="14">
        <st n="100" t="1717243200000" />
      </op>
      <op n="27">
        <a id="mic_capture">
          <st n="200" t="1717243260000" d="4500" />
        </a>
      </op>
      <op n="66">
        <st n="100" t="0" />
      </op>
      <op n="999">
        <st n="100" t="1717243300000" />
      </op>
    </uid>
  </pkg>
</app-ops>`

	if !p.ConfirmContent([]byte(modernXML)) {
		t.Fatal("ConfirmContent rejected valid Android 10+ appops.xml")
	}

	modernPath := filepath.Join(t.TempDir(), "appops.xml")
	if err := os.WriteFile(modernPath, []byte(modernXML), 0o600); err != nil {
		t.Fatal(err)
	}
	resModern, err := p.ParseWithContext(modernPath, parsers.ParseContext{EvidencePath: "data/system/appops.xml"})
	if err != nil {
		t.Fatalf("ParseWithContext Android 10+ appops.xml failed: %v", err)
	}
	if len(resModern.Events) != 2 || len(resModern.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2/2: %+v", len(resModern.Events), len(resModern.Raw), resModern.Events)
	}

	ev0 := resModern.Events[0]
	wantTS0 := time.UnixMilli(1717243200000).UTC()
	if ev0.EventType != EventAndroidAppOpsAccess || !ev0.Timestamp.Equal(wantTS0) {
		t.Errorf("ev0 type/ts = %q / %v, want %q / %v", ev0.EventType, ev0.Timestamp, EventAndroidAppOpsAccess, wantTS0)
	}
	if ev0.Extra["package_name"] != "com.example.testapp" || ev0.Extra["uid"] != "10142" ||
		ev0.Extra["op_code"] != "14" || ev0.Extra["op_name"] != "READ_SMS" ||
		ev0.Extra["access_time_ms"] != "1717243200000" {
		t.Errorf("ev0 extra mismatch: %+v", ev0.Extra)
	}

	ev1 := resModern.Events[1]
	wantTS1 := time.UnixMilli(1717243260000).UTC()
	if !ev1.Timestamp.Equal(wantTS1) || ev1.Extra["op_code"] != "27" || ev1.Extra["op_name"] != "RECORD_AUDIO" {
		t.Errorf("ev1 mismatch: ts=%v extra=%+v", ev1.Timestamp, ev1.Extra)
	}

	// 2. Legacy Android (< 10) format (<op n="..." m="0" t="..."/>).
	legacyXML := `<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<app-ops v="1">
  <pkg n="com.example.legacyapp">
    <uid n="10088">
      <op n="26" m="0" t="1717243320000" />
      <op n="24" m="0" t="1717243380000" r="0" />
      <op n="20" m="0" t="500" />
    </uid>
  </pkg>
</app-ops>`

	if !p.ConfirmContent([]byte(legacyXML)) {
		t.Fatal("ConfirmContent rejected valid legacy appops.xml")
	}

	legacyPath := filepath.Join(t.TempDir(), "appops.xml")
	if err := os.WriteFile(legacyPath, []byte(legacyXML), 0o600); err != nil {
		t.Fatal(err)
	}
	resLegacy, err := p.ParseWithContext(legacyPath, parsers.ParseContext{EvidencePath: "data/system/appops.xml"})
	if err != nil {
		t.Fatalf("ParseWithContext legacy appops.xml failed: %v", err)
	}
	if len(resLegacy.Events) != 2 {
		t.Fatalf("got %d legacy events, want 2: %+v", len(resLegacy.Events), resLegacy.Events)
	}
	lev0 := resLegacy.Events[0]
	if lev0.Extra["package_name"] != "com.example.legacyapp" || lev0.Extra["uid"] != "10088" ||
		lev0.Extra["op_code"] != "26" || lev0.Extra["op_name"] != "CAMERA" ||
		lev0.Extra["access_time_ms"] != "1717243320000" ||
		!lev0.Timestamp.Equal(time.UnixMilli(1717243320000).UTC()) {
		t.Errorf("legacy ev0 mismatch: ts=%v extra=%+v", lev0.Timestamp, lev0.Extra)
	}
	lev1 := resLegacy.Events[1]
	if lev1.Extra["op_code"] != "24" || lev1.Extra["op_name"] != "SYSTEM_ALERT_WINDOW" ||
		!lev1.Timestamp.Equal(time.UnixMilli(1717243380000).UTC()) {
		t.Errorf("legacy ev1 mismatch: ts=%v extra=%+v", lev1.Timestamp, lev1.Extra)
	}
}
