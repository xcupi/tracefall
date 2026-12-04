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
