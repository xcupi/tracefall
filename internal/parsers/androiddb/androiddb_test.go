package androiddb

import (
	"database/sql"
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
