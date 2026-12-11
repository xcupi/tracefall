package androiddb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const appIdleTestXML = `<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<packages>
<package name="com.example.browser" elapsedIdleTime="3599999" screenIdleTime="7200000" appLimitBucket="50" bucketReason="com.android.apps.bucket.forced" />
<package name="com.example.zero" elapsedIdleTime="0" screenIdleTime="100" />
<package name="com.example.negative" elapsedIdleTime="-5" screenIdleTime="100" />
<package name="com.example.minimal" elapsedIdleTime="60000" />
<package />
</packages>`

func TestAndroidDB_AppIdle_DetectConfirm(t *testing.T) {
	p := New()
	for _, rel := range []string{
		"data/system/users/0/app_idle_stats.xml",
		"system/users/10/app_idle_stats.xml",
		"app_idle_stats.xml",
		`system\users\0\app_idle_stats.xml`,
	} {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	for _, rel := range []string{"app_idle_stats.xml.bak", "idle_stats.xml", "app_idle.xml"} {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	good := []byte(`<?xml version='1.0' encoding='utf-8'?><packages><package name="com.a.b" elapsedIdleTime="12" /></packages>`)
	if !p.ConfirmContent(good) {
		t.Error("ConfirmContent(app_idle_stats) = false, want true")
	}
	if p.ConfirmContent([]byte(`<packages><package name="com.a.b" /></packages>`)) {
		t.Error("ConfirmContent(<packages> without elapsedIdleTime) = true, want false")
	}
	if p.ConfirmContent([]byte("<map><string name=\"x\">y</string></map>")) {
		// shared_prefs <map> handling is owned by this package too, so a <map>
		// document is legitimately confirmed; only non-Android text is refused.
		t.Log("shared_prefs <map> confirmed by the package's existing XML branch")
	}
	if p.ConfirmContent([]byte("hello world, definitely not android xml")) {
		t.Error("ConfirmContent(plain text) = true, want false")
	}
}

func TestAndroidDB_AppIdle_Parse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app_idle_stats.xml")
	if err := os.WriteFile(path, []byte(appIdleTestXML), 0600); err != nil {
		t.Fatal(err)
	}

	p := New()
	evPath := "data/system/users/0/app_idle_stats.xml"
	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("events = %d, want 2: %+v", len(res.Events), res.Events)
	}
	if len(res.Raw) != len(res.Events) {
		t.Fatalf("raw = %d", len(res.Raw))
	}

	byPkg := map[string]model.Event{}
	for _, ev := range res.Events {
		byPkg[ev.Extra["package_name"]] = ev
		if ev.EventType != EventAndroidAppIdle {
			t.Errorf("%s event_type = %q", ev.Extra["package_name"], ev.EventType)
		}
		if ev.ArtifactType != model.ArtifactAndroidSystem {
			t.Errorf("%s artifact = %q", ev.Extra["package_name"], ev.ArtifactType)
		}
		if !ev.Timestamp.IsZero() {
			t.Errorf("%s timestamp = %v, want undated", ev.Extra["package_name"], ev.Timestamp)
		}
		if ev.Extra["timestamp_basis"] == "" || !strings.Contains(ev.Extra["timestamp_basis"], "undated") {
			t.Errorf("%s timestamp_basis = %q", ev.Extra["package_name"], ev.Extra["timestamp_basis"])
		}
		if ev.Extra["evidence_meaning"] == "" || ev.Extra["timestamp_meaning"] == "" {
			t.Errorf("%s missing meaning metadata", ev.Extra["package_name"])
		}
		if ev.Extra["android_user_id"] != "0" {
			t.Errorf("%s android_user_id = %q", ev.Extra["package_name"], ev.Extra["android_user_id"])
		}
		if ev.FilePath != evPath {
			t.Errorf("%s file = %q", ev.Extra["package_name"], ev.FilePath)
		}
	}

	browser := byPkg["com.example.browser"]
	if browser.Extra["elapsed_idle_time_ms"] != "3599999" {
		t.Errorf("elapsed_idle_time_ms = %q", browser.Extra["elapsed_idle_time_ms"])
	}
	// Integer floor: 3_599_999 ms is 59 minutes, not 60.
	if browser.Extra["elapsed_idle_minutes"] != "59" {
		t.Errorf("elapsed_idle_minutes = %q, want 59", browser.Extra["elapsed_idle_minutes"])
	}
	if browser.Extra["screen_idle_time_ms"] != "7200000" || browser.Extra["screen_idle_minutes"] != "120" {
		t.Errorf("screen idle = %q/%q", browser.Extra["screen_idle_time_ms"], browser.Extra["screen_idle_minutes"])
	}
	if browser.Extra["app_limit_bucket"] != "50" || browser.Extra["bucket_reason"] != "com.android.apps.bucket.forced" {
		t.Errorf("bucket = %q reason = %q", browser.Extra["app_limit_bucket"], browser.Extra["bucket_reason"])
	}
	if _, ok := browser.Extra["system_elapsed_ms"]; ok {
		t.Error("system_elapsed_ms present without screen_on_time")
	}

	minimal := byPkg["com.example.minimal"]
	if minimal.Extra["elapsed_idle_minutes"] != "1" || minimal.Extra["screen_idle_minutes"] != "0" {
		t.Errorf("minimal = %v", minimal.Extra)
	}
	if _, ok := minimal.Extra["app_limit_bucket"]; ok {
		t.Error("empty app_limit_bucket should be omitted")
	}
	if _, ok := minimal.Extra["bucket_reason"]; ok {
		t.Error("empty bucket_reason should be omitted")
	}
}

func TestAndroidDB_AppIdle_ScreenOnTimeSibling(t *testing.T) {
	root := t.TempDir()
	userDir := filepath.Join(root, "data", "system", "users", "0")
	if err := os.MkdirAll(userDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(userDir, "app_idle_stats.xml")
	xmlBody := `<packages><package name="com.example.idle" elapsedIdleTime="300000" screenIdleTime="600000" appLimitBucket="5" /></packages>`
	if err := os.WriteFile(path, []byte(xmlBody), 0600); err != nil {
		t.Fatal(err)
	}
	// ../../screen_on_time: two integer lines (screen-on ms, elapsed ms).
	screenOn := filepath.Join(root, "data", "system", "screen_on_time")
	if err := os.WriteFile(screenOn, []byte("500000\n900000\n"), 0600); err != nil {
		t.Fatal(err)
	}

	p := New()
	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "data/system/users/0/app_idle_stats.xml"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d", len(res.Events))
	}
	extra := res.Events[0].Extra
	if extra["screen_on_ms"] != "500000" || extra["system_elapsed_ms"] != "900000" {
		t.Errorf("screen_on extras = %v", extra)
	}
	// (900000 - 300000) / 60000 = 10 minutes since last use.
	if extra["elapsed_since_last_used_minutes"] != "10" {
		t.Errorf("elapsed_since_last_used_minutes = %q, want 10", extra["elapsed_since_last_used_minutes"])
	}

	// Elapsed shorter than the package idle time: the delta is not positive and
	// no since-last-used value is recorded, but the system elapsed value stays.
	if err := os.WriteFile(path, []byte(`<packages><package name="com.example.idle" elapsedIdleTime="1000000" /></packages>`), 0600); err != nil {
		t.Fatal(err)
	}
	res, err = p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "data/system/users/0/app_idle_stats.xml"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d", len(res.Events))
	}
	extra = res.Events[0].Extra
	if extra["system_elapsed_ms"] != "900000" {
		t.Errorf("system_elapsed_ms = %q", extra["system_elapsed_ms"])
	}
	if _, ok := extra["elapsed_since_last_used_minutes"]; ok {
		t.Errorf("elapsed_since_last_used_minutes should be absent, extras = %v", extra)
	}

	// Malformed sibling is ignored, not fatal.
	if err := os.WriteFile(screenOn, []byte("not-a-number\n123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res, err = p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "data/system/users/0/app_idle_stats.xml"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d", len(res.Events))
	}
	if _, ok := res.Events[0].Extra["system_elapsed_ms"]; ok {
		t.Error("malformed screen_on_time should not produce system_elapsed_ms")
	}

	// No users/<uid>/ layout: the sibling lookup is not even attempted.
	flat := filepath.Join(t.TempDir(), "app_idle_stats.xml")
	if err := os.WriteFile(flat, []byte(xmlBody), 0600); err != nil {
		t.Fatal(err)
	}
	res, err = p.ParseWithContext(flat, parsers.ParseContext{EvidencePath: "app_idle_stats.xml"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d", len(res.Events))
	}
	if _, ok := res.Events[0].Extra["system_elapsed_ms"]; ok {
		t.Error("system_elapsed_ms present without users/<uid>/ layout")
	}
	if !res.Events[0].Timestamp.IsZero() {
		t.Error("app idle event must stay undated")
	}
	if res.Events[0].Timestamp != (time.Time{}) {
		t.Error("timestamp must be the zero time")
	}
}
