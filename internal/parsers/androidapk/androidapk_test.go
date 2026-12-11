package androidapk_test

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/parsers"
	"tracefall/internal/parsers/androidapk"
)

// ---- Synthetic Binary Android XML (AXML) Builder ----

type axmlAttr struct {
	name  string
	value string
}

type axmlElement struct {
	tag      string
	attrs    []axmlAttr
	children []axmlElement
}

type axmlBuilder struct {
	pool    []string
	poolIdx map[string]uint32
	utf8    bool
}

func newAXMLBuilder(useUTF8 bool) *axmlBuilder {
	return &axmlBuilder{
		poolIdx: map[string]uint32{},
		utf8:    useUTF8,
	}
}

func (b *axmlBuilder) intern(s string) uint32 {
	if idx, ok := b.poolIdx[s]; ok {
		return idx
	}
	idx := uint32(len(b.pool))
	b.pool = append(b.pool, s)
	b.poolIdx[s] = idx
	return idx
}

func (b *axmlBuilder) collectStrings(el axmlElement) {
	b.intern(el.tag)
	for _, a := range el.attrs {
		b.intern(a.name)
		b.intern(a.value)
	}
	for _, ch := range el.children {
		b.collectStrings(ch)
	}
}

func (b *axmlBuilder) encodeStringPool() []byte {
	var strData bytes.Buffer
	offsets := make([]uint32, len(b.pool))
	for i, s := range b.pool {
		offsets[i] = uint32(strData.Len())
		if b.utf8 {
			u16Len := len(utf16.Encode([]rune(s)))
			writeUTF8Len(&strData, u16Len)
			writeUTF8Len(&strData, len(s))
			strData.WriteString(s)
			strData.WriteByte(0)
		} else {
			u16 := utf16.Encode([]rune(s))
			_ = binary.Write(&strData, binary.LittleEndian, uint16(len(u16)))
			for _, c := range u16 {
				_ = binary.Write(&strData, binary.LittleEndian, c)
			}
			_ = binary.Write(&strData, binary.LittleEndian, uint16(0))
		}
	}
	for strData.Len()%4 != 0 {
		strData.WriteByte(0)
	}

	const hdrSize = 28
	stringsStart := hdrSize + len(offsets)*4
	totalSize := stringsStart + strData.Len()

	var flags uint32
	if b.utf8 {
		flags = 0x00000100
	}

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0001)) // RES_STRING_POOL_TYPE
	_ = binary.Write(&buf, binary.LittleEndian, uint16(hdrSize))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(totalSize))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(b.pool)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // styleCount
	_ = binary.Write(&buf, binary.LittleEndian, flags)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(stringsStart))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // stylesStart
	for _, off := range offsets {
		_ = binary.Write(&buf, binary.LittleEndian, off)
	}
	buf.Write(strData.Bytes())
	return buf.Bytes()
}

func writeUTF8Len(w *bytes.Buffer, n int) {
	if n >= 0x80 {
		w.WriteByte(byte((n>>8)&0x7F) | 0x80)
		w.WriteByte(byte(n & 0xFF))
	} else {
		w.WriteByte(byte(n))
	}
}

func (b *axmlBuilder) encodeElement(dst *bytes.Buffer, el axmlElement) {
	const hdrSize = 16
	const attrExtSize = 20
	const attrSize = 20
	chunkSize := hdrSize + attrExtSize + len(el.attrs)*attrSize

	// Start element chunk (0x0102).
	_ = binary.Write(dst, binary.LittleEndian, uint16(0x0102))
	_ = binary.Write(dst, binary.LittleEndian, uint16(hdrSize))
	_ = binary.Write(dst, binary.LittleEndian, uint32(chunkSize))
	_ = binary.Write(dst, binary.LittleEndian, uint32(1))          // lineNumber
	_ = binary.Write(dst, binary.LittleEndian, uint32(0xFFFFFFFF)) // comment = -1

	// ResXMLTree_attrExt.
	_ = binary.Write(dst, binary.LittleEndian, uint32(0xFFFFFFFF)) // ns = -1
	_ = binary.Write(dst, binary.LittleEndian, b.intern(el.tag))
	_ = binary.Write(dst, binary.LittleEndian, uint16(attrExtSize)) // attributeStart
	_ = binary.Write(dst, binary.LittleEndian, uint16(attrSize))    // attributeSize
	_ = binary.Write(dst, binary.LittleEndian, uint16(len(el.attrs)))
	_ = binary.Write(dst, binary.LittleEndian, uint16(0)) // idIndex
	_ = binary.Write(dst, binary.LittleEndian, uint16(0)) // classIndex
	_ = binary.Write(dst, binary.LittleEndian, uint16(0)) // styleIndex

	for _, a := range el.attrs {
		valIdx := b.intern(a.value)
		_ = binary.Write(dst, binary.LittleEndian, uint32(0xFFFFFFFF)) // ns
		_ = binary.Write(dst, binary.LittleEndian, b.intern(a.name))
		_ = binary.Write(dst, binary.LittleEndian, valIdx) // rawValue
		_ = binary.Write(dst, binary.LittleEndian, uint16(8))
		dst.WriteByte(0)    // res0
		dst.WriteByte(0x03) // TYPE_STRING
		_ = binary.Write(dst, binary.LittleEndian, valIdx)
	}

	for _, ch := range el.children {
		b.encodeElement(dst, ch)
	}

	// End element chunk (0x0103).
	_ = binary.Write(dst, binary.LittleEndian, uint16(0x0103))
	_ = binary.Write(dst, binary.LittleEndian, uint16(hdrSize))
	_ = binary.Write(dst, binary.LittleEndian, uint32(24))
	_ = binary.Write(dst, binary.LittleEndian, uint32(1))
	_ = binary.Write(dst, binary.LittleEndian, uint32(0xFFFFFFFF))
	_ = binary.Write(dst, binary.LittleEndian, uint32(0xFFFFFFFF))
	_ = binary.Write(dst, binary.LittleEndian, b.intern(el.tag))
}

func buildAXML(root axmlElement, useUTF8 bool) []byte {
	b := newAXMLBuilder(useUTF8)
	b.collectStrings(root)

	var body bytes.Buffer
	body.Write(b.encodeStringPool())
	b.encodeElement(&body, root)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0003)) // RES_XML_TYPE
	_ = binary.Write(&out, binary.LittleEndian, uint16(8))
	_ = binary.Write(&out, binary.LittleEndian, uint32(8+body.Len()))
	out.Write(body.Bytes())
	return out.Bytes()
}

func buildAPK(t *testing.T, filename string, files map[string][]byte) string {
	t.Helper()
	apkPath := filepath.Join(t.TempDir(), filename)
	f, err := os.Create(apkPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	ts := time.Date(2026, 2, 14, 10, 30, 0, 0, time.UTC)
	for name, content := range files {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: ts,
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return apkPath
}

// ---- Unit Tests ----

func TestParser_IdentityAndDetection(t *testing.T) {
	p := androidapk.New()
	if p.Name() != "androidapk@1" {
		t.Fatalf("Name = %q, want androidapk@1", p.Name())
	}
	if p.ArtifactType() != androidapk.ArtifactAndroidAPK || p.ArtifactType() != "android_apk" {
		t.Fatalf("ArtifactType = %q, want android_apk", p.ArtifactType())
	}

	for _, rel := range []string{"data/app/base.apk", "Downloads/Update.APK"} {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	for _, rel := range []string{"Downloads/archive.zip", "._base.apk", "dir/", ""} {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
	if !p.ConfirmContent([]byte{0x50, 0x4B, 0x03, 0x04, 0x14, 0x00}) {
		t.Error("ConfirmContent rejected ZIP header")
	}
	if p.ConfirmContent([]byte("not a zip")) {
		t.Error("ConfirmContent accepted non-ZIP bytes")
	}
}

func TestParse_MaliciousSyntheticAPK_UTF16AXML_And_DEX(t *testing.T) {
	manifest := axmlElement{
		tag: "manifest",
		attrs: []axmlAttr{
			{name: "package", value: "com.android.systenui"}, // typo-squatted com.android.systemui (dist=1)
			{name: "versionName", value: "14.2.1"},
			{name: "versionCode", value: "140201"},
		},
		children: []axmlElement{
			{tag: "uses-permission", attrs: []axmlAttr{{name: "name", value: "android.permission.SYSTEM_ALERT_WINDOW"}}},
			{tag: "uses-permission", attrs: []axmlAttr{{name: "name", value: "android.permission.REQUEST_INSTALL_PACKAGES"}}},
			{tag: "uses-permission", attrs: []axmlAttr{{name: "name", value: "android.permission.RECEIVE_SMS"}}},
			{tag: "uses-permission", attrs: []axmlAttr{{name: "name", value: "android.permission.READ_SMS"}}},
			{tag: "uses-permission", attrs: []axmlAttr{{name: "name", value: "android.permission.RECORD_AUDIO"}}},
			{tag: "uses-permission", attrs: []axmlAttr{{name: "name", value: "android.permission.INTERNET"}}},
			{
				tag: "application",
				children: []axmlElement{
					{
						tag: "service",
						attrs: []axmlAttr{
							{name: "name", value: ".SystemUpdateAccessibilityService"},
							{name: "permission", value: "android.permission.BIND_ACCESSIBILITY_SERVICE"},
						},
						children: []axmlElement{
							{
								tag: "intent-filter",
								children: []axmlElement{
									{tag: "action", attrs: []axmlAttr{{name: "name", value: "android.accessibilityservice.AccessibilityService"}}},
								},
							},
						},
					},
					{
						tag:   "activity",
						attrs: []axmlAttr{{name: "name", value: ".OverlayPromptActivity"}},
					},
					{
						tag:   "receiver",
						attrs: []axmlAttr{{name: "name", value: ".SmsInterceptReceiver"}},
						children: []axmlElement{
							{
								tag: "intent-filter",
								children: []axmlElement{
									{tag: "action", attrs: []axmlAttr{{name: "name", value: "android.provider.Telephony.SMS_RECEIVED"}}},
								},
							},
						},
					},
				},
			},
		},
	}

	b64HTTPS := base64.StdEncoding.EncodeToString([]byte("https://telemetry.example.test/api/v1"))
	b64HTTP := base64.StdEncoding.EncodeToString([]byte("http://192.0.2.99:8080/stage"))
	dexBlob := bytes.Join([][]byte{
		[]byte("dex\n039\x00"),
		[]byte("http://schemas.android.com/apk/res/android\x00"), // boilerplate, must be filtered
		[]byte("https://cdn.example.test/config.json\x00"),
		[]byte("http://198.51.100.42:8443/gate\x00"),
		[]byte("203.0.113.77:4444\x00"),
		[]byte(b64HTTPS + "\x00"),
		[]byte(b64HTTP + "\x00"),
	}, []byte{0x00})

	apkPath := buildAPK(t, "system_update.apk", map[string][]byte{
		"AndroidManifest.xml": buildAXML(manifest, false), // UTF-16LE string pool
		"classes.dex":         dexBlob,
	})

	res, err := androidapk.New().ParseWithContext(apkPath, parsers.ParseContext{
		EvidencePath: "data/local/tmp/system_update.apk",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1", len(res.Events), len(res.Raw))
	}

	ev := res.Events[0]
	if ev.EventType != androidapk.EventAndroidAPKTriage || ev.ArtifactType != androidapk.ArtifactAndroidAPK {
		t.Fatalf("EventType/ArtifactType = %q/%q", ev.EventType, ev.ArtifactType)
	}
	if ev.Confidence != 0.95 {
		t.Errorf("Confidence = %v, want 0.95", ev.Confidence)
	}
	if ev.ProcessName != "com.android.systenui" || ev.Extra["package_name"] != "com.android.systenui" {
		t.Errorf("package_name = %q / ProcessName = %q", ev.Extra["package_name"], ev.ProcessName)
	}
	if ev.Extra["version_name"] != "14.2.1" || ev.Extra["version_code"] != "140201" {
		t.Errorf("version = %q / %q", ev.Extra["version_name"], ev.Extra["version_code"])
	}
	if ev.Extra["typosquatted_system_package"] != "true" || ev.Extra["typosquatted_target"] != "com.android.systemui" || ev.Extra["typosquatted_distance"] != "1" {
		t.Errorf("typosquatting mismatch: %+v", ev.Extra)
	}
	for _, flag := range []string{"has_accessibility_service", "has_overlay_capability", "has_update_spoofing", "has_sms_interception", "suspicious"} {
		if ev.Extra[flag] != "true" {
			t.Errorf("expected %s=true, got %q", flag, ev.Extra[flag])
		}
	}
	for _, wantPerm := range []string{"BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "RECEIVE_SMS", "READ_SMS", "RECORD_AUDIO"} {
		if !strings.Contains(ev.Extra["dangerous_permissions"], wantPerm) {
			t.Errorf("dangerous_permissions %q missing %s", ev.Extra["dangerous_permissions"], wantPerm)
		}
	}

	// Verify structured extra_json content.
	var payload struct {
		Services   []string `json:"services"`
		Activities []string `json:"activities"`
		Receivers  []string `json:"receivers"`
		DEX        struct {
			URLs           []string `json:"dex_urls"`
			RawIPEndpoints []string `json:"dex_raw_ip_endpoints"`
			Base64URLs     []string `json:"dex_base64_urls"`
		} `json:"dex"`
	}
	if err := json.Unmarshal([]byte(ev.Extra["extra_json"]), &payload); err != nil {
		t.Fatalf("unmarshal extra_json: %v", err)
	}
	if len(payload.Services) != 1 || payload.Services[0] != "com.android.systenui.SystemUpdateAccessibilityService" {
		t.Errorf("unexpected services: %+v", payload.Services)
	}
	if len(payload.Activities) != 1 || payload.Activities[0] != "com.android.systenui.OverlayPromptActivity" {
		t.Errorf("unexpected activities: %+v", payload.Activities)
	}
	if len(payload.Receivers) != 1 || payload.Receivers[0] != "com.android.systenui.SmsInterceptReceiver" {
		t.Errorf("unexpected receivers: %+v", payload.Receivers)
	}

	joinedURLs := strings.Join(payload.DEX.URLs, ",")
	if strings.Contains(joinedURLs, "schemas.android.com") {
		t.Errorf("boilerplate schema URL should be filtered: %v", payload.DEX.URLs)
	}
	if !strings.Contains(joinedURLs, "https://cdn.example.test/config.json") || !strings.Contains(joinedURLs, "http://198.51.100.42:8443/gate") {
		t.Errorf("missing expected DEX URLs: %v", payload.DEX.URLs)
	}

	joinedIPs := strings.Join(payload.DEX.RawIPEndpoints, ",")
	if !strings.Contains(joinedIPs, "http://198.51.100.42:8443/gate") || !strings.Contains(joinedIPs, "203.0.113.77:4444") || !strings.Contains(joinedIPs, "http://192.0.2.99:8080/stage") {
		t.Errorf("missing expected DEX raw IP endpoints: %v", payload.DEX.RawIPEndpoints)
	}

	joinedB64 := strings.Join(payload.DEX.Base64URLs, ",")
	if !strings.Contains(joinedB64, "https://telemetry.example.test/api/v1") || !strings.Contains(joinedB64, "http://192.0.2.99:8080/stage") {
		t.Errorf("missing expected decoded Base64 DEX URLs: %v", payload.DEX.Base64URLs)
	}
}

func TestParse_BenignAndLegitimateSystemPackage_UTF8AXML(t *testing.T) {
	// Legitimate exact system package name must NOT be flagged as typo-squatted.
	manifest := axmlElement{
		tag: "manifest",
		attrs: []axmlAttr{
			{name: "package", value: "com.android.systemui"},
			{name: "versionName", value: "14"},
		},
		children: []axmlElement{
			{tag: "uses-permission", attrs: []axmlAttr{{name: "name", value: "android.permission.VIBRATE"}}},
			{
				tag: "application",
				children: []axmlElement{
					{tag: "activity", attrs: []axmlAttr{{name: "name", value: ".MainActivity"}}},
				},
			},
		},
	}
	apkPath := buildAPK(t, "SystemUI.apk", map[string][]byte{
		"AndroidManifest.xml": buildAXML(manifest, true), // UTF-8 string pool
		"classes.dex":         []byte("dex\n039\x00benign_string_pool"),
	})

	res, err := androidapk.New().Parse(apkPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ev := res.Events[0]
	if ev.Extra["package_name"] != "com.android.systemui" {
		t.Fatalf("package_name = %q", ev.Extra["package_name"])
	}
	if ev.Extra["typosquatted_system_package"] != "false" {
		t.Errorf("exact legitimate package com.android.systemui falsely flagged as typo-squatted")
	}
	if ev.Extra["suspicious"] != "false" {
		t.Errorf("benign APK falsely flagged as suspicious: %+v", ev.Extra)
	}
	if len(ev.Extra["apk_sha256"]) != 64 || ev.Extra["sha256"] != ev.Extra["apk_sha256"] {
		t.Errorf("expected 64-char hex apk_sha256 matching sha256, got apk_sha256=%q sha256=%q", ev.Extra["apk_sha256"], ev.Extra["sha256"])
	}
}

func TestParse_TyposquatEditDistance2_And_HostileInputs(t *testing.T) {
	// Edit distance 2 from com.google.android.gms ("com.google.android.grns": m->rn = 2 ops).
	manifest := axmlElement{
		tag:   "manifest",
		attrs: []axmlAttr{{name: "package", value: "com.google.android.grns"}},
	}
	apkPath := buildAPK(t, "gms_spoof.apk", map[string][]byte{
		"AndroidManifest.xml": buildAXML(manifest, true),
	})
	res, err := androidapk.New().Parse(apkPath)
	if err != nil {
		t.Fatal(err)
	}
	if res.Events[0].Extra["typosquatted_system_package"] != "true" ||
		res.Events[0].Extra["typosquatted_target"] != "com.google.android.gms" ||
		res.Events[0].Extra["typosquatted_distance"] != "2" {
		t.Errorf("expected edit-distance 2 match for com.google.android.gms, got: %+v", res.Events[0].Extra)
	}

	// Corrupt AndroidManifest.xml inside a valid ZIP must not panic and should still scan DEX.
	corruptAPK := buildAPK(t, "corrupt_manifest.apk", map[string][]byte{
		"AndroidManifest.xml": []byte{0x03, 0x00, 0x08, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00},
		"classes2.dex":        []byte("dex\n039\x00https://fallback.example.test/beacon\x00"),
	})
	resCorrupt, err := androidapk.New().Parse(corruptAPK)
	if err != nil {
		t.Fatalf("corrupt manifest APK returned error: %v", err)
	}
	if resCorrupt.Events[0].Extra["manifest_parsed"] != "false" || resCorrupt.Events[0].Extra["dex_urls_count"] != "1" {
		t.Errorf("unexpected corrupt manifest result: %+v", resCorrupt.Events[0].Extra)
	}

	// Non-ZIP file must return ErrNotAPK.
	notZip := filepath.Join(t.TempDir(), "fake.apk")
	if err := os.WriteFile(notZip, []byte("not a zip archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := androidapk.New().Parse(notZip); err == nil {
		t.Fatal("expected error for non-ZIP .apk file")
	}
}
