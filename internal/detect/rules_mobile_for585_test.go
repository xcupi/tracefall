package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestMobileFOR585Rules_PositiveAndAntiFP(t *testing.T) {
	ts := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)

	// 1. iOS shutdown.log spyware anomaly vs benign /usr/libexec
	rSD := mobileIOSShutdownLogSpywareAnomaly{}
	if got := rSD.Evaluate([]model.Event{
		{ID: "i1", EventType: model.EventMobileSystemLifecycle, Timestamp: ts, Extra: map[string]string{"record_kind": "ios_shutdown_client", "client_path": "/usr/libexec/SpringBoard"}},
	}); len(got) != 0 {
		t.Fatalf("benign /usr/libexec shutdown client triggered FP: %+v", got)
	}
	if got := rSD.Evaluate([]model.Event{
		{ID: "i2", EventType: model.EventMobileSystemLifecycle, Timestamp: ts, Extra: map[string]string{"record_kind": "ios_shutdown_client", "client_path": "/private/var/db/com.apple.xpc.roleaccountd.staging/roleaboutd"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical shutdown.log finding, got %+v", got)
	}

	// 2. iOS DataUsage hidden process exfil vs benign com.apple.cloudd
	rDU := mobileIOSHiddenProcessDataExfil{}
	if got := rDU.Evaluate([]model.Event{
		{ID: "i3", EventType: model.EventMobileNetworkUsage, Timestamp: ts, ProcessName: "cloudd", Extra: map[string]string{"package_name": "com.apple.cloudd", "total_out": "52428800"}},
	}); len(got) != 0 {
		t.Fatalf("benign cloudd DataUsage triggered FP: %+v", got)
	}
	if got := rDU.Evaluate([]model.Event{
		{ID: "i4", EventType: model.EventMobileNetworkUsage, Timestamp: ts, ProcessName: "roleaboutd", Extra: map[string]string{"proc_name": "roleaboutd", "package_name": "", "total_out": "26214400", "wwan_out": "26214400"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical DataUsage exfil finding, got %+v", got)
	}

	// 3. Android stalkerware vs Play Store app
	rStalk := mobileAndroidStalkerwareOrAccessibilityAbuse{}
	if got := rStalk.Evaluate([]model.Event{
		{ID: "a1", EventType: model.EventMobilePackage, Timestamp: ts, Extra: map[string]string{"package_name": "com.example.notes", "sideloaded": "false", "granted_high_risk": "android.permission.CAMERA"}},
	}); len(got) != 0 {
		t.Fatalf("benign Play Store app triggered FP: %+v", got)
	}
	if got := rStalk.Evaluate([]model.Event{
		{ID: "a2", EventType: model.EventMobilePackage, Timestamp: ts, Extra: map[string]string{"package_name": "com.stealth.monitor", "sideloaded": "true", "granted_high_risk": "android.permission.BIND_ACCESSIBILITY_SERVICE,android.permission.READ_SMS"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical stalkerware finding, got %+v", got)
	}

	// 4. Unencrypted ADB backup vs encrypted backup
	rADB := mobileADBBackupOrUnauthorizedDebugging{}
	if got := rADB.Evaluate([]model.Event{
		{ID: "a3", EventType: model.EventMobileSystemLifecycle, Extra: map[string]string{"record_kind": "adb_backup_header", "encrypted": "true"}},
	}); len(got) != 0 {
		t.Fatalf("encrypted ADB backup triggered FP: %+v", got)
	}
	if got := rADB.Evaluate([]model.Event{
		{ID: "a4", EventType: model.EventMobileSystemLifecycle, Extra: map[string]string{"record_kind": "adb_backup_header", "encrypted": "false"}},
	}); len(got) != 1 {
		t.Fatalf("expected unencrypted ADB backup finding, got %+v", got)
	}

	// 5. Smishing link vs normal SMS
	rSmish := mobileSmishingOrSpywareDeliveryLink{}
	if got := rSmish.Evaluate([]model.Event{
		{ID: "m1", EventType: model.EventMobileMessage, Timestamp: ts, Extra: map[string]string{"app": "android_sms", "body": "See you at lunch!"}},
	}); len(got) != 0 {
		t.Fatalf("benign SMS triggered FP: %+v", got)
	}
	if got := rSmish.Evaluate([]model.Event{
		{ID: "m2", EventType: model.EventMobileMessage, Timestamp: ts, Extra: map[string]string{"app": "imessage", "url": "https://verify.lhr.life/login.mobileconfig"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high smishing finding, got %+v", got)
	}

	// 6. Evidence destruction (ephemeral Signal timer)
	rDest := mobileEvidenceDestructionOrEphemeralChat{}
	if got := rDest.Evaluate([]model.Event{
		{ID: "m3", EventType: model.EventMobileMessage, Timestamp: ts, Extra: map[string]string{"app": "signal", "ephemeral": "true"}},
	}); len(got) != 1 {
		t.Fatalf("expected ephemeral chat finding, got %+v", got)
	}

	// 7. Sideloaded APK download vs Play Store download
	rDL := mobileAndroidSideloadedAPKDownload{}
	if got := rDL.Evaluate([]model.Event{
		{ID: "a5", EventType: model.EventMobileDownload, Timestamp: ts, Extra: map[string]string{"filename": "track.apk", "mime_type": "application/vnd.android.package-archive", "url": "https://drop.trycloudflare.com/track.apk"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high sideloaded APK download finding, got %+v", got)
	}
}
