package correlate

import (
	"testing"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

func TestBuildMobileFOR585Chains(t *testing.T) {
	t0 := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	events := []model.Event{
		// Android smishing SMS -> sideloaded APK download
		{
			ID:        "mob-sms",
			Host:      "PIXEL-01",
			Timestamp: t0,
			EventType: model.EventMobileMessage,
			Extra:     map[string]string{"platform": "android", "app": "android_sms", "url": "https://drop.trycloudflare.com/track.apk"},
		},
		{
			ID:        "mob-dl",
			Host:      "PIXEL-01",
			Timestamp: t0.Add(3 * time.Minute),
			EventType: model.EventMobileDownload,
			Extra:     map[string]string{"platform": "android", "filename": "track.apk", "url": "https://drop.trycloudflare.com/track.apk"},
		},
		// iOS shutdown.log spyware -> DataUsage covert WWAN exfil
		{
			ID:        "ios-sd",
			Host:      "IPHONE-01",
			Timestamp: t0,
			EventType: model.EventMobileSystemLifecycle,
			Extra:     map[string]string{"platform": "ios", "record_kind": "ios_shutdown_client", "client_path": "/private/var/db/com.apple.xpc.roleaccountd.staging/roleaboutd"},
		},
		{
			ID:          "ios-du",
			Host:        "IPHONE-01",
			Timestamp:   t0.Add(10 * time.Minute),
			EventType:   model.EventMobileNetworkUsage,
			ProcessName: "roleaboutd",
			Extra:       map[string]string{"platform": "ios", "total_out": "26214400"},
		},
	}

	reg := hostid.Build(events)
	chains := BuildMobileFOR585Chains("case-mob", events, reg)
	var sawSmish, sawExfil bool
	for _, c := range chains {
		if c.Type == corrMobileSmishingToInstallOrSpyware && len(c.EventIDs) == 2 {
			sawSmish = true
		}
		if c.Type == corrMobileSpywarePersistToExfil && len(c.EventIDs) == 2 {
			sawExfil = true
		}
	}
	if !sawSmish || !sawExfil {
		t.Fatalf("expected both mobile FOR585 chains (smish=%v, exfil=%v), got %+v", sawSmish, sawExfil, chains)
	}
}
