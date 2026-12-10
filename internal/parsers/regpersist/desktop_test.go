package regpersist_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers/regpersist"
	"tracefall/internal/regf"
	"tracefall/internal/regf/regfgen"
)

func openSyntheticHive(t *testing.T, name string, root *regfgen.Key) *regf.Hive {
	t.Helper()
	raw := regfgen.Build(name, root)
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write hive: %v", err)
	}
	h, err := regf.Open(p, regf.DefaultLimits())
	if err != nil {
		t.Fatalf("open hive: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func TestClassifyDesktopScreensaverAndWallpaper(t *testing.T) {
	cases := []struct {
		name      string
		keyPath   string
		valueName string
		want      regpersist.Kind
	}{
		{"hkcu scrnsave", `HKCU\Control Panel\Desktop`, "SCRNSAVE.EXE", regpersist.KindScreensaver},
		{"hkcu scrnsave lower", `hkcu\control panel\desktop`, "scrnsave.exe", regpersist.KindScreensaver},
		{"hku sid scrnsave", `HKU\S-1-5-21-1001\Control Panel\Desktop`, "SCRNSAVE.EXE", regpersist.KindScreensaver},
		{"relative scrnsave", `Control Panel\Desktop`, "SCRNSAVE.EXE", regpersist.KindScreensaver},
		{"wallpaper not persistence", `HKCU\Control Panel\Desktop`, "Wallpaper", regpersist.KindNone},
		{"screensave active not persistence", `HKCU\Control Panel\Desktop`, "ScreenSaveActive", regpersist.KindNone},
		{"screensave timeout not persistence", `HKCU\Control Panel\Desktop`, "ScreenSaveTimeOut", regpersist.KindNone},
		{"desktop subkey excluded", `HKCU\Control Panel\Desktop\WindowMetrics`, "SCRNSAVE.EXE", regpersist.KindNone},
		{"hklm excluded", `HKLM\Control Panel\Desktop`, "SCRNSAVE.EXE", regpersist.KindNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := regpersist.Classify(tc.keyPath, tc.valueName); got != tc.want {
				t.Errorf("Classify(%q, %q) = %q, want %q", tc.keyPath, tc.valueName, got, tc.want)
			}
		})
	}
}

func TestIsBaselineScreensaverValue(t *testing.T) {
	cases := []struct {
		name     string
		val      string
		baseline bool
	}{
		{"empty", "", true},
		{"stock system32 scrnsave", `C:\Windows\System32\scrnsave.scr`, true},
		{"stock env bubbles", `%SystemRoot%\System32\Bubbles.scr`, true},
		{"suspicious user temp exe", `C:\Users\alice\AppData\Local\Temp\persist.exe`, false},
		{"suspicious temp scr", `C:\Windows\Temp\custom.scr`, false},
		{"cmd with args", `C:\Windows\System32\cmd.exe /c whoami`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := regpersist.IsBaselinePersistenceValue(regpersist.KindScreensaver, "SCRNSAVE.EXE", tc.val); got != tc.baseline {
				t.Errorf("IsBaselinePersistenceValue(KindScreensaver, %q) = %v, want %v", tc.val, got, tc.baseline)
			}
		})
	}
}

func TestExtractDesktopEvents_ScreensaverAndWallpaper(t *testing.T) {
	desktopWrite := time.Date(2026, 4, 15, 14, 22, 33, 0, time.UTC)
	desktopKey := regfgen.NewKey("Desktop").
		WithLastWrite(desktopWrite).
		WithValues(
			regfgen.StringValue("SCRNSAVE.EXE", `C:\Users\alice\AppData\Local\Temp\persist.exe`),
			regfgen.StringValue("ScreenSaveActive", "1"),
			regfgen.StringValue("ScreenSaveTimeOut", "60"),
			regfgen.StringValue("Wallpaper", `C:\Users\alice\Pictures\notice.bmp`),
		)
	root := regfgen.NewKey("CMI-CreateHive",
		regfgen.NewKey("Control Panel", desktopKey),
	)

	h := openSyntheticHive(t, "NTUSER.DAT", root)
	events, raws := regpersist.ExtractDesktopEvents(h, "ws-01.example.com", "alice")
	if len(events) != 2 || len(raws) != 2 {
		t.Fatalf("got %d events / %d raws, want 2/2", len(events), len(raws))
	}

	var scrEv, wallEv *model.Event
	for i := range events {
		switch events[i].RegistryPath {
		case `HKCU\Control Panel\Desktop\SCRNSAVE.EXE`:
			scrEv = &events[i]
		case `HKCU\Control Panel\Desktop\Wallpaper`:
			wallEv = &events[i]
		}
	}

	if scrEv == nil {
		t.Fatal("missing SCRNSAVE.EXE event")
	}
	if scrEv.EventType != model.EventRegistryPersistence {
		t.Errorf("SCRNSAVE.EXE EventType = %q, want %q", scrEv.EventType, model.EventRegistryPersistence)
	}
	if !scrEv.Timestamp.Equal(desktopWrite) {
		t.Errorf("SCRNSAVE.EXE Timestamp = %v, want %v", scrEv.Timestamp, desktopWrite)
	}
	if scrEv.Host != "ws-01.example.com" || scrEv.User != "alice" {
		t.Errorf("SCRNSAVE.EXE host/user = %q / %q", scrEv.Host, scrEv.User)
	}
	wantScrExtra := map[string]string{
		"persistence_category":      "screensaver",
		"registry_persistence_type": "screensaver",
		"value_name":                "SCRNSAVE.EXE",
		"value_data":                `C:\Users\alice\AppData\Local\Temp\persist.exe`,
		"screensave_active":         "1",
		"screensave_timeout":        "60",
	}
	for k, want := range wantScrExtra {
		if scrEv.Extra[k] != want {
			t.Errorf("SCRNSAVE.EXE Extra[%s] = %q, want %q", k, scrEv.Extra[k], want)
		}
	}

	if wallEv == nil {
		t.Fatal("missing Wallpaper event")
	}
	if wallEv.EventType == model.EventRegistryPersistence {
		t.Fatalf("Wallpaper must NOT emit %q", model.EventRegistryPersistence)
	}
	if wallEv.EventType != model.EventRegistryKeyLastWrite {
		t.Errorf("Wallpaper EventType = %q, want %q", wallEv.EventType, model.EventRegistryKeyLastWrite)
	}
	if !wallEv.Timestamp.Equal(desktopWrite) {
		t.Errorf("Wallpaper Timestamp = %v, want %v", wallEv.Timestamp, desktopWrite)
	}
	if wallEv.Extra["value_data"] != `C:\Users\alice\Pictures\notice.bmp` {
		t.Errorf("Wallpaper value_data = %q", wallEv.Extra["value_data"])
	}
}

func TestExtractDesktopEvents_MissingSiblingsEmptyWallpaperAndAbsentKey(t *testing.T) {
	ts := time.Date(2026, 4, 16, 9, 0, 0, 0, time.UTC)

	// 1. SCRNSAVE.EXE without ScreenSaveActive / ScreenSaveTimeOut and with empty Wallpaper.
	root1 := regfgen.NewKey("CMI-CreateHive",
		regfgen.NewKey("Control Panel",
			regfgen.NewKey("Desktop").WithLastWrite(ts).WithValues(
				regfgen.StringValue("SCRNSAVE.EXE", `C:\ProgramData\tool.scr`),
				regfgen.StringValue("Wallpaper", "   "),
			),
		),
	)
	h1 := openSyntheticHive(t, "NTUSER.DAT", root1)
	evs1, _ := regpersist.ExtractDesktopEvents(h1, "ws-02.example.com", "bob")
	if len(evs1) != 1 {
		t.Fatalf("got %d events, want 1 (empty Wallpaper omitted)", len(evs1))
	}
	if _, ok := evs1[0].Extra["screensave_active"]; ok {
		t.Errorf("unexpected screensave_active when sibling absent")
	}
	if _, ok := evs1[0].Extra["screensave_timeout"]; ok {
		t.Errorf("unexpected screensave_timeout when sibling absent")
	}

	// 2. Only Wallpaper present (no SCRNSAVE.EXE): zero persistence events.
	root2 := regfgen.NewKey("CMI-CreateHive",
		regfgen.NewKey("Control Panel",
			regfgen.NewKey("Desktop").WithLastWrite(ts).WithValues(
				regfgen.StringValue("Wallpaper", `C:\Users\Public\banner.jpg`),
			),
		),
	)
	h2 := openSyntheticHive(t, "NTUSER.DAT", root2)
	evs2, _ := regpersist.ExtractDesktopEvents(h2, "ws-02.example.com", "bob")
	if len(evs2) != 1 || evs2[0].EventType != model.EventRegistryKeyLastWrite {
		t.Fatalf("wallpaper-only hive got %+v, want 1 EventRegistryKeyLastWrite", evs2)
	}

	// 3. Non-user hive without Control Panel\Desktop -> clean empty result.
	root3 := regfgen.NewKey("CMI-CreateHive", regfgen.NewKey("ControlSet001"))
	h3 := openSyntheticHive(t, "SYSTEM", root3)
	if evs3, raws3 := regpersist.ExtractDesktopEvents(h3, "ws-02.example.com", ""); len(evs3) != 0 || len(raws3) != 0 {
		t.Fatalf("absent Desktop key got %d/%d, want 0/0", len(evs3), len(raws3))
	}
	if evsNil, rawsNil := regpersist.ExtractDesktopEvents(nil, "", ""); len(evsNil) != 0 || len(rawsNil) != 0 {
		t.Fatalf("nil hive got %d/%d, want 0/0", len(evsNil), len(rawsNil))
	}
}
