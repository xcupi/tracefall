package api

import (
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"

	"tracefall/internal/fsvol"
	"tracefall/internal/ingest"
)

// Path rules for the disk catalog. The cases are real paths from the
// A default Windows install: an installed-app wallpaper and a shell
// wallpaper that must not be sniffed, and the artifacts that must still be
// reachable. Windows is case-insensitive, so case must not change the answer.
func TestSniffSkipped(t *testing.T) {
	cases := []struct {
		rel  string
		want bool
	}{
		{"Program Files/WindowsApps/Microsoft.BingWeather_4.25/Assets/AppTiles/a.jpg", true},
		{"Program Files (x86)/Windows Media Player/Media Renderer/DMR_48.jpg", true},
		{"Windows/Web/Wallpaper/Theme1/img1.jpg", true},
		{"PROGRAM FILES/WindowsApps/x.jpg", true},
		{"Windows/WinSxS/amd64_pkg/component.xml", true},
		{"Windows/System32/DriverStore/FileRepository/drv/driver.bin", true},
		{"Windows/servicing/Packages/pkg.xml", true},
		{"Windows/assembly/GAC_MSIL/foo/bar.txt", true},
		{"Windows/Installer/12345.tmp", true},
		{"Windows/SysWOW64/sample.bin", true},
		{"Windows/Microsoft.NET/Framework64/v4.0/config.xml", true},
		{"Windows/SoftwareDistribution/Download/blob", true},
		{"Windows/System32/CatRoot/guid/catalog", true},
		{"Windows/System32/CatRoot2/guid/db", true},
		{"ProgramData/Package Cache/{guid}/setup.bin", true},
		{"ProgramData/Microsoft/Windows Defender/Definition Updates/{guid}/mpasbase.vdm", true},
		{"ProgramData/NinjaRMMAgent/cache/blob.dat", true},
		{"ProgramData/Microsoft/Windows/WER/ReportQueue/AppCrash/memory.hdmp", true},
		{"Windows/appcompat/Programs/Amcache.hve", false},
		{"Users/alice/AppData/Roaming/Microsoft/Windows/Recent/notes.txt.lnk", false},
		{"Windows/System32/config/SOFTWARE", false},
		{"Users/alice/Pictures/IMG_0001.jpg", false},
		// A prefix that merely starts the same way is not a folder match.
		{"Program FilesBackup/x.jpg", false},
	}
	for _, c := range cases {
		if got := sniffSkipped(c.rel); got != c.want {
			t.Errorf("sniffSkipped(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
}

func TestSniffExtensionSkipped(t *testing.T) {
	skipped := []string{
		"Windows/System32/kernel32.dll",
		"Windows/System32/en-US/kernel32.dll.mui",
		"Windows/System32/drivers/disk.sys",
		"Windows/Fonts/arial.ttf",
		"Windows/Fonts/font.OTF",
		"Windows/System32/app.CAT",
		"Windows/WinSxS/manifest.cdf-ms",
		"Users/alice/icon.ico",
		"Users/alice/clip.mp4",
		"Users/alice/pkg.msi",
		"Users/alice/symbols.pdb",
		"Windows/INF/oem1.inf",
		"Windows/INF/oem1.pnf",
	}
	for _, rel := range skipped {
		if !sniffExtensionSkipped(rel) {
			t.Errorf("sniffExtensionSkipped(%q) = false, want true", rel)
		}
	}
	allowed := []string{
		"Windows/System32/config/SYSTEM",
		"Windows/System32/winevt/Logs/Security.evtx",
		"Users/alice/Desktop/renamed_hive.dat",
		"ProgramData/Microsoft/Windows/WER/ReportQueue/AppCrash/Report.wer",
		"Program Files/Microsoft SQL Server/MSSQL15/MSSQL/Log/ERRORLOG",
		"Users/alice/notes.txt",
	}
	for _, rel := range allowed {
		if sniffExtensionSkipped(rel) {
			t.Errorf("sniffExtensionSkipped(%q) = true, want false", rel)
		}
	}
}

type countingVolume struct {
	rel   string
	data  []byte
	opens int
}

func (v *countingVolume) Info() fsvol.Info { return fsvol.Info{} }
func (v *countingVolume) Walk(fn func(fsvol.File) error) (fsvol.WalkStats, error) {
	f := fsvol.File{
		Record: 1, Name: path.Base(v.rel), Path: "/" + v.rel, InUse: true,
		Size: int64(len(v.data)), Streams: []fsvol.Stream{{Size: int64(len(v.data))}},
	}
	return fsvol.WalkStats{}, fn(f)
}
func (v *countingVolume) OpenStream(record uint64, stream string) (fsvol.Reader, error) {
	v.opens++
	return bytesReader(v.data), nil
}

func TestClassifyDiskFile_SkipsStreamOpenForExcludedExtensionsAndPrefixes(t *testing.T) {
	registry := ingest.Registry()
	// A .dll outside skipped prefixes must never be opened for content sniffing.
	dllVol := &countingVolume{rel: "Windows/System32/synthetic.dll", data: []byte("regf" + strings.Repeat("\x00", 508))}
	_, _ = dllVol.Walk(func(f fsvol.File) error {
		e, ok := classifyDiskFile(dllVol, f, registry)
		if !ok || e.Supported || e.Sniff != nil {
			t.Fatalf("dll classify = %+v ok=%v; want unsupported without sniff", e, ok)
		}
		return nil
	})
	if dllVol.opens != 0 {
		t.Fatalf("dll opened %d times, want 0", dllVol.opens)
	}

	// A file in WinSxS must never be opened for content sniffing.
	sxsVol := &countingVolume{rel: "Windows/WinSxS/amd64_test/blob.dat", data: []byte("regf" + strings.Repeat("\x00", 508))}
	_, _ = sxsVol.Walk(func(f fsvol.File) error {
		e, ok := classifyDiskFile(sxsVol, f, registry)
		if !ok || e.Supported || e.Sniff != nil {
			t.Fatalf("winsxs classify = %+v ok=%v; want unsupported without sniff", e, ok)
		}
		return nil
	})
	if sxsVol.opens != 0 {
		t.Fatalf("winsxs opened %d times, want 0", sxsVol.opens)
	}

	// A .wer file inside ProgramData/Microsoft/Windows/WER/ still matches by name
	// and is confirmed by content via nameNeedsConfirmation.
	werVol := &countingVolume{
		rel:  "ProgramData/Microsoft/Windows/WER/ReportQueue/AppCrash_test/Report.wer",
		data: []byte("Version=1\r\nEventType=APPCRASH\r\nAppName=synthetic.exe\r\n"),
	}
	_, _ = werVol.Walk(func(f fsvol.File) error {
		e, ok := classifyDiskFile(werVol, f, registry)
		if !ok || !e.Supported {
			t.Fatalf("wer classify = %+v ok=%v; want supported", e, ok)
		}
		return nil
	})
}

func TestDiskImage_SkipImageVerifyEnvVar(t *testing.T) {
	t.Setenv("TRACEFALL_SKIP_IMAGE_VERIFY", "1")
	if !skipDiskImageVerify() {
		t.Fatal("skipDiskImageVerify() = false with TRACEFALL_SKIP_IMAGE_VERIFY=1")
	}
	svc, c := newImageCase(t)
	img := writeExt4Image(t, map[string][]byte{
		"Windows/System32/winevt/Logs/sample.evtx": []byte("ElfFile\x00" + strings.Repeat("\x00", 504)),
	})
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	if res.DiscoveredCount == 0 {
		t.Fatal("expected discovered files when verification is skipped")
	}
	raw, err := os.ReadFile(svc.files.DiskImageReportPath(c.ID, res.Collection.ID))
	if err != nil {
		t.Fatalf("disk image report missing: %v", err)
	}
	var rep diskImageReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("unmarshal disk image report: %v", err)
	}
	if rep.ComputedSHA256 != "" || rep.ComputedMD5 != "" {
		t.Fatalf("hashes computed despite TRACEFALL_SKIP_IMAGE_VERIFY=1: %+v", rep)
	}
	if !strings.Contains(rep.verificationSummary(), "skipped") {
		t.Errorf("verificationSummary = %q, want skipped notice", rep.verificationSummary())
	}
}

// $MFTMirr must never be cataloged: it repeats the first $MFT records.
func TestMirrorOfMFT(t *testing.T) {
	for rel, want := range map[string]bool{
		"$MFTMirr":         true,
		"$mftmirr":         true,
		"$MFT":             false,
		"$LogFile":         false,
		"Windows/$MFTMirr": false,
	} {
		if got := mirrorOfMFT(rel); got != want {
			t.Errorf("mirrorOfMFT(%q) = %v, want %v", rel, got, want)
		}
	}
}
