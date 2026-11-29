package api

import (
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"tracefall/internal/ad1/ad1gen"
	"tracefall/internal/fsvol"
	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// The fixtures below reproduce a real SQL Server log folder. ERRORLOG,
// ERRORLOG.1, SQLAGENT.OUT and SQLAGENT.1 are ordinary UTF-16LE text files
// with a BOM, as SQL Server writes them, and they live in the one folder
// Windows installs them to: Program Files/Microsoft SQL Server/.../MSSQL/Log.
// That folder is under sniffSkipPrefixes, which used to mean the file was
// never offered to the content rule that the mssql parser requires.
const errorLogDir = "Program Files/Microsoft SQL Server/MSSQL16.SQLEXPRESS/MSSQL/Log"

const (
	errorLogEngineText = "2026-01-15T09:15:30.00Z Server      Microsoft SQL Server 2022 - 16.0.1000.6 (X64)\r\n"
	errorLogLoginText  = "2026-01-15T09:15:31.00Z Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 10.20.30.40]\r\n"
	errorLogAgentText  = "2026-01-15 09:15:30 - ? [100] Microsoft SQLServerAgent version 16.0.1000.6 (x64 unicode retail build) : Process ID 4321\r\n"
)

// utf16leBOM encodes text the way both SQL Server logs are written: a
// UTF-16LE BOM followed by little-endian code units.
func utf16leBOM(text string) []byte {
	b := []byte{0xFF, 0xFE}
	for _, r := range text {
		var u [2]byte
		binary.LittleEndian.PutUint16(u[:], uint16(r))
		b = append(b, u[:]...)
	}
	return b
}

// errorLogFixture is one tree used by the disk, AD1 and folder paths, so the
// three catalogs can be compared on exactly the same bytes. install.log and
// the unrelated tool's ERRORLOG deliberately carry ERRORLOG-shaped or
// artifact-shaped text: no parser claims the first name, and the second must
// be refused by content, so neither may be found by sniffing the folder.
func errorLogFixture() map[string][]byte {
	files := map[string][]byte{
		errorLogDir + "/ERRORLOG":     utf16leBOM(errorLogEngineText + errorLogLoginText),
		errorLogDir + "/ERRORLOG.1":   utf16leBOM(errorLogEngineText + errorLogLoginText),
		errorLogDir + "/SQLAGENT.OUT": utf16leBOM(errorLogAgentText),
		errorLogDir + "/SQLAGENT.1":   utf16leBOM(errorLogAgentText),
		errorLogDir + "/install.log":  []byte("2026-01-15T09:15:30.00Z Server      Microsoft SQL Server 2022\r\n"),
		// The same artifact name in a different Program Files folder, holding
		// ordinary text: a name match alone must not claim it.
		"Program Files/Unrelated Tool/ERRORLOG": []byte("this application writes plain-text errors\r\n"),
	}
	return files
}

// wantErrorLogArtifacts is the support each fixture file must get. The
// install.log is not listed: it is the control proving that general content
// sniffing stays off inside Program Files.
var wantErrorLogArtifacts = map[string]struct {
	parser   string
	artifact string
}{
	errorLogDir + "/ERRORLOG":     {"mssql@1", model.ArtifactMSSQLLog},
	errorLogDir + "/ERRORLOG.1":   {"mssql@1", model.ArtifactMSSQLLog},
	errorLogDir + "/SQLAGENT.OUT": {"sqlagent@1", model.ArtifactSQLAgentLog},
	errorLogDir + "/SQLAGENT.1":   {"sqlagent@1", model.ArtifactSQLAgentLog},
}

// oneFileVolume is the smallest fsvol.Volume the classifier needs: one
// in-use file whose unnamed stream is data.
type oneFileVolume struct {
	rel  string
	data []byte
}

func (v *oneFileVolume) Info() fsvol.Info { return fsvol.Info{} }

func (v *oneFileVolume) Walk(fn func(fsvol.File) error) (fsvol.WalkStats, error) {
	f := fsvol.File{
		Record: 1, Name: path.Base(v.rel), Path: "/" + v.rel, InUse: true,
		Size: int64(len(v.data)), Streams: []fsvol.Stream{{Size: int64(len(v.data))}},
	}
	return fsvol.WalkStats{}, fn(f)
}

func (v *oneFileVolume) OpenStream(record uint64, stream string) (fsvol.Reader, error) {
	if record != 1 || stream != "" {
		return nil, fsvol.ErrNotFound
	}
	return bytesReader(v.data), nil
}

type bytesReader []byte

func (b bytesReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (b bytesReader) Size() int64                 { return int64(len(b)) }
func (b bytesReader) AllocatedRanges() [][2]int64 { return [][2]int64{{0, int64(len(b))}} }

func classifyOne(t *testing.T, rel string, data []byte, registry []parsers.ArtifactParser) diskEntry {
	t.Helper()
	vol := &oneFileVolume{rel: rel, data: data}
	var got diskEntry
	var ok bool
	if _, err := vol.Walk(func(f fsvol.File) error {
		got, ok = classifyDiskFile(vol, f, registry)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("%s was dropped from the catalog", rel)
	}
	return got
}

// TestClassifyDiskFile_ContentConfirmedNamesAreSniffedInsideSkippedFolders is
// the reproduced defect: a file whose NAME a content-confirmed parser knows
// (ERRORLOG, SQLAGENT.OUT) lives under Program Files, so the classifier
// refused its name (no header yet) and then refused to sniff it (skipped
// folder), leaving it unsupported. The skip must only suppress content-driven
// detection, never the confirmation of a name that is itself evidence.
func TestClassifyDiskFile_ContentConfirmedNamesAreSniffedInsideSkippedFolders(t *testing.T) {
	registry := ingest.Registry()
	fixture := errorLogFixture()
	for rel, want := range wantErrorLogArtifacts {
		e := classifyOne(t, rel, fixture[rel], registry)
		if !e.Supported {
			t.Errorf("%s: Supported=false, want true (name %q needs its content confirmed, not skipped)", rel, path.Base(rel))
			continue
		}
		if e.Sniff == nil {
			t.Errorf("%s: the confirmation read set no Sniff bytes; the catalog pass would re-read it blindly", rel)
			continue
		}
		p := ingest.MatchParser(e.Rel, e.Sniff, registry)
		if p == nil || p.Name() != want.parser {
			t.Errorf("%s: parser = %v, want %s", rel, p, want.parser)
		}
	}
	// A file NAMED ERRORLOG that is not one is still unsupported.
	decoy := "Program Files/Unrelated Tool/ERRORLOG"
	e := classifyOne(t, decoy, fixture[decoy], registry)
	if e.Supported {
		t.Errorf("%s: Supported=true, want false; plain text under a known name must be refused by the content check", decoy)
	}
	if e.Sniff == nil {
		t.Errorf("%s: the name still needed a confirmation read; the classifier skipped it", decoy)
	}
	if p := ingest.MatchParser(e.Rel, e.Sniff, registry); p != nil {
		t.Errorf("%s: claimed by %s, want no parser", decoy, p.Name())
	}
	// A file whose name no parser knows is not sniffed at all in a skipped
	// folder: the fix must not turn Program Files into a content-sniff sweep.
	control := errorLogDir + "/install.log"
	e = classifyOne(t, control, fixture[control], registry)
	if e.Supported {
		t.Errorf("%s: Supported=true, want false; its name is not an artifact name", control)
	}
	if e.Sniff != nil {
		t.Errorf("%s: Sniff is non-nil; general content sniffing was enabled in a skipped folder", control)
	}
}

// writeExt4Image writes rel->bytes into a small ext4 image with mkfs.ext4 -d.
// A bare ext4 volume is recognized by partition.Read, and its walk is the same
// fsvol.Volume the NTFS reader implements, so this exercises the real catalog
// path without needing a mount.
func writeExt4Image(t *testing.T, files map[string][]byte) string {
	t.Helper()
	if _, err := exec.LookPath("mkfs.ext4"); err != nil {
		t.Skip("mkfs.ext4 not installed")
	}
	src := t.TempDir()
	for rel, data := range files {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	img := filepath.Join(t.TempDir(), "disk.img")
	if out, err := exec.Command("mkfs.ext4", "-q", "-F", "-d", src, img, "32M").CombinedOutput(); err != nil {
		t.Fatalf("mkfs.ext4: %v\n%s", err, out)
	}
	return img
}

// TestDiskImage_ErrorLogsInProgramFilesAreSupportedAndImported is the
// end-to-end regression: catalog the image, then import the active ERRORLOG
// and require the SQL login failure with its full client IP on the timeline.
func TestDiskImage_ErrorLogsInProgramFilesAreSupportedAndImported(t *testing.T) {
	svc, c := newImageCase(t)
	img := writeExt4Image(t, errorLogFixture())
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.SourceType != model.SourceTypeDiskImage {
		t.Fatalf("source type = %q, want disk_image", res.Collection.SourceType)
	}
	files := catalogPaths(t, svc, res.Collection.ID)
	for rel, want := range wantErrorLogArtifacts {
		sf, ok := files["vol1/"+rel]
		if !ok {
			t.Errorf("%s was not cataloged", rel)
			continue
		}
		if !sf.Supported || sf.ImportStatus != model.SourceFileDiscovered {
			t.Errorf("%s: supported=%v status=%s parser=%q, want supported and discovered", rel, sf.Supported, sf.ImportStatus, sf.Parser)
		}
		if sf.Parser != want.parser || sf.ArtifactType != want.artifact {
			t.Errorf("%s: parser=%q artifact=%q, want %q/%q", rel, sf.Parser, sf.ArtifactType, want.parser, want.artifact)
		}
	}
	decoy := "vol1/Program Files/Unrelated Tool/ERRORLOG"
	if sf, ok := files[decoy]; !ok {
		t.Errorf("%s was not cataloged", decoy)
	} else if sf.Supported || sf.ImportStatus != model.SourceFileUnsupported {
		t.Errorf("%s: supported=%v status=%s, want unsupported", decoy, sf.Supported, sf.ImportStatus)
	}
	control := "vol1/" + errorLogDir + "/install.log"
	if sf, ok := files[control]; !ok {
		t.Errorf("%s was not cataloged", control)
	} else if sf.Supported {
		t.Errorf("%s: supported=true, want false; a skipped folder is not content-sniffed", control)
	}

	src := files["vol1/"+errorLogDir+"/ERRORLOG"]
	imp, err := svc.ImportEvidence(c.ID, res.Collection.ID, []string{src.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.ParseFailures) != 0 {
		t.Fatalf("parse failures: %+v", imp.ParseFailures)
	}
	events, err := svc.store.ListEvents(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	var login *model.Event
	for i := range events {
		if events[i].EventType == model.EventSQLLoginFailed {
			login = &events[i]
			break
		}
	}
	if login == nil {
		t.Fatalf("no SQL login-failure event from the imported ERRORLOG; events=%d", len(events))
	}
	if login.User != "sa" || login.NetworkSource != "10.20.30.40" {
		t.Errorf("login event user=%q client=%q, want sa/10.20.30.40", login.User, login.NetworkSource)
	}
	if !strings.Contains(login.FilePath, "ERRORLOG") {
		t.Errorf("login event file path = %q, want the cataloged ERRORLOG path", login.FilePath)
	}
}

// TestDiskImage_ErrorLogSupportParityWithAD1AndFolder requires the three
// catalogs to agree on the same files. AD1 and folder discovery already read
// the header before consulting a content-confirmed name; the disk catalog must
// not be the odd one out.
func TestDiskImage_ErrorLogSupportParityWithAD1AndFolder(t *testing.T) {
	fixture := errorLogFixture()

	// Folder (the path ingest.Discover uses).
	folderSvc, folderCase := newImageCase(t)
	folderRoot := t.TempDir()
	for rel, data := range fixture {
		p := filepath.Join(folderRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	folderRes, err := folderSvc.DiscoverEvidenceFromPath(folderCase.ID, folderRoot)
	if err != nil {
		t.Fatal(err)
	}
	folder := catalogSupport(t, folderSvc, folderRes.Collection.ID)

	// AD1 (internal/api/ad1.go).
	ad1Svc := newTestService(t)
	mux := routerFor(ad1Svc)
	ad1Case := mustCreateCase(t, mux, "errorlog parity")
	ad1Files := make([]ad1gen.File, 0, len(fixture))
	for rel, data := range fixture {
		ad1Files = append(ad1Files, ad1gen.File{Path: rel, Data: data})
	}
	rec := uploadAD1(t, mux, ad1Case.ID, buildAD1(t, `C:\`, ad1Files), "errorlog.ad1")
	if rec.Code != 200 {
		t.Fatalf("AD1 upload: status %d body %s", rec.Code, rec.Body.String())
	}
	var ad1Disc DiscoverResult
	mustDecode(t, rec, &ad1Disc)
	ad1 := catalogSupport(t, ad1Svc, ad1Disc.Collection.ID)

	// Disk image (the path this change fixes).
	diskSvc, diskCase := newImageCase(t)
	diskRes, err := diskSvc.DiscoverEvidenceFromPath(diskCase.ID, writeExt4Image(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	disk := catalogSupport(t, diskSvc, diskRes.Collection.ID)
	for rel := range disk {
		if strings.HasPrefix(rel, "vol1/") {
			stripped := strings.TrimPrefix(rel, "vol1/")
			disk[stripped] = disk[rel]
			delete(disk, rel)
		}
	}

	for rel, want := range wantErrorLogArtifacts {
		for name, got := range map[string]map[string]string{"folder": folder, "ad1": ad1, "disk": disk} {
			st, ok := got[rel]
			if !ok {
				t.Errorf("%s: %s did not catalog %s", name, rel, name)
				continue
			}
			if st != want.parser {
				t.Errorf("%s: %s parser = %q, want %q", name, rel, st, want.parser)
			}
		}
	}
	decoy := "Program Files/Unrelated Tool/ERRORLOG"
	for name, got := range map[string]map[string]string{"folder": folder, "ad1": ad1, "disk": disk} {
		if st, ok := got[decoy]; !ok || st != "" {
			t.Errorf("%s: decoy %s parser = %q (present=%v), want unsupported", name, decoy, st, ok)
		}
	}
}

// catalogSupport maps path to the parser name for supported files and to ""
// for every other cataloged file.
func catalogSupport(t *testing.T, svc *Service, collectionID string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for p, sf := range catalogPaths(t, svc, collectionID) {
		if sf.Supported {
			out[p] = sf.Parser
		} else {
			out[p] = ""
		}
	}
	return out
}

// TestDiskImage_LargeErrorLogUsesTheSegmentedPath proves the disk-image route
// still hands a large SQL log to the existing segmented importer: the
// classifier now makes the file importable, and the size threshold, not the
// source type, decides the admission path.
func TestDiskImage_LargeErrorLogUsesTheSegmentedPath(t *testing.T) {
	svc, c := newImageCase(t)
	var b strings.Builder
	for i := 0; i < 40; i++ {
		b.WriteString(errorLogEngineText)
	}
	fixture := map[string][]byte{errorLogDir + "/ERRORLOG": utf16leBOM(b.String())}
	res, err := svc.DiscoverEvidenceFromPath(c.ID, writeExt4Image(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	sf, ok := catalogPaths(t, svc, res.Collection.ID)["vol1/"+errorLogDir+"/ERRORLOG"]
	if !ok || !sf.Supported {
		t.Fatalf("ERRORLOG supported=%v present=%v, want supported", sf.Supported, ok)
	}
	// Any non-empty file crosses this threshold; the point is which importer
	// the disk-image source reaches, not the production 512 MiB default.
	svc.SetSegmentedImport(1, 2)
	imp, err := svc.ImportEvidence(c.ID, res.Collection.ID, []string{sf.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.ParseFailures) != 0 {
		t.Fatalf("parse failures: %+v", imp.ParseFailures)
	}
	out, ok, err := svc.store.SegmentedImportOutcome(sf.ID)
	if err != nil || !ok {
		t.Fatalf("segmented outcome = %+v ok=%v err=%v; the disk-image ERRORLOG did not use the segmented path", out, ok, err)
	}
	if out.Outcome != "imported" || out.Segments < 1 || out.Events == 0 {
		t.Errorf("segmented outcome = %+v, want imported in >=1 segments with events", out)
	}
}

// realSQLLogName is the set of names the mssql parser claims: ERRORLOG,
// ERRORLOG.N, SQLAGENT.OUT, SQLAGENT.N and SQLAGENT.OUT.N. SQLAGENT.EXE and
// its resources share the prefix but are not logs and must stay unsupported.
var realSQLLogName = regexp.MustCompile(`(?i)^(errorlog(?:\.[0-9]+)?|sqlagent\.(?:out|[0-9]+|out\.[0-9]+))$`)

// TestReal_ErrorLogsInProgramFilesAreSupported counts the SQL Server logs in a
// real image. Gated because the image is not committed: set
// TRACEFALL_REAL_E01 to its first segment. The image is opened read-only and
// nothing beside it is written.
func TestReal_ErrorLogsInProgramFilesAreSupported(t *testing.T) {
	seg := os.Getenv("TRACEFALL_REAL_E01")
	if seg == "" {
		t.Skip("set TRACEFALL_REAL_E01 to a real Windows disk image (.E01)")
	}
	img, _, vols, _, err := openDiskImage([]string{seg})
	if err != nil {
		t.Fatalf("open image: %v", err)
	}
	defer img.Close()
	registry := ingest.Registry()
	var named, supported int
	for _, ov := range vols {
		if _, err := ov.vol.Walk(func(f fsvol.File) error {
			if f.IsDir || !f.InUse {
				return nil
			}
			base := path.Base(strings.TrimPrefix(f.Path, "/"))
			if !realSQLLogName.MatchString(base) {
				return nil
			}
			named++
			e, ok := classifyDiskFile(ov.vol, f, registry)
			if !ok {
				t.Logf("dropped from the catalog: %s", f.Path)
				return nil
			}
			status := "unsupported"
			if e.Supported {
				supported++
				status = "supported"
			}
			parser := "-"
			if p := ingest.MatchParser(e.Rel, e.Sniff, registry); p != nil {
				parser = p.Name()
			}
			t.Logf("%s: %s (%d bytes, parser %s, sniffed=%v)", status, e.Rel, e.Size, parser, e.Sniff != nil)
			return nil
		}); err != nil {
			t.Fatalf("walk: %v", err)
		}
	}
	t.Logf("ERRORLOG/SQLAGENT named=%d supported=%d", named, supported)
	if named == 0 {
		t.Skip("the image holds no ERRORLOG/SQLAGENT files")
	}
	if supported == 0 {
		t.Errorf("none of the %d ERRORLOG/SQLAGENT files is supported", named)
	}
}
