package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/ad1/ad1gen"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	parser "tracefall/internal/parsers/registry"
	"tracefall/internal/regf"
	"tracefall/internal/regf/regfgen"
)

type ad1CompanionFixture struct {
	svc    *Service
	c      model.Case
	col    model.Collection
	files  map[string]model.SourceFile
	hashes map[string]string
}

func (f ad1CompanionFixture) abs(p string) string {
	return filepath.Join(f.col.EvidenceDirectory, filepath.FromSlash(p))
}

func (f ad1CompanionFixture) hiveIDs() []string {
	var ids []string
	for _, sf := range f.files {
		if sf.ArtifactType == model.ArtifactRegistryHive && sf.Supported {
			ids = append(ids, sf.ID)
		}
	}
	return ids
}

func (f ad1CompanionFixture) eventsOf(t *testing.T, p string) []model.Event {
	t.Helper()
	sf, ok := f.files[p]
	if !ok {
		t.Fatalf("%s is not in the catalog", p)
	}
	all, err := f.svc.store.ListEventsByCollection(f.col.ID)
	if err != nil {
		t.Fatal(err)
	}
	var out []model.Event
	for _, e := range all {
		if e.SourceFileID == sf.ID {
			out = append(out, e)
		}
	}
	return out
}

func (f ad1CompanionFixture) replay(t *testing.T, hive string) *model.HiveReplay {
	t.Helper()
	sf := f.files[hive]
	if sf.ParseCoverage == nil || sf.ParseCoverage.HiveReplay == nil {
		t.Fatalf("%s: no hive replay status recorded (coverage %+v)", hive, sf.ParseCoverage)
	}
	return sf.ParseCoverage.HiveReplay
}

func buildAD1CompanionFixture(t *testing.T) ad1CompanionFixture {
	t.Helper()
	sys0, sys1, sys2 := systemHive(0), systemHive(1), systemHive(2)
	sw0, sw2 := softwareHive(0), softwareHive(2)
	nu0, nu2 := ntuserHive("alice", 0), ntuserHive("alice", 2)
	sec0, sec2 := plainHive("SECURITY", 0), plainHive("SECURITY", 2)
	def0, def2 := plainHive("DEFAULT", 0), plainHive("DEFAULT", 2)
	bob0, bob2 := ntuserHive("bob", 0), ntuserHive("bob", 2)
	rb0 := runHive("CMI-CreateHive{SOFTWARE}", `\REGISTRY\MACHINE\SOFTWARE-RegBack`, runPath, 0)
	dirty := func(h []byte) []byte { return regfgen.WithSequences(h, 3, 2) }

	entries := []ad1gen.File{
		{Path: cfgDir + "SYSTEM", Data: regfgen.WithSequences(sys0, 4, 3)},
		{Path: cfgDir + "SYSTEM.LOG1", Data: regfgen.NewFormatLog(sys0, sys1, 3)},
		{Path: cfgDir + "SYSTEM.LOG2", Data: regfgen.NewFormatLog(sys1, sys2, 4)},
		{Path: cfgDir + "SOFTWARE", Data: dirty(sw0)},
		{Path: cfgDir + "SOFTWARE.log1", Data: regfgen.NewFormatLog(sw0, sw2, 3)},
		{Path: cfgDir + "SECURITY", Data: sec0},
		{Path: cfgDir + "SECURITY.LOG1", Data: regfgen.NewFormatLog(sec0, sec2, 3)},
		{Path: cfgDir + "DEFAULT", Data: dirty(def0)},
		{Path: cfgDir + "DEFAULT.LOG1", Data: regfgen.NewFormatLog(def0, def2, 3)},
		{Path: cfgDir + "RegBack/SOFTWARE", Data: dirty(rb0)},
		{Path: "Users/alice/NTUSER.DAT", Data: dirty(nu0)},
		{Path: "Users/alice/NTUSER.DAT.LOG1", Data: regfgen.NewFormatLog(nu0, nu2, 3)},
		{Path: "Users/bob/NTUSER.DAT", Data: dirty(bob0)},
		{Path: "Users/carol/NTUSER.DAT.LOG1", Data: regfgen.NewFormatLog(bob0, bob2, 3)},
	}
	hashes := make(map[string]string, len(entries))
	for _, e := range entries {
		hashes[e.Path] = sha256Hex(e.Data)
	}

	img := buildAD1(t, `C:\`, entries)
	ad1Path := filepath.Join(t.TempDir(), "hives.ad1")
	if err := os.WriteFile(ad1Path, img, 0o644); err != nil {
		t.Fatal(err)
	}

	svc := newTestService(t)
	c, err := svc.CreateCase("AD1 companion replay", "")
	if err != nil {
		t.Fatal(err)
	}
	disc, err := svc.DiscoverEvidenceFromPath(c.ID, ad1Path)
	if err != nil {
		t.Fatalf("DiscoverEvidenceFromPath: %v", err)
	}
	return ad1CompanionFixture{
		svc:    svc,
		c:      c,
		col:    disc.Collection,
		files:  catalogPaths(t, svc, disc.Collection.ID),
		hashes: hashes,
	}
}

func importAD1CompanionFixture(t *testing.T) ad1CompanionFixture {
	t.Helper()
	f := buildAD1CompanionFixture(t)
	imp, err := f.svc.ImportEvidence(f.c.ID, f.col.ID, f.hiveIDs())
	if err != nil {
		t.Fatalf("ImportEvidence: %v", err)
	}
	if len(imp.ParseFailures) != 0 {
		t.Fatalf("parse failures: %+v", imp.ParseFailures)
	}
	f.files = catalogPaths(t, f.svc, f.col.ID)
	return f
}

func TestAD1_CompanionLogsReplayedOnImport(t *testing.T) {
	// Discovery labels companion logs without extracting anything.
	disc := buildAD1CompanionFixture(t)
	if cov := disc.files[cfgDir+"SYSTEM.LOG1"].ParseCoverage; cov == nil || cov.CompanionOf != cfgDir+"SYSTEM" {
		t.Fatalf("SYSTEM.LOG1 discovery coverage = %+v, want CompanionOf %s", cov, cfgDir+"SYSTEM")
	}
	if cov := disc.files[cfgDir+"SOFTWARE.log1"].ParseCoverage; cov == nil || cov.CompanionOf != cfgDir+"SOFTWARE" {
		t.Fatalf("SOFTWARE.log1 discovery coverage = %+v, want CompanionOf %s", cov, cfgDir+"SOFTWARE")
	}
	if _, err := os.Stat(disc.abs(cfgDir + "SYSTEM.LOG1")); err == nil {
		t.Fatal("discovery must not extract companion logs")
	}

	// Import only the hives; companions must be extracted beside them and replayed.
	f := importAD1CompanionFixture(t)
	for _, lp := range []string{
		cfgDir + "SYSTEM.LOG1",
		cfgDir + "SYSTEM.LOG2",
		cfgDir + "SOFTWARE.log1",
		cfgDir + "SECURITY.LOG1",
		cfgDir + "DEFAULT.LOG1",
		"Users/alice/NTUSER.DAT.LOG1",
	} {
		want := f.hashes[lp]
		if got := fileSHA256(t, f.abs(lp)); got != want {
			t.Errorf("%s: extracted sha256 %s, want %s", lp, got, want)
		}
		if f.files[lp].SHA256 != want {
			t.Errorf("%s: recorded sha256 %q, want %q", lp, f.files[lp].SHA256, want)
		}
		if f.files[lp].ImportStatus != model.SourceFileUnsupported || f.files[lp].EventCount != 0 {
			t.Errorf("%s: companion must remain unsupported with 0 events, got %+v", lp, f.files[lp])
		}
	}

	// Values present ONLY in .LOG1/.LOG2 must appear in the imported events.
	sys := f.eventsOf(t, cfgDir+"SYSTEM")
	if !hasValue(sys, `C:\Users\Public\mid.exe`) || !hasValue(sys, `C:\Users\Public\final.exe`) {
		t.Fatalf("SYSTEM: chained LOG1 -> LOG2 changes missing from imported events")
	}
	sw := f.eventsOf(t, cfgDir+"SOFTWARE")
	if !hasValue(sw, `C:\Users\Public\mid.exe`) || !hasValue(sw, `C:\Users\Public\final.exe`) {
		t.Fatalf("SOFTWARE: lowercase SOFTWARE.log1 changes missing from imported events")
	}
	nu := f.eventsOf(t, "Users/alice/NTUSER.DAT")
	if !hasValue(nu, `C:\Users\Public\final.exe`) {
		t.Fatalf("NTUSER.DAT: NTUSER.DAT.LOG1 changes missing from imported events")
	}

	// Per-hive replay status is recorded accurately.
	sysHR := f.replay(t, cfgDir+"SYSTEM")
	if sysHR.State != string(regf.RecoveryReplayed) {
		t.Errorf("SYSTEM replay state = %q, want replayed (%s)", sysHR.State, sysHR.Reason)
	}
	if strings.Join(sysHR.LogsApplied, ",") != "SYSTEM.LOG1,SYSTEM.LOG2" {
		t.Errorf("SYSTEM logs_applied = %v, want [SYSTEM.LOG1 SYSTEM.LOG2]", sysHR.LogsApplied)
	}
	if len(sysHR.Companions) != 2 {
		t.Errorf("SYSTEM companions = %+v, want 2", sysHR.Companions)
	}

	swHR := f.replay(t, cfgDir+"SOFTWARE")
	if swHR.State != string(regf.RecoveryReplayed) || strings.Join(swHR.LogsApplied, ",") != "SOFTWARE.log1" {
		t.Errorf("SOFTWARE replay = %+v, want replayed with SOFTWARE.log1", swHR)
	}

	secHR := f.replay(t, cfgDir+"SECURITY")
	if secHR.State != string(regf.RecoveryClean) {
		t.Errorf("SECURITY replay state = %q, want clean", secHR.State)
	}
	if f.files[cfgDir+"SECURITY"].ParseCoverage.Incomplete() {
		t.Error("clean SECURITY hive with unused companion must not be marked incomplete")
	}

	// Negative control: parsing the primary SOFTWARE hive alone yields no log-only values.
	alone := filepath.Join(t.TempDir(), "SOFTWARE")
	rawSW, err := os.ReadFile(f.abs(cfgDir + "SOFTWARE"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alone, rawSW, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := parser.New().ParseWithContext(alone, parsers.ParseContext{EvidencePath: "SOFTWARE"})
	if err != nil {
		t.Fatal(err)
	}
	if hasValue(res.Events, `C:\Users\Public\final.exe`) || hasValue(res.Events, `C:\Users\Public\mid.exe`) {
		t.Fatal("negative control failed: log-only value appeared without companion log")
	}
}

func TestAD1_CompanionNeverPullsFromOtherDirectories(t *testing.T) {
	f := importAD1CompanionFixture(t)
	for _, p := range []string{
		cfgDir + "RegBack/SOFTWARE.log1",
		cfgDir + "RegBack/SOFTWARE.LOG1",
		"Users/bob/NTUSER.DAT.LOG1",
		"Users/carol/NTUSER.DAT.LOG1",
	} {
		if _, err := os.Stat(f.abs(p)); err == nil {
			t.Errorf("%s should not have been extracted", p)
		}
	}
	stray := f.files["Users/carol/NTUSER.DAT.LOG1"]
	if stray.ParseCoverage != nil && stray.ParseCoverage.CompanionOf != "" {
		t.Errorf("stray log labeled companion_of %q", stray.ParseCoverage.CompanionOf)
	}
	if stray.SHA256 != "" {
		t.Errorf("stray log recorded sha256 %q despite not being extracted", stray.SHA256)
	}
	for _, hive := range []string{cfgDir + "RegBack/SOFTWARE", "Users/bob/NTUSER.DAT"} {
		hr := f.replay(t, hive)
		if hr.State != string(regf.RecoveryNoLogs) || len(hr.Companions) != 0 {
			t.Errorf("%s: got %+v, want no_logs with no companions", hive, hr)
		}
		if !strings.Contains(hr.Reason, "AD1 image") {
			t.Errorf("%s: reason does not mention AD1 image: %q", hive, hr.Reason)
		}
	}
}

func TestAD1_CompanionLimitsEnforced(t *testing.T) {
	t.Run("per-log limit", func(t *testing.T) {
		old := maxCompanionLogBytes
		maxCompanionLogBytes = 1024
		t.Cleanup(func() { maxCompanionLogBytes = old })

		f := importAD1CompanionFixture(t)
		if _, err := os.Stat(f.abs(cfgDir + "DEFAULT.LOG1")); err == nil {
			t.Error("oversize DEFAULT.LOG1 was extracted")
		}
		hr := f.replay(t, cfgDir+"DEFAULT")
		if hr.State != string(regf.RecoveryNoLogs) {
			t.Errorf("DEFAULT state = %q, want no_logs", hr.State)
		}
		if len(hr.Companions) != 1 || hr.Companions[0].Status != model.CompanionOversize {
			t.Fatalf("DEFAULT companions = %+v, want one oversize companion", hr.Companions)
		}
		sf := f.files[cfgDir+"DEFAULT"]
		if sf.ImportStatus != model.SourceFileImported {
			t.Errorf("DEFAULT import status = %q, want imported", sf.ImportStatus)
		}
		if sf.ParseCoverage == nil || !sf.ParseCoverage.Incomplete() {
			t.Errorf("DEFAULT coverage should be incomplete: %+v", sf.ParseCoverage)
		}
		if !strings.Contains(strings.Join(sf.ParseCoverage.Notes, " "), "DEFAULT.LOG1") {
			t.Errorf("DEFAULT notes should name DEFAULT.LOG1: %v", sf.ParseCoverage.Notes)
		}
	})

	t.Run("per-import total limit", func(t *testing.T) {
		oldTotal := maxCompanionTotalBytes
		maxCompanionTotalBytes = 1024
		t.Cleanup(func() { maxCompanionTotalBytes = oldTotal })

		f := importAD1CompanionFixture(t)
		if _, err := os.Stat(f.abs(cfgDir + "SYSTEM.LOG1")); err == nil {
			t.Error("companion exceeding per-import total limit was extracted")
		}
		hr := f.replay(t, cfgDir+"SYSTEM")
		if hr.State != string(regf.RecoveryNoLogs) {
			t.Errorf("SYSTEM state = %q, want no_logs", hr.State)
		}
		if len(hr.Companions) == 0 || hr.Companions[0].Status != model.CompanionOversize {
			t.Fatalf("SYSTEM companions = %+v, want oversize", hr.Companions)
		}
		if !strings.Contains(hr.Companions[0].Detail, "per-import limit") {
			t.Errorf("detail = %q, want per-import limit explanation", hr.Companions[0].Detail)
		}
	})
}

func TestAD1_CompanionMaterializeForReadReplaysLogs(t *testing.T) {
	f := buildAD1CompanionFixture(t)
	sys := f.files[cfgDir+"SYSTEM"]
	p, ok := f.svc.materializeForRead(f.c.ID, f.col.ID, f.col, sys)
	if !ok {
		t.Fatal("SYSTEM could not be materialized from AD1")
	}
	if _, err := os.Stat(f.abs(cfgDir + "SYSTEM.LOG2")); err != nil {
		t.Fatalf("materializeForRead did not extract SYSTEM.LOG2: %v", err)
	}
	h, err := regf.OpenReplayed(p, regf.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.Recovery().State != regf.RecoveryReplayed {
		t.Errorf("replayed state = %s, want replayed", h.Recovery().State)
	}
}
