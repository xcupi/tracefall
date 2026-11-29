package registry_test

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	parser "tracefall/internal/parsers/registry"
	"tracefall/internal/regf/regfgen"
)

// BAM/DAM tests. All fixtures are synthetic and every SID/path here is
// fictional; no case evidence is copied into the repository.

const (
	testBAMSID  = `S-1-5-21-1111111111-2222222222-3333333333-22472`
	testBAMPath = `\Device\HarddiskVolume9\Tools\mstsc.exe`
)

var testBAMTime = time.Date(2026, 10, 25, 19, 23, 1, 0, time.UTC)

// filetimeOf encodes t as a Windows FILETIME (100 ns ticks since 1601).
func filetimeOf(t time.Time) uint64 {
	return uint64(t.Unix()+11644473600)*10000000 + uint64(t.Nanosecond()/100)
}

// bamValue builds one validated 24-byte BAM record:
// FILETIME(8) | zero(8) | flag(4) | 2(4).
func bamValue(when time.Time, appFlag uint32) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint64(b[0:8], filetimeOf(when))
	binary.LittleEndian.PutUint32(b[16:20], appFlag)
	binary.LittleEndian.PutUint32(b[20:24], 2)
	return b
}

// bamSystemHive builds a minimal SYSTEM hive with Select\Current and one
// modern BAM UserSettings tree under ControlSet001.
func bamSystemHive(t *testing.T, values ...regfgen.Value) []byte {
	t.Helper()
	sidKey := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(values...)
	settings := regfgen.NewKey("UserSettings", sidKey)
	state := regfgen.NewKey("State", settings)
	bam := regfgen.NewKey("bam", state)
	services := regfgen.NewKey("Services", bam)
	cs := regfgen.NewKey("ControlSet001", services)
	selectKey := regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1))
	root := regfgen.NewKey("SYSTEM", cs, selectKey).WithLastWrite(testBAMTime)
	return regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)
}

func bamEventsOfType(events []model.Event, eventType string) []model.Event {
	var out []model.Event
	for _, e := range events {
		if e.EventType == eventType {
			out = append(out, e)
		}
	}
	return out
}

// TestBAM_ModernUserSettingsEmitsRecordedPathAndTime is the first
// vertical slice: one modern bam\State\UserSettings record becomes one
// evidence event carrying the path as recorded, the SID as a SID, and
// the FILETIME from the value -- not the key's last-write time.
func TestBAM_ModernUserSettingsEmitsRecordedPathAndTime(t *testing.T) {
	hive := bamSystemHive(t,
		regfgen.DWordValue("Version", 1),
		regfgen.DWordValue("SequenceNumber", 6),
		regfgen.BinaryValue(testBAMPath, bamValue(testBAMTime, 0)),
	)
	events := parseHive(t, writeHive(t, "SYSTEM", hive))

	bam := bamEventsOfType(events, "bam_activity")
	if len(bam) != 1 {
		t.Fatalf("bam_activity events = %d, want 1 (all events: %d)", len(bam), len(events))
	}
	got := bam[0]
	if !got.Timestamp.Equal(testBAMTime) {
		t.Errorf("Timestamp = %v, want the FILETIME %v", got.Timestamp, testBAMTime)
	}
	if got.FilePath != testBAMPath {
		t.Errorf("FilePath = %q, want the value name exactly as recorded %q", got.FilePath, testBAMPath)
	}
	if got.Extra["bam_sid"] != testBAMSID {
		t.Errorf("bam_sid = %q, want %q", got.Extra["bam_sid"], testBAMSID)
	}
	wantKey := `HKLM\SYSTEM\ControlSet001\Services\bam\State\UserSettings\` + testBAMSID
	if got.Extra["registry_key"] != wantKey {
		t.Errorf("registry_key = %q, want %q", got.Extra["registry_key"], wantKey)
	}
	if got.Extra["registry_value_name"] != testBAMPath {
		t.Errorf("registry_value_name = %q", got.Extra["registry_value_name"])
	}
	if got.ArtifactType != model.ArtifactRegistryHive {
		t.Errorf("ArtifactType = %q, want %q", got.ArtifactType, model.ArtifactRegistryHive)
	}
	if got.Parser != parser.New().Name() {
		t.Errorf("Parser = %q", got.Parser)
	}
	// The evidence records a path and a time. It does not record a
	// process identity or a command line, so none may be invented.
	if got.ProcessName != "" || got.ProcessPath != "" || got.CommandLine != "" || got.PID != 0 || got.PPID != 0 {
		t.Errorf("process fields must stay empty: name=%q path=%q cmd=%q pid=%d ppid=%d",
			got.ProcessName, got.ProcessPath, got.CommandLine, got.PID, got.PPID)
	}
	if got.User != "" {
		t.Errorf("User = %q; a SID must not be resolved to a username", got.User)
	}
}

// parseBAMResult returns the full ParseResult so a test can inspect
// coverage as well as events.
func parseBAMResult(t *testing.T, hive []byte) ([]model.Event, *model.ParseCoverage) {
	t.Helper()
	path := writeHive(t, "SYSTEM", hive)
	res, err := parser.New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "Windows/System32/config/SYSTEM"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Raw) != len(res.Events) {
		t.Fatalf("raw records = %d, events = %d", len(res.Raw), len(res.Events))
	}
	return res.Events, res.Coverage
}

// TestBAM_RejectsNonSIDKeysAndUnsupportedValueNames pins the structural
// gates that keep an arbitrary value under UserSettings from becoming an
// execution record: only SID-shaped child keys and bounded value names
// are admitted, and every rejection is counted in coverage rather than
// silently dropped.
func TestBAM_RejectsNonSIDKeysAndUnsupportedValueNames(t *testing.T) {
	good := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue(`\Device\HarddiskVolume9\Tools\good.exe`, bamValue(testBAMTime, 0)),
	)
	notSID := regfgen.NewKey("NotASID").WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue(`\Device\HarddiskVolume9\Tools\notsid.exe`, bamValue(testBAMTime, 0)),
	)
	oversize := strings.Repeat("A", 5000)
	oversizedName := regfgen.NewKey(`S-1-5-21-1111111111-2222222222-3333333333-99999`).WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue(oversize, bamValue(testBAMTime, 0)),
		regfgen.BinaryValue(`\Device\HarddiskVolume9\Tools\short.exe`, bamValue(testBAMTime, 0)[:8]),
	)
	settings := regfgen.NewKey("UserSettings", good, notSID, oversizedName)
	state := regfgen.NewKey("State", settings)
	services := regfgen.NewKey("Services", regfgen.NewKey("bam", state))
	cs := regfgen.NewKey("ControlSet001", services)
	selectKey := regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1))
	root := regfgen.NewKey("SYSTEM", cs, selectKey).WithLastWrite(testBAMTime)
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)

	events, coverage := parseBAMResult(t, hive)
	bam := bamEventsOfType(events, "bam_activity")
	if len(bam) != 1 || bam[0].FilePath != `\Device\HarddiskVolume9\Tools\good.exe` {
		t.Fatalf("bam_activity events = %d (%+v), want only the valid SID/name record", len(bam), bam)
	}
	if coverage == nil {
		t.Fatal("coverage is nil; rejected values must be accounted for")
	}
	notes := strings.Join(coverage.Notes, " ")
	if !strings.Contains(notes, "bam:") || !strings.Contains(notes, "skipped") {
		t.Errorf("coverage notes = %q, want an explicit bam skip note", notes)
	}
}

// bamSetTree builds one control set holding a modern BAM record for
// bamPath under testBAMSID at the given time.
func bamSetTree(name, path string, when time.Time) *regfgen.Key {
	sidKey := regfgen.NewKey(testBAMSID).WithLastWrite(when).WithValues(
		regfgen.BinaryValue(path, bamValue(when, 0)),
	)
	settings := regfgen.NewKey("UserSettings", sidKey)
	state := regfgen.NewKey("State", settings)
	bam := regfgen.NewKey("bam", state)
	return regfgen.NewKey(name, regfgen.NewKey("Services", bam))
}

// TestBAM_InvalidSelectQualifiesUnresolvedControlSets: without a usable
// Select\Current, records from more than one control set may be real,
// but none may be presented as the active set. They are emitted with an
// explicit unresolved status and their control set in the identity.
func TestBAM_InvalidSelectQualifiesUnresolvedControlSets(t *testing.T) {
	first := time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	second := time.Date(2026, 10, 22, 9, 0, 0, 0, time.UTC)
	root := regfgen.NewKey("SYSTEM",
		bamSetTree("ControlSet001", `\Device\HarddiskVolume9\Tools\one.exe`, first),
		bamSetTree("ControlSet002", `\Device\HarddiskVolume9\Tools\two.exe`, second),
	).WithLastWrite(second)
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)

	events, coverage := parseBAMResult(t, hive)
	bam := bamEventsOfType(events, "bam_activity")
	if len(bam) != 2 {
		t.Fatalf("bam_activity events = %d, want 2 (one per control set)", len(bam))
	}
	sets := map[string]string{}
	for _, e := range bam {
		if e.Extra["bam_control_set_status"] != "unresolved" {
			t.Errorf("bam_control_set_status = %q, want unresolved", e.Extra["bam_control_set_status"])
		}
		if !strings.Contains(e.Extra["bam_control_set_basis"], "Select") {
			t.Errorf("bam_control_set_basis = %q, want the Select reason", e.Extra["bam_control_set_basis"])
		}
		if e.Extra["control_set_status"] != "unknown" {
			t.Errorf("generic control_set_status = %q, want unknown", e.Extra["control_set_status"])
		}
		if !strings.Contains(e.RegistryPath, e.Extra["bam_control_set"]) {
			t.Errorf("RegistryPath %q does not identify the control set %q", e.RegistryPath, e.Extra["bam_control_set"])
		}
		if _, dup := sets[e.RegistryPath]; dup {
			t.Errorf("duplicate RegistryPath %q", e.RegistryPath)
		}
		sets[e.RegistryPath] = e.SourceReference
	}
	if len(sets) != 2 {
		t.Errorf("distinct control-set identities = %d, want 2", len(sets))
	}
	if coverage == nil || !strings.Contains(strings.Join(coverage.Notes, " "), "unresolved") {
		t.Errorf("coverage must state that the control set is unresolved: %+v", coverage)
	}
}

// TestBAM_ValidSelectReadsOnlyCurrentControlSet pins the other half: a
// valid Select\Current is authoritative, so the stale set contributes
// nothing and the active set is named.
func TestBAM_ValidSelectReadsOnlyCurrentControlSet(t *testing.T) {
	first := time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	second := time.Date(2026, 10, 22, 9, 0, 0, 0, time.UTC)
	root := regfgen.NewKey("SYSTEM",
		bamSetTree("ControlSet001", `\Device\HarddiskVolume9\Tools\stale.exe`, first),
		bamSetTree("ControlSet002", `\Device\HarddiskVolume9\Tools\active.exe`, second),
		regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 2)),
	).WithLastWrite(second)
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)

	events, _ := parseBAMResult(t, hive)
	bam := bamEventsOfType(events, "bam_activity")
	if len(bam) != 1 {
		t.Fatalf("bam_activity events = %d, want only the current set's one record", len(bam))
	}
	if bam[0].FilePath != `\Device\HarddiskVolume9\Tools\active.exe` {
		t.Errorf("FilePath = %q, want the ControlSet002 record", bam[0].FilePath)
	}
	if bam[0].Extra["bam_control_set"] != "ControlSet002" || bam[0].Extra["bam_control_set_status"] != "selected" {
		t.Errorf("control set provenance = %q/%q, want ControlSet002/selected",
			bam[0].Extra["bam_control_set"], bam[0].Extra["bam_control_set_status"])
	}
}

// TestBAM_LegacyLayoutAndDAMService covers the two remaining key forms:
// the pre-1809 bam\UserSettings layout and the DAM service, which shares
// the validated value layout. Each event must name the layout/service it
// came from so the three forms cannot be confused.
func TestBAM_LegacyLayoutAndDAMService(t *testing.T) {
	legacySID := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue(`\Device\HarddiskVolume9\Tools\legacy.exe`, bamValue(testBAMTime, 0)),
	)
	damSID := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue(`\Device\HarddiskVolume9\Tools\dam.exe`, bamValue(testBAMTime, 1)),
	)
	services := regfgen.NewKey("Services",
		regfgen.NewKey("bam", regfgen.NewKey("UserSettings", legacySID)),
		regfgen.NewKey("dam", regfgen.NewKey("State", regfgen.NewKey("UserSettings", damSID))),
	)
	cs := regfgen.NewKey("ControlSet001", services)
	selectKey := regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1))
	root := regfgen.NewKey("SYSTEM", cs, selectKey).WithLastWrite(testBAMTime)
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)

	events, _ := parseBAMResult(t, hive)
	bam := bamEventsOfType(events, "bam_activity")
	dam := bamEventsOfType(events, "dam_activity")
	if len(bam) != 1 || bam[0].FilePath != `\Device\HarddiskVolume9\Tools\legacy.exe` {
		t.Fatalf("bam events = %+v, want one legacy-layout record", bam)
	}
	if bam[0].Extra["bam_layout"] != `UserSettings` {
		t.Errorf("bam_layout = %q, want UserSettings", bam[0].Extra["bam_layout"])
	}
	if len(dam) != 1 || dam[0].FilePath != `\Device\HarddiskVolume9\Tools\dam.exe` {
		t.Fatalf("dam events = %+v, want one DAM record", dam)
	}
	if dam[0].Extra["bam_service"] != "dam" || dam[0].Extra["bam_layout"] != `State\UserSettings` {
		t.Errorf("DAM provenance = %q/%q", dam[0].Extra["bam_service"], dam[0].Extra["bam_layout"])
	}
	if dam[0].Extra["registry_subtype"] != "dam_activity" {
		t.Errorf("registry_subtype = %q, want dam_activity", dam[0].Extra["registry_subtype"])
	}
	if dam[0].EventType != "dam_activity" {
		t.Errorf("EventType = %q, want dam_activity", dam[0].EventType)
	}
}

// TestBAM_ReservedMetadataNamesAreNotPrograms: Version and SequenceNumber
// are bookkeeping. They are REG_DWORD in real hives, but the name alone
// must not let a 24-byte binary value masquerade as an executable record.
func TestBAM_ReservedMetadataNamesAreNotPrograms(t *testing.T) {
	good := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue("Version", bamValue(testBAMTime, 0)),
		regfgen.BinaryValue("SequenceNumber", bamValue(testBAMTime, 0)),
		regfgen.BinaryValue(`\Device\HarddiskVolume9\Tools\real.exe`, bamValue(testBAMTime, 0)),
	)
	services := regfgen.NewKey("Services", regfgen.NewKey("bam",
		regfgen.NewKey("State", regfgen.NewKey("UserSettings", good))))
	cs := regfgen.NewKey("ControlSet001", services)
	selectKey := regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1))
	root := regfgen.NewKey("SYSTEM", cs, selectKey).WithLastWrite(testBAMTime)
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)

	events, _ := parseBAMResult(t, hive)
	bam := bamEventsOfType(events, "bam_activity")
	if len(bam) != 1 || bam[0].FilePath != `\Device\HarddiskVolume9\Tools\real.exe` {
		t.Fatalf("bam_activity events = %+v, want only the real path", bam)
	}
}

// TestBAM_LookalikeHivesAndUnknownRootsAreNotRead: the exact SYSTEM key
// structure is the gate. A user hive carrying a lookalike tree, a SYSTEM
// hive with the tree under the wrong root, and a SYSTEM hive with no
// control-set metadata must all contribute nothing.
func TestBAM_LookalikeHivesAndUnknownRootsAreNotRead(t *testing.T) {
	record := bamValue(testBAMTime, 0)
	sidKey := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue(testBAMPath, record),
	)
	mkTree := func() *regfgen.Key {
		return regfgen.NewKey("UserSettings", sidKey)
	}
	cases := []struct {
		name string
		hive []byte
	}{
		{
			name: "NTUSER.DAT with SYSTEM-shaped lookalike",
			hive: regfgen.Build("NTUSER.DAT", regfgen.NewKey("ROOT",
				regfgen.NewKey("ControlSet001", regfgen.NewKey("Services", regfgen.NewKey("bam",
					regfgen.NewKey("State", mkTree())))))),
		},
		{
			name: "SYSTEM with bam under Software",
			hive: regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, regfgen.NewKey("ROOT",
				regfgen.NewKey("Software", regfgen.NewKey("Services", regfgen.NewKey("bam",
					regfgen.NewKey("State", mkTree())))))),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events, _ := parseBAMResult(t, tc.hive)
			if got := bamEventsOfType(events, "bam_activity"); len(got) != 0 {
				t.Errorf("bam_activity events = %d, want 0 for a non-SYSTEM-structure hive", len(got))
			}
		})
	}
}

// TestBAM_MalformedRecordsAreRejected: each 24-byte blob differs from the
// validated layout in exactly one way, and none may be decoded.
func TestBAM_MalformedRecordsAreRejected(t *testing.T) {
	mk := func(mutate func([]byte)) []byte {
		b := bamValue(testBAMTime, 0)
		mutate(b)
		return b
	}
	sidKey := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(
		regfgen.BinaryValue(`\Tools\nonzero-pad.exe`, mk(func(b []byte) { b[8] = 1 })),
		regfgen.BinaryValue(`\Tools\bad-flag.exe`, mk(func(b []byte) { binary.LittleEndian.PutUint32(b[16:20], 3) })),
		regfgen.BinaryValue(`\Tools\bad-tail.exe`, mk(func(b []byte) { binary.LittleEndian.PutUint32(b[20:24], 3) })),
		regfgen.BinaryValue(`\Tools\zero-time.exe`, mk(func(b []byte) { binary.LittleEndian.PutUint64(b[0:8], 0) })),
		regfgen.BinaryValue(`\Tools\wild-time.exe`, mk(func(b []byte) { binary.LittleEndian.PutUint64(b[0:8], ^uint64(0)) })),
		regfgen.BinaryValue(`\Tools\oversize.exe`, make([]byte, 4096)),
		regfgen.BinaryValue(`\Tools\real.exe`, bamValue(testBAMTime, 0)),
	)
	services := regfgen.NewKey("Services", regfgen.NewKey("bam",
		regfgen.NewKey("State", regfgen.NewKey("UserSettings", sidKey))))
	cs := regfgen.NewKey("ControlSet001", services)
	selectKey := regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1))
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`,
		regfgen.NewKey("SYSTEM", cs, selectKey).WithLastWrite(testBAMTime))

	events, coverage := parseBAMResult(t, hive)
	bam := bamEventsOfType(events, "bam_activity")
	if len(bam) != 1 || bam[0].FilePath != `\Tools\real.exe` {
		t.Fatalf("bam_activity events = %+v, want only the valid record", bam)
	}
	if coverage == nil || !strings.Contains(strings.Join(coverage.Notes, " "), "not matching") {
		t.Errorf("coverage = %+v, want malformed values counted", coverage)
	}
}

// TestBAM_BoundedOutputIsExplicit: beyond the SID cap parsing stops, but
// coverage says so; the source is never silently truncated.
func TestBAM_BoundedOutputIsExplicit(t *testing.T) {
	var sids []*regfgen.Key
	for i := 0; i < 260; i++ {
		sid := fmt.Sprintf("S-1-5-21-1111111111-2222222222-3333333333-%d", 1000+i)
		sids = append(sids, regfgen.NewKey(sid).WithLastWrite(testBAMTime).WithValues(
			regfgen.BinaryValue(fmt.Sprintf(`\Tools\app%d.exe`, i), bamValue(testBAMTime, 0)),
		))
	}
	services := regfgen.NewKey("Services", regfgen.NewKey("bam",
		regfgen.NewKey("State", regfgen.NewKey("UserSettings", sids...))))
	cs := regfgen.NewKey("ControlSet001", services)
	selectKey := regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1))
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`,
		regfgen.NewKey("SYSTEM", cs, selectKey).WithLastWrite(testBAMTime))

	events, coverage := parseBAMResult(t, hive)
	bam := bamEventsOfType(events, "bam_activity")
	if len(bam) == 0 || len(bam) >= 260 {
		t.Fatalf("bam_activity events = %d, want a bounded non-zero count below 260", len(bam))
	}
	if coverage == nil || !coverage.LimitReached {
		t.Errorf("coverage.LimitReached = false, want the bounded stop disclosed: %+v", coverage)
	}
	if coverage != nil && !strings.Contains(strings.Join(coverage.Notes, " "), "bounded limit") {
		t.Errorf("notes = %v, want the bounded limit stated", coverage.Notes)
	}
}

// TestBAM_EmptyTreeIsNotEvidenceOfNoExecution: the tree can exist with
// only bookkeeping, or not exist at all. Neither is evidence that no
// program ran, and only the present-but-empty case needs a note; a hive
// with no BAM structure at all must keep its pre-existing output.
func TestBAM_EmptyTreeIsNotEvidenceOfNoExecution(t *testing.T) {
	sidKey := regfgen.NewKey(testBAMSID).WithLastWrite(testBAMTime).WithValues(
		regfgen.DWordValue("Version", 1),
		regfgen.DWordValue("SequenceNumber", 9),
	)
	services := regfgen.NewKey("Services", regfgen.NewKey("bam",
		regfgen.NewKey("State", regfgen.NewKey("UserSettings", sidKey))))
	cs := regfgen.NewKey("ControlSet001", services)
	selectKey := regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1))
	withTree := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`,
		regfgen.NewKey("SYSTEM", cs, selectKey).WithLastWrite(testBAMTime))

	events, coverage := parseBAMResult(t, withTree)
	if got := bamEventsOfType(events, "bam_activity"); len(got) != 0 {
		t.Fatalf("bam_activity events = %d, want 0", len(got))
	}
	if coverage == nil || !strings.Contains(strings.Join(coverage.Notes, " "), "not evidence") {
		t.Errorf("coverage = %+v, want an explicit absence caveat", coverage)
	}

	noTree := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`,
		regfgen.NewKey("SYSTEM",
			regfgen.NewKey("ControlSet001"),
			regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1)),
		).WithLastWrite(testBAMTime))
	_, coverage = parseBAMResult(t, noTree)
	if coverage != nil && len(coverage.Notes) != 0 {
		t.Errorf("a hive with no BAM tree gained notes: %v", coverage.Notes)
	}
}
