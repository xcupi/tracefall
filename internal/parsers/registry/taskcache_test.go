package registry_test

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	parser "tracefall/internal/parsers/registry"
	"tracefall/internal/regf/regfgen"
)

func toFiletime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	const epochDiff = int64(11644473600)
	return uint64((t.UTC().Unix()+epochDiff)*10000000 + int64(t.UTC().Nanosecond()/100))
}

func buildDynamicInfo28(magic uint32, created, lastRun time.Time, state, errCode uint32) []byte {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint32(b[0:4], magic)
	binary.LittleEndian.PutUint64(b[4:12], toFiletime(created))
	binary.LittleEndian.PutUint64(b[12:20], toFiletime(lastRun))
	binary.LittleEndian.PutUint32(b[20:24], state)
	binary.LittleEndian.PutUint32(b[24:28], errCode)
	return b
}

func buildDynamicInfo36(magic uint32, created, lastRun time.Time, state, errCode uint32, lastSuccess time.Time) []byte {
	b := make([]byte, 36)
	copy(b[:28], buildDynamicInfo28(magic, created, lastRun, state, errCode))
	binary.LittleEndian.PutUint64(b[28:36], toFiletime(lastSuccess))
	return b
}

func appendBSTR(dst []byte, s string) []byte {
	if s == "" {
		return binary.LittleEndian.AppendUint32(dst, 0)
	}
	units := utf16.Encode([]rune(s))
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(units)*2))
	for _, u := range units {
		dst = binary.LittleEndian.AppendUint16(dst, u)
	}
	return dst
}

func buildExecActionBlob(version uint16, context, id, execPath, args, workDir string, flags uint16) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint16(b, version)
	b = appendBSTR(b, context)
	b = binary.LittleEndian.AppendUint16(b, 0x6666)
	b = appendBSTR(b, id)
	b = appendBSTR(b, execPath)
	b = appendBSTR(b, args)
	b = appendBSTR(b, workDir)
	if version >= 3 {
		b = binary.LittleEndian.AppendUint16(b, flags)
	}
	return b
}

func buildSoftwareTaskCacheHive(treeSubkeys []*regfgen.Key, taskSubkeys []*regfgen.Key) []byte {
	var tcChildren []*regfgen.Key
	if treeSubkeys != nil {
		tcChildren = append(tcChildren, regfgen.NewKey("Tree", treeSubkeys...))
	}
	if taskSubkeys != nil {
		tcChildren = append(tcChildren, regfgen.NewKey("Tasks", taskSubkeys...))
	}
	root := regfgen.NewKey("SOFTWARE",
		regfgen.NewKey("Microsoft",
			regfgen.NewKey("Windows NT",
				regfgen.NewKey("CurrentVersion",
					regfgen.NewKey("Schedule",
						regfgen.NewKey("TaskCache", tcChildren...),
					),
				),
			),
		),
	)
	return regfgen.Build(`\??\C:\Windows\System32\config\SOFTWARE`, root)
}

func taskCacheEvents(events []model.Event) []model.Event {
	var out []model.Event
	for _, e := range events {
		if e.ArtifactType == model.ArtifactTaskCache {
			out = append(out, e)
		}
	}
	return out
}

func TestTaskCache_EventArtifactTypeDeclared(t *testing.T) {
	found := false
	for _, at := range parser.New().EventArtifactTypes() {
		if at == model.ArtifactTaskCache {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Parser.EventArtifactTypes() does not include %q", model.ArtifactTaskCache)
	}
}

func TestTaskCache_TreeAndTasks_36ByteDynamicInfoAndActionsV3(t *testing.T) {
	created := time.Date(2026, 1, 10, 6, 0, 0, 0, time.UTC)
	lastRun := time.Date(2026, 2, 15, 14, 30, 0, 0, time.UTC)
	lastSuccess := time.Date(2026, 2, 15, 14, 30, 5, 0, time.UTC)
	keyWrite := time.Date(2026, 2, 15, 14, 30, 10, 0, time.UTC)

	const guid = "{11111111-2222-3333-4444-555555555555}"
	dyn := buildDynamicInfo36(0x00000003, created, lastRun, 3, 0, lastSuccess)
	act := buildExecActionBlob(
		3,
		"Author",
		"exec-1",
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`-NoProfile -File C:\Tools\maintenance.ps1`,
		`C:\Tools`,
		0,
	)

	tree := []*regfgen.Key{
		regfgen.NewKey("Custom",
			regfgen.NewKey("MaintenanceTask").WithLastWrite(keyWrite).WithValues(
				regfgen.StringValue("Id", guid),
				regfgen.DWordValue("Index", 3),
				regfgen.BinaryValue("SD", []byte{0x01, 0x00, 0x04, 0x80}),
			),
		),
	}
	tasks := []*regfgen.Key{
		regfgen.NewKey(guid).WithLastWrite(keyWrite).WithValues(
			regfgen.StringValue("Path", `\Custom\MaintenanceTask`),
			regfgen.StringValue("Author", `HOST-A\AdminUser`),
			regfgen.StringValue("URI", `\Custom\MaintenanceTask`),
			regfgen.StringValue("Source", "LocalAdmin"),
			regfgen.StringValue("Description", "Nightly host maintenance script"),
			regfgen.StringValue("Date", "2026-01-10T06:00:00Z"),
			regfgen.BinaryValue("Triggers", []byte{0x16, 0x00, 0x00, 0x00}),
			regfgen.BinaryValue("Actions", act),
			regfgen.BinaryValue("DynamicInfo", dyn),
		),
	}

	hive := buildSoftwareTaskCacheHive(tree, tasks)
	events := taskCacheEvents(parseHive(t, writeHive(t, "SOFTWARE", hive)))
	if len(events) != 1 {
		t.Fatalf("got %d task_cache events, want 1", len(events))
	}
	e := events[0]

	if e.EventType != model.EventTaskCacheEntry {
		t.Errorf("EventType = %q, want %q", e.EventType, model.EventTaskCacheEntry)
	}
	if !e.Timestamp.Equal(lastRun) {
		t.Errorf("Timestamp = %v, want LastRunTime %v", e.Timestamp, lastRun)
	}
	wantCmd := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -File C:\Tools\maintenance.ps1`
	if e.CommandLine != wantCmd {
		t.Errorf("CommandLine = %q, want %q", e.CommandLine, wantCmd)
	}
	if e.FilePath != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Errorf("FilePath = %q", e.FilePath)
	}
	if e.ProcessName != "" {
		t.Errorf("ProcessName = %q, want empty (TaskCache is not a process-creation record)", e.ProcessName)
	}

	checks := map[string]string{
		"task_path":               `\Custom\MaintenanceTask`,
		"task_guid":               guid,
		"author":                  `HOST-A\AdminUser`,
		"action_path":             `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"action_args":             `-NoProfile -File C:\Tools\maintenance.ps1`,
		"action_working_dir":      `C:\Tools`,
		"last_run_utc":            "2026-02-15T14:30:00Z",
		"last_successful_run_utc": "2026-02-15T14:30:05Z",
		"creation_time_utc":       "2026-01-10T06:00:00Z",
		"last_error_code":         "0x00000000",
		"task_state":              "3",
		"dynamic_info_format":     "36-byte",
		"actions_version":         "3",
		"actions_context":         "Author",
		"tree_index":              "3",
		"tree_sd_present":         "true",
		"tree_entry_present":      "true",
		"tasks_key_present":       "true",
		"triggers_present":        "true",
	}
	for k, want := range checks {
		if got := e.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
	if e.Extra["evidence_meaning"] == "" {
		t.Error("evidence_meaning must be populated")
	}
	if !strings.Contains(e.Extra["timestamp_meaning"], "LastRunTime") {
		t.Errorf("timestamp_meaning = %q, expected LastRunTime provenance", e.Extra["timestamp_meaning"])
	}
	if e.Extra["warnings"] != "" {
		t.Errorf("unexpected warnings: %q", e.Extra["warnings"])
	}
}

func TestTaskCache_DynamicInfo28ByteAndActionsV1AndComHandler(t *testing.T) {
	created := time.Date(2025, 11, 20, 8, 15, 0, 0, time.UTC)
	keyWrite := time.Date(2025, 11, 20, 8, 16, 0, 0, time.UTC)

	const guid = "{22222222-3333-4444-5555-666666666666}"
	// 28-byte DynamicInfo with zero LastRunTime (never run) and Win32 error code.
	dyn28 := buildDynamicInfo28(0x00000003, created, time.Time{}, 2, 0x80070002)

	// Actions v1 blob containing a ComHandler (0x7777) followed by an ExecAction (0x6666).
	var act []byte
	act = binary.LittleEndian.AppendUint16(act, 1) // version 1
	act = appendBSTR(act, "LocalSystem")
	// Action 1: ComHandler (0x7777)
	act = binary.LittleEndian.AppendUint16(act, 0x7777)
	act = appendBSTR(act, "com-1")
	act = append(act,
		0x11, 0x22, 0x33, 0x44, // Data1 LE -> 44332211
		0x55, 0x66, // Data2 LE -> 6655
		0x77, 0x88, // Data3 LE -> 8877
		0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
	)
	act = appendBSTR(act, "init-arg")
	// Action 2: ExecAction (0x6666) without v3 flags
	act = binary.LittleEndian.AppendUint16(act, 0x6666)
	act = appendBSTR(act, "exec-2")
	act = appendBSTR(act, `C:\Tools\audit.exe`)
	act = appendBSTR(act, `--mode check`)
	act = appendBSTR(act, ``)

	tree := []*regfgen.Key{
		regfgen.NewKey("Corp",
			regfgen.NewKey("Audit",
				regfgen.NewKey("DailyCheck").WithLastWrite(keyWrite).WithValues(
					regfgen.StringValue("Id", guid),
				),
			),
		),
	}
	tasks := []*regfgen.Key{
		regfgen.NewKey(guid).WithLastWrite(keyWrite).WithValues(
			regfgen.StringValue("Path", `\Corp\Audit\DailyCheck`),
			regfgen.StringValue("Author", `HOST-A\SvcAccount`),
			regfgen.BinaryValue("Actions", act),
			regfgen.BinaryValue("DynamicInfo", dyn28),
		),
	}

	events := taskCacheEvents(parseHive(t, writeHive(t, "SOFTWARE", buildSoftwareTaskCacheHive(tree, tasks))))
	if len(events) != 1 {
		t.Fatalf("got %d task_cache events, want 1", len(events))
	}
	e := events[0]

	if !e.Timestamp.Equal(created) {
		t.Errorf("Timestamp = %v, want CreationTime fallback %v", e.Timestamp, created)
	}
	if e.Extra["dynamic_info_format"] != "28-byte" {
		t.Errorf("dynamic_info_format = %q, want 28-byte", e.Extra["dynamic_info_format"])
	}
	if e.Extra["last_run_utc"] != "" {
		t.Errorf("last_run_utc = %q, want empty when LastRunTime is 0", e.Extra["last_run_utc"])
	}
	if e.Extra["last_successful_run_utc"] != "" {
		t.Errorf("last_successful_run_utc = %q, want empty for 28-byte DynamicInfo", e.Extra["last_successful_run_utc"])
	}
	if e.Extra["last_error_code"] != "0x80070002" {
		t.Errorf("last_error_code = %q, want 0x80070002", e.Extra["last_error_code"])
	}
	if e.CommandLine != `C:\Tools\audit.exe --mode check` {
		t.Errorf("CommandLine = %q", e.CommandLine)
	}
	if e.Extra["action_count"] != "2" {
		t.Errorf("action_count = %q, want 2", e.Extra["action_count"])
	}
	if e.Extra["com_handler_clsid"] != "{44332211-6655-8877-99AA-BBCCDDEEFF00}" {
		t.Errorf("com_handler_clsid = %q", e.Extra["com_handler_clsid"])
	}
	if !strings.Contains(e.Extra["timestamp_meaning"], "CreationTime") {
		t.Errorf("timestamp_meaning = %q, expected CreationTime provenance", e.Extra["timestamp_meaning"])
	}
}

func TestTaskCache_OrphanedTasksAndTreeOnlyEntries(t *testing.T) {
	writeTime := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	const orphanGUID = "{33333333-4444-5555-6666-777777777777}"
	const treeOnlyGUID = "{44444444-5555-6666-7777-888888888888}"

	act := buildExecActionBlob(2, "", "", `C:\Tools\hidden_task.exe`, `/silent`, "", 0)

	tree := []*regfgen.Key{
		regfgen.NewKey("Custom",
			regfgen.NewKey("MissingTaskKey").WithLastWrite(writeTime).WithValues(
				regfgen.StringValue("Id", treeOnlyGUID),
			),
		),
	}
	tasks := []*regfgen.Key{
		regfgen.NewKey(orphanGUID).WithLastWrite(writeTime).WithValues(
			regfgen.StringValue("Path", `\Custom\HiddenOrphan`),
			regfgen.StringValue("Author", `HOST-A\Operator`),
			regfgen.BinaryValue("Actions", act),
		),
	}

	events := taskCacheEvents(parseHive(t, writeHive(t, "SOFTWARE", buildSoftwareTaskCacheHive(tree, tasks))))
	if len(events) != 2 {
		t.Fatalf("got %d task_cache events, want 2", len(events))
	}

	byPath := map[string]model.Event{}
	for _, e := range events {
		byPath[e.Extra["task_path"]] = e
	}

	orphan, ok := byPath[`\Custom\HiddenOrphan`]
	if !ok {
		t.Fatalf("orphaned task missing; got %+v", byPath)
	}
	if orphan.Extra["tree_entry_present"] != "false" || orphan.Extra["tasks_key_present"] != "true" {
		t.Errorf("orphan presence flags wrong: %+v", orphan.Extra)
	}
	if orphan.CommandLine != `C:\Tools\hidden_task.exe /silent` {
		t.Errorf("orphan CommandLine = %q", orphan.CommandLine)
	}
	if !orphan.Timestamp.Equal(writeTime) {
		t.Errorf("orphan Timestamp = %v, want %v", orphan.Timestamp, writeTime)
	}

	treeOnly, ok := byPath[`\Custom\MissingTaskKey`]
	if !ok {
		t.Fatalf("tree-only entry missing; got %+v", byPath)
	}
	if treeOnly.Extra["tree_entry_present"] != "true" || treeOnly.Extra["tasks_key_present"] != "false" {
		t.Errorf("tree-only presence flags wrong: %+v", treeOnly.Extra)
	}
	if treeOnly.Extra["tree_sd_present"] != "false" {
		t.Errorf("tree_sd_present = %q, want false", treeOnly.Extra["tree_sd_present"])
	}
	if !treeOnly.Timestamp.Equal(writeTime) {
		t.Errorf("tree-only Timestamp = %v, want %v", treeOnly.Timestamp, writeTime)
	}
}

func TestTaskCache_CorruptAndTruncatedBlobsFailClosed(t *testing.T) {
	writeTime := time.Date(2026, 3, 5, 9, 0, 0, 0, time.UTC)

	// DynamicInfo with valid magic/length but implausible out-of-range FILETIMEs.
	badFiletimeDyn := make([]byte, 36)
	binary.LittleEndian.PutUint32(badFiletimeDyn[0:4], 0x00000003)
	binary.LittleEndian.PutUint64(badFiletimeDyn[4:12], 0x0000000000000001)  // pre-1970
	binary.LittleEndian.PutUint64(badFiletimeDyn[12:20], 0xFFFFFFFFFFFFFFFF) // overflow/max
	binary.LittleEndian.PutUint32(badFiletimeDyn[20:24], 1)
	binary.LittleEndian.PutUint32(badFiletimeDyn[24:28], 0)
	binary.LittleEndian.PutUint64(badFiletimeDyn[28:36], 0x7FFFFFFFFFFFFFFF) // year > 9999

	// Actions blob with huge BSTR length (0xFFFFFFFF) that must fail closed without OOM/panic.
	hugeBSTR := []byte{0x03, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x41, 0x00}
	// Actions blob with odd UTF-16LE length.
	oddBSTR := []byte{0x02, 0x00, 0x05, 0x00, 0x00, 0x00, 0x41, 0x00, 0x42, 0x00, 0x43}
	// Actions blob with truncated ExecAction after valid header + 0x6666 magic.
	truncExec := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x41, 0x00}
	// Actions blob with unknown magic 0x4444.
	unknownMagic := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x44, 0x00, 0x00}
	// Actions blob with unsupported version 99.
	badVersion := []byte{0x63, 0x00, 0x00, 0x00, 0x00, 0x00}
	// DynamicInfo with wrong magic.
	badMagicDyn := buildDynamicInfo28(0xDEADBEEF, writeTime, writeTime, 1, 0)

	cases := []struct {
		guid string
		path string
		vals []regfgen.Value
	}{
		{
			guid: "{A0000001-0000-0000-0000-000000000001}",
			path: `\Corrupt\TruncatedDynamic`,
			vals: []regfgen.Value{
				regfgen.StringValue("Path", `\Corrupt\TruncatedDynamic`),
				regfgen.BinaryValue("DynamicInfo", []byte{0x03, 0x00, 0x00, 0x00, 0x01}),
				regfgen.BinaryValue("Actions", []byte{0x03}),
			},
		},
		{
			guid: "{A0000002-0000-0000-0000-000000000002}",
			path: `\Corrupt\BadMagicAndHugeBSTR`,
			vals: []regfgen.Value{
				regfgen.StringValue("Path", `\Corrupt\BadMagicAndHugeBSTR`),
				regfgen.BinaryValue("DynamicInfo", badMagicDyn),
				regfgen.BinaryValue("Actions", hugeBSTR),
			},
		},
		{
			guid: "{A0000003-0000-0000-0000-000000000003}",
			path: `\Corrupt\BadFiletimesAndOddBSTR`,
			vals: []regfgen.Value{
				regfgen.StringValue("Path", `\Corrupt\BadFiletimesAndOddBSTR`),
				regfgen.BinaryValue("DynamicInfo", badFiletimeDyn),
				regfgen.BinaryValue("Actions", oddBSTR),
			},
		},
		{
			guid: "{A0000004-0000-0000-0000-000000000004}",
			path: `\Corrupt\TruncExecAndWrongDynType`,
			vals: []regfgen.Value{
				regfgen.StringValue("Path", `\Corrupt\TruncExecAndWrongDynType`),
				regfgen.StringValue("DynamicInfo", "not-binary"),
				regfgen.BinaryValue("Actions", truncExec),
			},
		},
		{
			guid: "{A0000005-0000-0000-0000-000000000005}",
			path: `\Corrupt\UnknownMagicAndBadVersion`,
			vals: []regfgen.Value{
				regfgen.StringValue("Path", `\Corrupt\UnknownMagicAndBadVersion`),
				regfgen.BinaryValue("Actions", unknownMagic),
			},
		},
		{
			guid: "{A0000006-0000-0000-0000-000000000006}",
			path: `\Corrupt\BadVersion`,
			vals: []regfgen.Value{
				regfgen.StringValue("Path", `\Corrupt\BadVersion`),
				regfgen.BinaryValue("Actions", badVersion),
			},
		},
	}

	var taskKeys []*regfgen.Key
	for _, tc := range cases {
		taskKeys = append(taskKeys, regfgen.NewKey(tc.guid).WithLastWrite(writeTime).WithValues(tc.vals...))
	}

	events := taskCacheEvents(parseHive(t, writeHive(t, "SOFTWARE", buildSoftwareTaskCacheHive(nil, taskKeys))))
	if len(events) != len(cases) {
		t.Fatalf("got %d events, want %d", len(events), len(cases))
	}

	for _, e := range events {
		if e.CommandLine != "" {
			t.Errorf("%s: corrupt Actions fabricated CommandLine %q", e.Extra["task_path"], e.CommandLine)
		}
		if e.Extra["last_run_utc"] != "" {
			t.Errorf("%s: corrupt DynamicInfo fabricated last_run_utc %q", e.Extra["task_path"], e.Extra["last_run_utc"])
		}
		if e.Extra["warnings"] == "" {
			t.Errorf("%s: expected warnings for corrupt binary blob", e.Extra["task_path"])
		}
		if !e.Timestamp.Equal(writeTime) {
			t.Errorf("%s: Timestamp = %v, want key LastWrite fallback %v", e.Extra["task_path"], e.Timestamp, writeTime)
		}
	}
}

func TestTaskCache_DeepTreeRespectsDepthBound(t *testing.T) {
	// Nested path within depth limit is extracted cleanly.
	leaf := regfgen.NewKey("DeepTask").WithLastWrite(lastWrite).WithValues(
		regfgen.StringValue("Id", "{55555555-6666-7777-8888-999999999999}"),
	)
	cur := leaf
	for i := 15; i >= 1; i-- {
		cur = regfgen.NewKey("Level", cur)
	}

	hivePath := writeHive(t, "SOFTWARE", buildSoftwareTaskCacheHive([]*regfgen.Key{cur}, nil))
	res, err := parser.New().ParseWithContext(hivePath, parsers.ParseContext{EvidencePath: "SOFTWARE"})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	events := taskCacheEvents(res.Events)
	if len(events) != 1 {
		t.Fatalf("got %d task_cache events, want 1", len(events))
	}
	if !strings.HasSuffix(events[0].Extra["task_path"], `\Level\DeepTask`) {
		t.Errorf("unexpected deep task_path: %q", events[0].Extra["task_path"])
	}

	// Path deeper than taskCacheMaxDepth (32) must stop cleanly and flag coverage.
	tooDeepLeaf := regfgen.NewKey("BeyondLimitTask").WithLastWrite(lastWrite).WithValues(
		regfgen.StringValue("Id", "{66666666-7777-8888-9999-AAAAAAAAAAAA}"),
	)
	tooDeep := tooDeepLeaf
	for i := 34; i >= 1; i-- {
		tooDeep = regfgen.NewKey("D", tooDeep)
	}
	shallow := regfgen.NewKey("ShallowTask").WithLastWrite(lastWrite).WithValues(
		regfgen.StringValue("Id", "{77777777-8888-9999-AAAA-BBBBBBBBBBBB}"),
	)

	deepPath := writeHive(t, "SOFTWARE", buildSoftwareTaskCacheHive([]*regfgen.Key{shallow, tooDeep}, nil))
	deepRes, err := parser.New().ParseWithContext(deepPath, parsers.ParseContext{EvidencePath: "SOFTWARE"})
	if err != nil {
		t.Fatalf("ParseWithContext on deep hive failed: %v", err)
	}
	deepEvents := taskCacheEvents(deepRes.Events)
	if len(deepEvents) != 1 || deepEvents[0].Extra["task_path"] != `\ShallowTask` {
		t.Fatalf("expected only shallow task before depth cap, got %+v", deepEvents)
	}
	if deepRes.Coverage == nil || !deepRes.Coverage.LimitReached {
		t.Fatalf("expected Coverage.LimitReached=true when Tree depth exceeds cap, got %+v", deepRes.Coverage)
	}
}

func TestTaskCache_NonSoftwareHiveEmitsNothing(t *testing.T) {
	events := taskCacheEvents(parseHive(t, writeHive(t, "SYSTEM", systemHive())))
	if len(events) != 0 {
		t.Fatalf("SYSTEM hive emitted %d task_cache events, want 0", len(events))
	}
}
