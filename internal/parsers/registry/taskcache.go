package registry

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/regf"
)

// Windows TaskCache extraction from a SOFTWARE hive.
//
// Windows Task Scheduler caches registered tasks under:
//
//	HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\...
//	HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\<GUID>
//
// Forensically, TaskCache is critical on Windows Server 2016/2019/2022/2025
// and modern Windows workstations for two reasons:
//
//  1. The binary Actions blob under Tasks\<GUID> stores serialized ExecAction
//     (0x6666) command paths, arguments, and working directories — recovering
//     scheduled-task command lines even when the XML file under
//     C:\Windows\System32\Tasks has been deleted.
//  2. DynamicInfo records the scheduler's own UTC FILETIMEs (CreationTime,
//     LastRunTime, and on 36-byte records LastSuccessfulRunTime) alongside
//     TaskState and LastErrorCode.
//
// Every binary structure is bounds-checked and fail-closed: truncated,
// oversized, or unrecognized blobs produce warnings rather than guessed
// fields or panics.

const (
	taskCacheBasePath  = `Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`
	taskCacheTreePath  = taskCacheBasePath + `\Tree`
	taskCacheTasksPath = taskCacheBasePath + `\Tasks`

	taskCacheMaxDepth          = 32
	taskCacheMaxNodes          = 20000
	taskCacheMaxTasks          = 20000
	taskCacheMaxActionsPerTask = 64
	taskCacheMaxStringBytes    = 64 << 10 // 64 KiB per UTF-16LE BSTR

	taskCacheDynamicInfoMagic  = uint32(0x00000003)
	taskCacheDynamicInfoSize28 = 28
	taskCacheDynamicInfoSize36 = 36

	taskCacheActionMagicExec       = uint16(0x6666)
	taskCacheActionMagicComHandler = uint16(0x7777)

	// taskCacheMinFiletime is 1970-01-01T00:00:00Z in Windows FILETIME ticks.
	// A zero FILETIME means "unset/never run"; a non-zero value before 1970
	// or beyond year 9999 is rejected as implausible rather than fabricated.
	taskCacheMinFiletime = uint64(filetimeEpochOffset) * 10000000
)

type taskCacheRead struct {
	Events       []model.Event
	Raw          []model.RawEvidence
	LimitReached bool
	Notes        []string
}

func (r taskCacheRead) annotate(out *parsers.ParseResult) {
	if !r.LimitReached && len(r.Notes) == 0 {
		return
	}
	if out.Coverage == nil {
		out.Coverage = &model.ParseCoverage{}
	}
	for _, n := range r.Notes {
		out.Coverage.Notes = append(out.Coverage.Notes, truncate(n, 600))
	}
	if r.LimitReached {
		out.Coverage.LimitReached = true
	}
}

type taskCacheTreeEntry struct {
	TaskPath  string
	GUID      string
	KeyPath   string
	LastWrite time.Time
	Index     uint32
	HasIndex  bool
	HasSD     bool
	SDSize    int
}

type taskCacheTaskRecord struct {
	GUID           string
	KeyPath        string
	LastWrite      time.Time
	Path           string
	Author         string
	URI            string
	Source         string
	Description    string
	Date           string
	HasTriggers    bool
	TriggersSize   int
	HasActions     bool
	ActionsData    []byte
	ActionsType    uint32
	HasDynamicInfo bool
	DynamicData    []byte
	DynamicType    uint32
}

type taskCacheDynamicInfo struct {
	Valid                 bool
	Format                string
	Magic                 uint32
	CreationTime          time.Time
	HasCreationTime       bool
	LastRunTime           time.Time
	HasLastRunTime        bool
	TaskState             uint32
	LastErrorCode         uint32
	LastSuccessfulRunTime time.Time
	HasLastSuccessfulRun  bool
	Warnings              []string
}

type taskCacheAction struct {
	Kind             string `json:"kind"`
	Magic            string `json:"magic"`
	ID               string `json:"id,omitempty"`
	ExecPath         string `json:"exec_path,omitempty"`
	Arguments        string `json:"arguments,omitempty"`
	WorkingDirectory string `json:"working_directory,omitempty"`
	Flags            uint16 `json:"flags,omitempty"`
	HasFlags         bool   `json:"has_flags,omitempty"`
	ComCLSID         string `json:"com_clsid,omitempty"`
	ComData          string `json:"com_data,omitempty"`
}

type taskCacheActions struct {
	Valid    bool
	Version  uint16
	Context  string
	Actions  []taskCacheAction
	Warnings []string
}

// taskCacheEvents extracts TaskCache\Tree and TaskCache\Tasks\<GUID> records
// from a SOFTWARE hive. Absence of the TaskCache key is a clean no-op.
func (p Parser) taskCacheEvents(h *regf.Hive, host string) taskCacheRead {
	var out taskCacheRead

	treeEntries, treeLimited := walkTaskCacheTree(h)
	tasksByGUID, tasksOrdered, tasksLimited := readTaskCacheTasks(h)

	if len(treeEntries) == 0 && len(tasksOrdered) == 0 {
		return out
	}

	if treeLimited {
		out.LimitReached = true
		out.Notes = append(out.Notes, fmt.Sprintf("taskcache: Tree traversal stopped at bounded limit (depth %d / %d nodes)", taskCacheMaxDepth, taskCacheMaxNodes))
	}
	if tasksLimited {
		out.LimitReached = true
		out.Notes = append(out.Notes, fmt.Sprintf("taskcache: Tasks enumeration stopped at bounded limit (%d tasks)", taskCacheMaxTasks))
	}

	sort.Slice(treeEntries, func(i, j int) bool {
		if treeEntries[i].TaskPath != treeEntries[j].TaskPath {
			return treeEntries[i].TaskPath < treeEntries[j].TaskPath
		}
		return treeEntries[i].GUID < treeEntries[j].GUID
	})

	matchedTasks := make(map[string]bool, len(treeEntries))

	for i := range treeEntries {
		if len(out.Events) >= taskCacheMaxTasks {
			out.LimitReached = true
			out.Notes = append(out.Notes, fmt.Sprintf("taskcache: output stopped at bounded limit (%d events)", taskCacheMaxTasks))
			return out
		}
		te := &treeEntries[i]
		key := normalizeTaskGUID(te.GUID)
		var tr *taskCacheTaskRecord
		if rec, ok := tasksByGUID[key]; ok {
			tr = rec
			matchedTasks[key] = true
		}
		ev, raw := buildTaskCacheEvent(te, tr, host)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
	}

	// Emit orphaned Tasks\<GUID> entries not referenced under Tree\ (e.g.,
	// Tree entry deleted or hidden task).
	for _, rec := range tasksOrdered {
		key := normalizeTaskGUID(rec.GUID)
		if matchedTasks[key] {
			continue
		}
		if len(out.Events) >= taskCacheMaxTasks {
			out.LimitReached = true
			out.Notes = append(out.Notes, fmt.Sprintf("taskcache: output stopped at bounded limit (%d events)", taskCacheMaxTasks))
			return out
		}
		ev, raw := buildTaskCacheEvent(nil, rec, host)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
	}

	return out
}

func walkTaskCacheTree(h *regf.Hive) ([]taskCacheTreeEntry, bool) {
	if _, err := h.OpenKey(taskCacheTreePath); err != nil {
		return nil, false
	}
	var entries []taskCacheTreeEntry
	visited := 0
	limitReached := false

	var walk func(keyPath, relPrefix string, depth int)
	walk = func(keyPath, relPrefix string, depth int) {
		if visited >= taskCacheMaxNodes {
			limitReached = true
			return
		}
		children := sortedChildren(h, keyPath)
		if len(children) == 0 {
			return
		}
		if depth >= taskCacheMaxDepth {
			// Cap descent on this deep branch without aborting sibling branches.
			limitReached = true
			return
		}
		for _, child := range children {
			if visited >= taskCacheMaxNodes {
				limitReached = true
				return
			}
			visited++

			rel := child.Name
			if relPrefix != "" {
				rel = relPrefix + `\` + child.Name
			}

			var id string
			var idx uint32
			var hasIdx, hasSD bool
			var sdSize int

			for _, v := range child.Values {
				switch strings.ToLower(v.Name) {
				case "id":
					id = strings.TrimSpace(v.String())
				case "index":
					if v.Type == regf.RegDWord && len(v.Data) >= 4 {
						idx = binary.LittleEndian.Uint32(v.Data[:4])
						hasIdx = true
					}
				case "sd":
					hasSD = true
					sdSize = len(v.Data)
				}
			}

			if id != "" {
				entries = append(entries, taskCacheTreeEntry{
					TaskPath:  normalizeTaskNamespacePath(rel),
					GUID:      id,
					KeyPath:   child.Path,
					LastWrite: child.LastWrite,
					Index:     idx,
					HasIndex:  hasIdx,
					HasSD:     hasSD,
					SDSize:    sdSize,
				})
			}

			walk(child.Path, rel, depth+1)
			if visited >= taskCacheMaxNodes {
				return
			}
		}
	}

	walk(taskCacheTreePath, "", 0)
	return entries, limitReached
}

func readTaskCacheTasks(h *regf.Hive) (map[string]*taskCacheTaskRecord, []*taskCacheTaskRecord, bool) {
	children := sortedChildren(h, taskCacheTasksPath)
	if len(children) == 0 {
		return nil, nil, false
	}

	byGUID := make(map[string]*taskCacheTaskRecord, len(children))
	ordered := make([]*taskCacheTaskRecord, 0, len(children))
	limitReached := false

	for _, child := range children {
		if len(ordered) >= taskCacheMaxTasks {
			limitReached = true
			break
		}
		rec := &taskCacheTaskRecord{
			GUID:      strings.TrimSpace(child.Name),
			KeyPath:   child.Path,
			LastWrite: child.LastWrite,
		}
		for _, v := range child.Values {
			switch strings.ToLower(v.Name) {
			case "path":
				rec.Path = strings.TrimSpace(v.String())
			case "author":
				rec.Author = strings.TrimSpace(v.String())
			case "uri":
				rec.URI = strings.TrimSpace(v.String())
			case "source":
				rec.Source = strings.TrimSpace(v.String())
			case "description":
				rec.Description = strings.TrimSpace(v.String())
			case "date":
				rec.Date = strings.TrimSpace(v.String())
			case "triggers":
				rec.HasTriggers = true
				rec.TriggersSize = len(v.Data)
			case "actions":
				rec.HasActions = true
				rec.ActionsData = v.Data
				rec.ActionsType = v.Type
			case "dynamicinfo":
				rec.HasDynamicInfo = true
				rec.DynamicData = v.Data
				rec.DynamicType = v.Type
			}
		}
		norm := normalizeTaskGUID(rec.GUID)
		if norm != "" {
			byGUID[norm] = rec
		}
		ordered = append(ordered, rec)
	}

	sort.Slice(ordered, func(i, j int) bool {
		pi := normalizeTaskNamespacePath(ordered[i].Path)
		pj := normalizeTaskNamespacePath(ordered[j].Path)
		if pi != pj {
			return pi < pj
		}
		return ordered[i].GUID < ordered[j].GUID
	})

	return byGUID, ordered, limitReached
}

func buildTaskCacheEvent(tree *taskCacheTreeEntry, task *taskCacheTaskRecord, host string) (model.Event, model.RawEvidence) {
	var warnings []string

	guid := ""
	if task != nil && task.GUID != "" {
		guid = task.GUID
	} else if tree != nil {
		guid = tree.GUID
	}

	taskPath := ""
	switch {
	case tree != nil && tree.TaskPath != "":
		taskPath = tree.TaskPath
	case task != nil && task.Path != "":
		taskPath = normalizeTaskNamespacePath(task.Path)
	case task != nil && task.URI != "":
		taskPath = normalizeTaskNamespacePath(task.URI)
	case guid != "":
		taskPath = `\` + guid
	}

	var dyn taskCacheDynamicInfo
	if task != nil && task.HasDynamicInfo {
		if task.DynamicType != regf.RegBinary {
			warnings = append(warnings, fmt.Sprintf("DynamicInfo has unexpected value type %d (expected REG_BINARY)", task.DynamicType))
		} else {
			dyn = decodeTaskCacheDynamicInfo(task.DynamicData)
			warnings = append(warnings, dyn.Warnings...)
		}
	}

	var acts taskCacheActions
	if task != nil && task.HasActions {
		if task.ActionsType != regf.RegBinary {
			warnings = append(warnings, fmt.Sprintf("Actions has unexpected value type %d (expected REG_BINARY)", task.ActionsType))
		} else {
			acts = decodeTaskCacheActions(task.ActionsData)
			warnings = append(warnings, acts.Warnings...)
		}
	}

	// Primary ExecAction (prefer the first ExecAction with a non-empty path).
	var actionPath, actionArgs, actionWorkDir, comCLSID string
	hasExec := false
	for _, a := range acts.Actions {
		if a.Kind == "exec" && (!hasExec || (actionPath == "" && strings.TrimSpace(a.ExecPath) != "")) {
			actionPath = strings.TrimSpace(a.ExecPath)
			actionArgs = strings.TrimSpace(a.Arguments)
			actionWorkDir = strings.TrimSpace(a.WorkingDirectory)
			hasExec = true
		}
		if a.Kind == "com_handler" && comCLSID == "" {
			comCLSID = a.ComCLSID
		}
	}
	commandLine := ""
	if hasExec {
		commandLine = strings.TrimSpace(actionPath + " " + actionArgs)
	}

	// Choose Event.Timestamp with explicit forensic provenance.
	var ts time.Time
	var tsMeaning, tsSource string
	switch {
	case dyn.Valid && dyn.HasLastRunTime:
		ts = dyn.LastRunTime.UTC()
		tsMeaning = "TaskCache DynamicInfo LastRunTime (UTC): the most recent time Task Scheduler recorded launching this task. It dates only the latest run, not earlier runs or process creation."
		tsSource = "TaskCache DynamicInfo LastRunTime FILETIME"
	case dyn.Valid && dyn.HasCreationTime:
		ts = dyn.CreationTime.UTC()
		tsMeaning = "TaskCache DynamicInfo CreationTime (UTC): when Task Scheduler recorded creating this task entry (LastRunTime is absent or zero in DynamicInfo)."
		tsSource = "TaskCache DynamicInfo CreationTime FILETIME"
	case task != nil && !task.LastWrite.IsZero():
		ts = task.LastWrite.UTC()
		tsMeaning = `TaskCache Tasks\<GUID> registry key last-write FILETIME (UTC): when the cached task key was last modified (no usable DynamicInfo run or creation time was present).`
		tsSource = "TaskCache Tasks registry key last-write FILETIME"
	case tree != nil && !tree.LastWrite.IsZero():
		ts = tree.LastWrite.UTC()
		tsMeaning = `TaskCache Tree registry key last-write FILETIME (UTC): when the task tree key was last modified (Tasks\<GUID> and DynamicInfo timestamps were absent).`
		tsSource = "TaskCache Tree registry key last-write FILETIME"
	default:
		tsMeaning = "No usable UTC timestamp was recorded in DynamicInfo or the TaskCache registry keys."
		tsSource = "none"
	}

	registryKey := ""
	if task != nil && task.KeyPath != "" {
		registryKey = rootedPath(HiveSoftware, task.KeyPath)
	} else if tree != nil && tree.KeyPath != "" {
		registryKey = rootedPath(HiveSoftware, tree.KeyPath)
	}

	evidenceMeaning := `Windows TaskCache registry entry from the SOFTWARE hive. Records cached scheduled-task metadata, binary Actions configuration (recovering ExecAction command lines even when the on-disk XML under C:\Windows\System32\Tasks has been deleted), and DynamicInfo last-run state. DynamicInfo reflects only the most recent run state maintained by Task Scheduler, not a complete execution history or process-creation record.`

	extra := map[string]string{
		"registry_hive":     string(HiveSoftware),
		"registry_key":      registryKey,
		"task_path":         taskPath,
		"task_guid":         guid,
		"evidence_meaning":  evidenceMeaning,
		"timestamp_meaning": tsMeaning,
		"timestamp_source":  tsSource,
	}

	setIf := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			extra[k] = v
		}
	}

	if tree != nil {
		extra["tree_entry_present"] = "true"
		extra["tree_key"] = rootedPath(HiveSoftware, tree.KeyPath)
		if tree.HasIndex {
			extra["tree_index"] = strconv.FormatUint(uint64(tree.Index), 10)
		}
		if tree.HasSD {
			extra["tree_sd_present"] = "true"
			extra["tree_sd_size"] = strconv.Itoa(tree.SDSize)
		} else {
			extra["tree_sd_present"] = "false"
		}
		if !tree.LastWrite.IsZero() {
			extra["tree_key_last_write"] = tree.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
		}
	} else {
		extra["tree_entry_present"] = "false"
	}

	if task != nil {
		extra["tasks_key_present"] = "true"
		if !task.LastWrite.IsZero() {
			extra["tasks_key_last_write"] = task.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
		}
		setIf("author", task.Author)
		setIf("task_uri", task.URI)
		setIf("task_source", task.Source)
		setIf("task_description", truncate(task.Description, 1024))
		setIf("registration_date", task.Date)
		if task.Path != "" && tree != nil && !strings.EqualFold(normalizeTaskNamespacePath(task.Path), tree.TaskPath) {
			extra["tasks_key_path"] = normalizeTaskNamespacePath(task.Path)
		}
		if task.HasTriggers {
			extra["triggers_present"] = "true"
			extra["triggers_size"] = strconv.Itoa(task.TriggersSize)
		}
	} else {
		extra["tasks_key_present"] = "false"
	}

	if acts.Valid {
		extra["actions_version"] = strconv.FormatUint(uint64(acts.Version), 10)
		setIf("actions_context", acts.Context)
		extra["action_count"] = strconv.Itoa(len(acts.Actions))
	}
	setIf("action_path", actionPath)
	setIf("action_args", truncate(actionArgs, 2048))
	setIf("action_working_dir", actionWorkDir)
	setIf("com_handler_clsid", comCLSID)

	if dyn.Valid {
		extra["dynamic_info_format"] = dyn.Format
		extra["task_state"] = strconv.FormatUint(uint64(dyn.TaskState), 10)
		extra["last_error_code"] = fmt.Sprintf("0x%08x", dyn.LastErrorCode)
		if dyn.HasCreationTime {
			extra["creation_time_utc"] = dyn.CreationTime.UTC().Format("2006-01-02T15:04:05Z")
		}
		if dyn.HasLastRunTime {
			extra["last_run_utc"] = dyn.LastRunTime.UTC().Format("2006-01-02T15:04:05Z")
		}
		if dyn.HasLastSuccessfulRun {
			extra["last_successful_run_utc"] = dyn.LastSuccessfulRunTime.UTC().Format("2006-01-02T15:04:05Z")
		}
	}

	if len(warnings) > 0 {
		extra["warnings"] = truncate(strings.Join(warnings, "; "), 1024)
	}

	srcRef := "taskcache:" + taskPath
	if guid != "" {
		srcRef += ":" + guid
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		EventType:       model.EventTaskCacheEntry,
		CommandLine:     truncate(commandLine, 4096),
		FilePath:        actionPath,
		RegistryPath:    registryKey,
		ArtifactType:    model.ArtifactTaskCache,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: srcRef,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"hive_type":         string(HiveSoftware),
		"task_path":         taskPath,
		"task_guid":         guid,
		"registry_key":      registryKey,
		"tree_present":      tree != nil,
		"tasks_key_present": task != nil,
	}
	if tree != nil {
		rawObj["tree_key"] = rootedPath(HiveSoftware, tree.KeyPath)
		rawObj["tree_last_write"] = timeOrNil(tree.LastWrite)
		if tree.HasIndex {
			rawObj["tree_index"] = tree.Index
		}
		rawObj["tree_sd_present"] = tree.HasSD
		rawObj["tree_sd_size"] = tree.SDSize
	}
	if task != nil {
		rawObj["tasks_last_write"] = timeOrNil(task.LastWrite)
		rawObj["path"] = task.Path
		rawObj["author"] = task.Author
		rawObj["uri"] = task.URI
		rawObj["source"] = task.Source
		rawObj["description"] = task.Description
		rawObj["date"] = task.Date
		rawObj["triggers_present"] = task.HasTriggers
		rawObj["triggers_size"] = task.TriggersSize
	}
	if dyn.Valid {
		rawObj["dynamic_info"] = map[string]any{
			"format":                  dyn.Format,
			"magic":                   fmt.Sprintf("0x%08x", dyn.Magic),
			"creation_time_utc":       timeOrNil(dyn.CreationTime),
			"last_run_utc":            timeOrNil(dyn.LastRunTime),
			"task_state":              dyn.TaskState,
			"last_error_code":         fmt.Sprintf("0x%08x", dyn.LastErrorCode),
			"last_successful_run_utc": timeOrNil(dyn.LastSuccessfulRunTime),
		}
	}
	if acts.Valid {
		rawObj["actions"] = map[string]any{
			"version": acts.Version,
			"context": acts.Context,
			"items":   acts.Actions,
		}
	}
	if len(warnings) > 0 {
		rawObj["warnings"] = warnings
	}

	rawJSON, _ := json.Marshal(rawObj)
	return ev, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)}
}

// decodeTaskCacheDynamicInfo decodes the 28-byte (Win7/8/Server 2012) and
// 36-byte (Win10+/Server 2016-2025) TaskCache DynamicInfo binary structure.
//
// Layout (all little-endian):
//
//	0..3   uint32  Magic (0x00000003)
//	4..11  uint64  CreationTime (FILETIME, UTC)
//	12..19 uint64  LastRunTime (FILETIME, UTC)
//	20..23 uint32  TaskState
//	24..27 uint32  LastErrorCode
//	28..35 uint64  LastSuccessfulRunTime (FILETIME, UTC; present when len == 36)
func decodeTaskCacheDynamicInfo(data []byte) taskCacheDynamicInfo {
	var out taskCacheDynamicInfo
	if len(data) != taskCacheDynamicInfoSize28 && len(data) != taskCacheDynamicInfoSize36 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("DynamicInfo invalid length %d (expected 28 or 36 bytes)", len(data)))
		return out
	}

	magic := binary.LittleEndian.Uint32(data[0:4])
	out.Magic = magic
	if magic != taskCacheDynamicInfoMagic {
		out.Warnings = append(out.Warnings, fmt.Sprintf("DynamicInfo invalid magic 0x%08x (expected 0x%08x)", magic, taskCacheDynamicInfoMagic))
		return out
	}

	ctRaw := binary.LittleEndian.Uint64(data[4:12])
	if t, present, ok := decodeTaskCacheFiletime(ctRaw); !ok {
		out.Warnings = append(out.Warnings, fmt.Sprintf("DynamicInfo CreationTime FILETIME out of range (0x%016x)", ctRaw))
	} else if present {
		out.CreationTime = t
		out.HasCreationTime = true
	}

	lrRaw := binary.LittleEndian.Uint64(data[12:20])
	if t, present, ok := decodeTaskCacheFiletime(lrRaw); !ok {
		out.Warnings = append(out.Warnings, fmt.Sprintf("DynamicInfo LastRunTime FILETIME out of range (0x%016x)", lrRaw))
	} else if present {
		out.LastRunTime = t
		out.HasLastRunTime = true
	}

	out.TaskState = binary.LittleEndian.Uint32(data[20:24])
	out.LastErrorCode = binary.LittleEndian.Uint32(data[24:28])

	if len(data) == taskCacheDynamicInfoSize36 {
		out.Format = "36-byte"
		lsRaw := binary.LittleEndian.Uint64(data[28:36])
		if t, present, ok := decodeTaskCacheFiletime(lsRaw); !ok {
			out.Warnings = append(out.Warnings, fmt.Sprintf("DynamicInfo LastSuccessfulRunTime FILETIME out of range (0x%016x)", lsRaw))
		} else if present {
			out.LastSuccessfulRunTime = t
			out.HasLastSuccessfulRun = true
		}
	} else {
		out.Format = "28-byte"
	}

	out.Valid = true
	return out
}

// decodeTaskCacheFiletime validates a TaskCache FILETIME.
// Zero means "absent/never run" (present=false, ok=true).
// Non-zero values before 1970-01-01 or past 9999-12-31 fail closed (ok=false).
func decodeTaskCacheFiletime(ft uint64) (t time.Time, present bool, ok bool) {
	if ft == 0 {
		return time.Time{}, false, true
	}
	if ft < taskCacheMinFiletime || ft > maxFiletime {
		return time.Time{}, false, false
	}
	utc, valid := filetimeUTC(ft)
	if !valid {
		return time.Time{}, false, false
	}
	return utc, true, true
}

// decodeTaskCacheActions defensively decodes the TaskCache Tasks\<GUID>\Actions
// binary blob (v1/v2/v3 header + ExecAction 0x6666 and ComHandler 0x7777).
// Any bounds violation, odd BSTR length, or unknown magic fails closed with a
// warning and never panics.
func decodeTaskCacheActions(data []byte) taskCacheActions {
	var out taskCacheActions
	if len(data) < 6 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("Actions blob truncated (%d bytes, need at least 6)", len(data)))
		return out
	}

	version := binary.LittleEndian.Uint16(data[0:2])
	if version < 1 || version > 3 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("Actions unsupported version %d", version))
		return out
	}

	ctx, pos, err := readTaskCacheBSTR(data, 2)
	if err != nil {
		// Windows Task Scheduler v1 Actions blobs (header 01 00 66 66 or 01 00 77 77)
		// omit the Context BSTR and begin immediately with the action magic, so
		// interpreting bytes [2:6] as a context string length exceeds remaining bytes.
		if version == 1 && len(data) >= 4 {
			if nextMagic := binary.LittleEndian.Uint16(data[2:4]); nextMagic == taskCacheActionMagicExec || nextMagic == taskCacheActionMagicComHandler {
				ctx = ""
				pos = 2
				err = nil
			}
		}
		if err != nil {
			out.Warnings = append(out.Warnings, "Actions context: "+err.Error())
			return out
		}
	}

	out.Valid = true
	out.Version = version
	out.Context = ctx

	for pos < len(data) {
		if len(out.Actions) >= taskCacheMaxActionsPerTask {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Actions stopped at bounded limit (%d actions)", taskCacheMaxActionsPerTask))
			break
		}
		if pos+2 > len(data) {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Actions truncated magic at offset %d", pos))
			break
		}
		magic := binary.LittleEndian.Uint16(data[pos : pos+2])
		magicOffset := pos
		pos += 2

		switch magic {
		case taskCacheActionMagicExec:
			actionID, next, err := readTaskCacheBSTR(data, pos)
			if err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("ExecAction id at offset %d: %v", magicOffset, err))
				return out
			}
			execPath, next, err := readTaskCacheBSTR(data, next)
			if err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("ExecAction path at offset %d: %v", magicOffset, err))
				return out
			}
			args, next, err := readTaskCacheBSTR(data, next)
			if err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("ExecAction arguments at offset %d: %v", magicOffset, err))
				return out
			}
			workDir, next, err := readTaskCacheBSTR(data, next)
			if err != nil {
				// Some v1 ExecAction blobs (01 00 66 66) omit the leading actionID
				// BSTR and store only (execPath, arguments, workingDir), ending
				// cleanly at EOF right after the 3rd BSTR.
				if version == 1 && next == len(data) {
					workDir = args
					args = execPath
					execPath = actionID
					actionID = ""
				} else {
					out.Warnings = append(out.Warnings, fmt.Sprintf("ExecAction working_dir at offset %d: %v", magicOffset, err))
					return out
				}
			}
			var flags uint16
			hasFlags := false
			if version >= 3 {
				if next+2 <= len(data) {
					flags = binary.LittleEndian.Uint16(data[next : next+2])
					next += 2
					hasFlags = true
				} else if next < len(data) {
					out.Warnings = append(out.Warnings, fmt.Sprintf("ExecAction v3 flags truncated at offset %d", next))
					return out
				}
			}
			pos = next
			out.Actions = append(out.Actions, taskCacheAction{
				Kind:             "exec",
				Magic:            fmt.Sprintf("0x%04x", magic),
				ID:               actionID,
				ExecPath:         execPath,
				Arguments:        args,
				WorkingDirectory: workDir,
				Flags:            flags,
				HasFlags:         hasFlags,
			})

		case taskCacheActionMagicComHandler:
			actionID, next, err := readTaskCacheBSTR(data, pos)
			if err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("ComHandlerAction id at offset %d: %v", magicOffset, err))
				return out
			}
			if next+16 > len(data) {
				out.Warnings = append(out.Warnings, fmt.Sprintf("ComHandlerAction CLSID truncated at offset %d", next))
				return out
			}
			clsid := formatWindowsGUID(data[next : next+16])
			next += 16
			comData, next, err := readTaskCacheBSTR(data, next)
			if err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("ComHandlerAction data at offset %d: %v", magicOffset, err))
				return out
			}
			pos = next
			out.Actions = append(out.Actions, taskCacheAction{
				Kind:     "com_handler",
				Magic:    fmt.Sprintf("0x%04x", magic),
				ID:       actionID,
				ComCLSID: clsid,
				ComData:  comData,
			})

		default:
			out.Warnings = append(out.Warnings, fmt.Sprintf("Actions unsupported magic 0x%04x at offset %d", magic, magicOffset))
			return out
		}
	}

	return out
}

// readTaskCacheBSTR reads a length-prefixed UTF-16LE string where the 4-byte
// little-endian prefix specifies the byte length of the string payload.
func readTaskCacheBSTR(data []byte, pos int) (string, int, error) {
	if pos < 0 || pos+4 > len(data) {
		return "", pos, fmt.Errorf("truncated string length at offset %d", pos)
	}
	byteLen := binary.LittleEndian.Uint32(data[pos : pos+4])
	pos += 4
	if byteLen == 0 {
		return "", pos, nil
	}
	if byteLen > taskCacheMaxStringBytes {
		return "", pos, fmt.Errorf("string byte length %d exceeds cap %d", byteLen, taskCacheMaxStringBytes)
	}
	if byteLen%2 != 0 {
		return "", pos, fmt.Errorf("odd UTF-16LE byte length %d", byteLen)
	}
	if int64(pos)+int64(byteLen) > int64(len(data)) {
		return "", pos, fmt.Errorf("string byte length %d exceeds remaining %d bytes", byteLen, len(data)-pos)
	}

	raw := data[pos : pos+int(byteLen)]
	pos += int(byteLen)

	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		u := binary.LittleEndian.Uint16(raw[i : i+2])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units)), pos, nil
}

func formatWindowsGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func normalizeTaskGUID(guid string) string {
	return strings.ToUpper(strings.TrimSpace(guid))
}

func normalizeTaskNamespacePath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "/", `\`))
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, `\`) {
		p = `\` + p
	}
	return p
}
