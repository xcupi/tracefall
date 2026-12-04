package bodyfile

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

const (
	// EventLinuxBodyfileRansomwareBurst is emitted when a bodyfile shows a burst
	// of >= 20 regular files sharing a uniform unusual extension within a short
	// window and/or repeated README*/DECRYPT*/RESTORE* ransom-note drops across
	// multiple directories.
	EventLinuxBodyfileRansomwareBurst = "linux_bodyfile_ransomware_burst"

	ransomwareMinExtFiles       = 20
	ransomwareExtWindowSec      = 300 // 5-minute burst window
	ransomwareMinNoteDirs       = 3
	ransomwareNoteWindowSec     = 300 // 5-minute note-drop window
	ransomwareNoteCorrelateSec  = 600 // +/- 10 min correlation with ext burst
	maxRansomwareDirsPerBucket  = 64
	maxRansomwareTrackedExts    = 512
	maxRansomwareSummaryEvents  = 100
)

var (
	// commonBenignExtensions lists routine document, source, config, archive,
	// media, log, and package extensions that are not unusual ransomware
	// extensions.
	commonBenignExtensions = map[string]bool{
		".txt": true, ".log": true, ".md": true, ".rst": true, ".adoc": true,
		".json": true, ".jsonl": true, ".ndjson": true, ".xml": true, ".yaml": true, ".yml": true, ".toml": true,
		".ini": true, ".cfg": true, ".conf": true, ".cnf": true, ".env": true, ".properties": true,
		".csv": true, ".tsv": true, ".psv": true,
		".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
		".odt": true, ".ods": true, ".odp": true, ".rtf": true, ".tex": true,
		".html": true, ".htm": true, ".xhtml": true, ".css": true, ".scss": true, ".less": true,
		".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true, ".map": true,
		".php": true, ".py": true, ".pyc": true, ".pyo": true, ".pyi": true, ".rb": true, ".pl": true, ".pm": true,
		".go": true, ".rs": true, ".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true, ".s": true,
		".java": true, ".class": true, ".jar": true, ".war": true, ".kt": true, ".scala": true, ".cs": true,
		".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".awk": true, ".sed": true, ".lua": true,
		".sql": true, ".db": true, ".sqlite": true, ".sqlite3": true, ".mdb": true, ".wal": true, ".shm": true,
		".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".svg": true, ".webp": true,
		".ico": true, ".tif": true, ".tiff": true, ".heic": true, ".raw": true,
		".mp3": true, ".mp4": true, ".m4a": true, ".wav": true, ".flac": true, ".ogg": true, ".opus": true,
		".avi": true, ".mov": true, ".mkv": true, ".webm": true,
		".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".zst": true, ".lz4": true,
		".7z": true, ".rar": true, ".cab": true, ".deb": true, ".rpm": true, ".whl": true, ".egg": true,
		".so": true, ".o": true, ".a": true, ".ko": true, ".la": true, ".pc": true,
		".bin": true, ".elf": true, ".exe": true, ".dll": true, ".dylib": true, ".wasm": true,
		".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true, ".csr": true, ".p12": true,
		".gpg": true, ".pgp": true, ".asc": true, ".sig": true, ".sha256": true, ".md5": true,
		".service": true, ".socket": true, ".timer": true, ".target": true, ".mount": true, ".path": true, ".slice": true,
		".rules": true, ".list": true, ".sources": true, ".desktop": true, ".policy": true, ".types": true,
		".bak": true, ".old": true, ".orig": true, ".tmp": true, ".temp": true, ".swp": true, ".swo": true,
		".pid": true, ".lock": true, ".lck": true, ".cache": true, ".idx": true, ".pack": true, ".rev": true,
		".dat": true, ".data": true, ".img": true, ".iso": true, ".qcow2": true, ".vmdk": true,
		".ttf": true, ".otf": true, ".woff": true, ".woff2": true, ".eot": true,
		".po": true, ".mo": true, ".pot": true, ".man": true, ".info": true, ".mime": true,
		".0": true, ".1": true, ".2": true, ".3": true, ".4": true, ".5": true, ".6": true, ".7": true, ".8": true, ".9": true,
		".patch": true, ".diff": true, ".cmake": true, ".mk": true, ".in": true, ".m4": true,
		".sample": true, ".example": true, ".default": true, ".dist": true, ".template": true, ".tmpl": true,
	}

	ransomwareSkipPrefixes = []string{
		"/proc/",
		"/sys/",
		"/usr/share/",
		"/usr/lib/",
		"/usr/lib32/",
		"/usr/lib64/",
		"/usr/libexec/",
		"/usr/src/",
		"/usr/include/",
		"/snap/",
		"/var/lib/dpkg/",
		"/var/lib/apt/",
		"/var/cache/",
		"/run/",
	}

	ransomwareNotePrefixes = []string{
		"readme",
		"read_me",
		"read-me",
		"decrypt",
		"restore",
		"recover",
		"how_to_decrypt",
		"how-to-decrypt",
		"how_to_recover",
		"how-to-recover",
		"how_to_restore",
		"how-to-restore",
		"ransom",
	}
)

type ransomExtBucket struct {
	count int
	dirs  map[string]bool
}

type ransomNoteDrop struct {
	tsSec int64
	dir   string
}

type ransomwareTracker struct {
	extBuckets map[string]map[int64]*ransomExtBucket // ext -> tsSec -> bucket
	noteDrops  map[string][]ransomNoteDrop           // lower(basename) -> drops
}

func newRansomwareTracker() *ransomwareTracker {
	return &ransomwareTracker{
		extBuckets: make(map[string]map[int64]*ransomExtBucket),
		noteDrops:  make(map[string][]ransomNoteDrop),
	}
}

func (rt *ransomwareTracker) observe(line string) {
	fields := splitBodyfileFields(line)
	if len(fields) != 11 {
		return
	}
	rawName := unescapePercentHex(fields[1])
	mode := strings.TrimSpace(fields[3])
	if rawName == "" || mode == "" {
		return
	}
	pm := parseModeString(mode)
	if !pm.isRegular || pm.isSymlink {
		return
	}

	filePath := rawName
	if idx := strings.Index(rawName, " -> "); idx > 0 {
		filePath = rawName[:idx]
	}
	norm := "/" + strings.TrimLeft(strings.ReplaceAll(filePath, `\`, "/"), "/")
	lp := strings.ToLower(norm)
	if hasAnyPrefix(lp, ransomwareSkipPrefixes) {
		return
	}
	if strings.Contains(lp, "/node_modules/") ||
		strings.Contains(lp, "/.git/") ||
		strings.Contains(lp, "/site-packages/") ||
		strings.Contains(lp, "/dist-packages/") ||
		strings.Contains(lp, "/vendor/") {
		return
	}

	// Primary write timestamp: mtime, falling back to crtime, then ctime.
	ts, ok := parseEpoch(fields[8])
	if !ok {
		ts, ok = parseEpoch(fields[10])
	}
	if !ok {
		ts, ok = parseEpoch(fields[9])
	}
	if !ok {
		return
	}
	tsSec := ts.Unix()
	dir := path.Dir(norm)
	base := path.Base(norm)
	baseLower := strings.ToLower(base)

	// 1. Check ransom-note filename patterns.
	if isRansomNoteBasename(baseLower) {
		if len(rt.noteDrops[baseLower]) < 2000 {
			rt.noteDrops[baseLower] = append(rt.noteDrops[baseLower], ransomNoteDrop{
				tsSec: tsSec,
				dir:   dir,
			})
		}
	}

	// 2. Check unusual file extension.
	ext, unusual := extractUnusualExtension(baseLower)
	if !unusual {
		return
	}
	secMap := rt.extBuckets[ext]
	if secMap == nil {
		if len(rt.extBuckets) >= maxRansomwareTrackedExts {
			return
		}
		secMap = make(map[int64]*ransomExtBucket)
		rt.extBuckets[ext] = secMap
	}
	b := secMap[tsSec]
	if b == nil {
		b = &ransomExtBucket{dirs: make(map[string]bool, 4)}
		secMap[tsSec] = b
	}
	b.count++
	if len(b.dirs) < maxRansomwareDirsPerBucket {
		b.dirs[dir] = true
	}
}

func isRansomNoteBasename(baseLower string) bool {
	if baseLower == "" || baseLower[0] == '.' {
		return false
	}
	for _, pref := range ransomwareNotePrefixes {
		if strings.HasPrefix(baseLower, pref) {
			return true
		}
	}
	return false
}

func extractUnusualExtension(baseLower string) (string, bool) {
	if baseLower == "" || baseLower[0] == '.' {
		return "", false
	}
	dot := strings.LastIndexByte(baseLower, '.')
	if dot <= 0 || dot >= len(baseLower)-1 {
		return "", false
	}
	ext := baseLower[dot:]
	if len(ext) < 2 || len(ext) > 16 {
		return "", false
	}
	// Require alphanumeric/underscore/hyphen characters with at least one letter.
	hasLetter := false
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if c >= 'a' && c <= 'z' {
			hasLetter = true
			continue
		}
		if (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return "", false
	}
	if !hasLetter {
		return "", false
	}
	if commonBenignExtensions[ext] {
		return "", false
	}
	return ext, true
}

type noteBurst struct {
	filename string
	startSec int64
	endSec   int64
	count    int
	dirs     []string
	merged   bool
}

func (rt *ransomwareTracker) detectNoteBursts() []noteBurst {
	if len(rt.noteDrops) == 0 {
		return nil
	}
	names := make([]string, 0, len(rt.noteDrops))
	for name := range rt.noteDrops {
		names = append(names, name)
	}
	sort.Strings(names)

	var out []noteBurst
	for _, name := range names {
		drops := rt.noteDrops[name]
		if len(drops) < ransomwareMinNoteDirs {
			continue
		}
		sort.Slice(drops, func(i, j int) bool {
			if drops[i].tsSec != drops[j].tsSec {
				return drops[i].tsSec < drops[j].tsSec
			}
			return drops[i].dir < drops[j].dir
		})

		i := 0
		for i < len(drops) {
			j := i
			dirs := make(map[string]bool)
			for j < len(drops) && drops[j].tsSec-drops[i].tsSec <= ransomwareNoteWindowSec {
				dirs[drops[j].dir] = true
				j++
			}
			if len(dirs) < ransomwareMinNoteDirs {
				i++
				continue
			}

			// Extend contiguous window while note drops continue within window.
			endIdx := j - 1
			for k := i + 1; k <= endIdx; k++ {
				m := k
				kDirs := make(map[string]bool)
				for m < len(drops) && drops[m].tsSec-drops[k].tsSec <= ransomwareNoteWindowSec {
					kDirs[drops[m].dir] = true
					m++
				}
				if len(kDirs) >= ransomwareMinNoteDirs && m-1 > endIdx {
					endIdx = m - 1
				}
			}

			allDirs := make(map[string]bool)
			for idx := i; idx <= endIdx; idx++ {
				allDirs[drops[idx].dir] = true
			}
			sortedDirs := mapKeysSorted(allDirs)
			out = append(out, noteBurst{
				filename: name,
				startSec: drops[i].tsSec,
				endSec:   drops[endIdx].tsSec,
				count:    endIdx - i + 1,
				dirs:     sortedDirs,
			})
			i = endIdx + 1
		}
	}
	return out
}

func (rt *ransomwareTracker) buildSummaryEvents() ([]model.Event, []model.RawEvidence) {
	noteBursts := rt.detectNoteBursts()

	var events []model.Event
	var raws []model.RawEvidence

	exts := make([]string, 0, len(rt.extBuckets))
	for ext := range rt.extBuckets {
		exts = append(exts, ext)
	}
	sort.Strings(exts)

	for _, ext := range exts {
		if len(events) >= maxRansomwareSummaryEvents {
			break
		}
		secMap := rt.extBuckets[ext]
		secs := make([]int64, 0, len(secMap))
		for s := range secMap {
			secs = append(secs, s)
		}
		sort.Slice(secs, func(i, j int) bool { return secs[i] < secs[j] })

		i := 0
		for i < len(secs) && len(events) < maxRansomwareSummaryEvents {
			j := i
			winCount := 0
			for j < len(secs) && secs[j]-secs[i] <= ransomwareExtWindowSec {
				winCount += secMap[secs[j]].count
				j++
			}
			if winCount < ransomwareMinExtFiles {
				i++
				continue
			}

			startIdx := i
			endIdx := j - 1
			for k := i + 1; k <= endIdx; k++ {
				m := k
				kCount := 0
				for m < len(secs) && secs[m]-secs[k] <= ransomwareExtWindowSec {
					kCount += secMap[secs[m]].count
					m++
				}
				if kCount >= ransomwareMinExtFiles && m-1 > endIdx {
					endIdx = m - 1
				}
			}

			total := 0
			dirSet := make(map[string]bool)
			for idx := startIdx; idx <= endIdx; idx++ {
				b := secMap[secs[idx]]
				total += b.count
				for d := range b.dirs {
					dirSet[d] = true
				}
			}

			startSec := secs[startIdx]
			endSec := secs[endIdx]
			startTS := time.Unix(startSec, 0).UTC()
			endTS := time.Unix(endSec, 0).UTC()
			windowSec := int(endSec-startSec) + 1

			// Correlate overlapping ransom-note drops.
			modeLabel := "extension_burst"
			conf := 0.90
			var noteNames []string
			noteCount := 0
			for nIdx := range noteBursts {
				nb := &noteBursts[nIdx]
				if nb.endSec >= startSec-ransomwareNoteCorrelateSec && nb.startSec <= endSec+ransomwareNoteCorrelateSec {
					nb.merged = true
					modeLabel = "extension_burst+ransom_notes"
					conf = 0.95
					noteNames = append(noteNames, nb.filename)
					noteCount += nb.count
					for _, d := range nb.dirs {
						dirSet[d] = true
					}
				}
			}

			affectedDirs := mapKeysSorted(dirSet)
			sampleDirs := affectedDirs
			if len(sampleDirs) > 20 {
				sampleDirs = sampleDirs[:20]
			}
			primaryDir := ""
			if len(affectedDirs) > 0 {
				primaryDir = affectedDirs[0]
			}

			ref := fmt.Sprintf("ransom_burst:%s:%d:%d", ext, startSec, endSec)
			extra := map[string]string{
				"timestamp_basis":            "bodyfile_ransomware_burst_start",
				"detection_mode":             modeLabel,
				"extension":                  ext,
				"file_count":                 strconv.Itoa(total),
				"directories_affected_count": strconv.Itoa(len(affectedDirs)),
				"directories_affected":       strings.Join(sampleDirs, ","),
				"burst_start":                startTS.Format(time.RFC3339),
				"burst_end":                  endTS.Format(time.RFC3339),
				"burst_window_seconds":       strconv.Itoa(windowSec),
			}
			if len(noteNames) > 0 {
				sort.Strings(noteNames)
				extra["ransom_note_filename"] = strings.Join(noteNames, ",")
				extra["ransom_note_count"] = strconv.Itoa(noteCount)
			}

			ev := model.Event{
				Timestamp:       startTS,
				EventType:       EventLinuxBodyfileRansomwareBurst,
				FilePath:        clip(primaryDir, maxFieldLen),
				ArtifactType:    model.ArtifactBodyfile,
				Parser:          parserName,
				SourceReference: ref,
				Confidence:      conf,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"event_type":                 EventLinuxBodyfileRansomwareBurst,
				"detection_mode":             modeLabel,
				"extension":                  ext,
				"file_count":                 total,
				"directories_affected_count": len(affectedDirs),
				"directories_affected":       sampleDirs,
				"ransom_note_filenames":      noteNames,
				"ransom_note_count":          noteCount,
				"burst_start":                startTS.Format(time.RFC3339),
				"burst_end":                  endTS.Format(time.RFC3339),
				"burst_window_seconds":       windowSec,
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})

			i = endIdx + 1
		}
	}

	// Emit standalone note-drop bursts that were not merged into an extension burst.
	for _, nb := range noteBursts {
		if nb.merged || len(events) >= maxRansomwareSummaryEvents {
			continue
		}
		startTS := time.Unix(nb.startSec, 0).UTC()
		endTS := time.Unix(nb.endSec, 0).UTC()
		windowSec := int(nb.endSec-nb.startSec) + 1
		sampleDirs := nb.dirs
		if len(sampleDirs) > 20 {
			sampleDirs = sampleDirs[:20]
		}
		primaryDir := ""
		if len(nb.dirs) > 0 {
			primaryDir = nb.dirs[0]
		}
		ref := fmt.Sprintf("ransom_notes:%s:%d:%d", nb.filename, nb.startSec, nb.endSec)
		extra := map[string]string{
			"timestamp_basis":            "bodyfile_ransomware_note_burst_start",
			"detection_mode":             "ransom_notes",
			"ransom_note_filename":       nb.filename,
			"ransom_note_count":          strconv.Itoa(nb.count),
			"file_count":                 strconv.Itoa(nb.count),
			"directories_affected_count": strconv.Itoa(len(nb.dirs)),
			"directories_affected":       strings.Join(sampleDirs, ","),
			"burst_start":                startTS.Format(time.RFC3339),
			"burst_end":                  endTS.Format(time.RFC3339),
			"burst_window_seconds":       strconv.Itoa(windowSec),
		}
		ev := model.Event{
			Timestamp:       startTS,
			EventType:       EventLinuxBodyfileRansomwareBurst,
			FilePath:        clip(primaryDir, maxFieldLen),
			ArtifactType:    model.ArtifactBodyfile,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"event_type":                 EventLinuxBodyfileRansomwareBurst,
			"detection_mode":             "ransom_notes",
			"ransom_note_filename":       nb.filename,
			"ransom_note_count":          nb.count,
			"directories_affected_count": len(nb.dirs),
			"directories_affected":       sampleDirs,
			"burst_start":                startTS.Format(time.RFC3339),
			"burst_end":                  endTS.Format(time.RFC3339),
			"burst_window_seconds":       windowSec,
		})
		events = append(events, ev)
		raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}

	return events, raws
}

func mapKeysSorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
