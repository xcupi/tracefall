package novelty

import (
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
)

// TestRealMemoryDB_TruncatedProcessNames exercises the EPROCESS-truncation
// path on a copy of a case database, opened read-only. It never touches a
// live database: the caller points TRACEFALL_REAL_MEMORY_DB at a copy. The
// memory events and the disk process names are read from that copy, so this
// checks the real records rather than fixtures. It is skipped when the
// variable is empty, and it reports (rather than pins) how many names the case
// holds.
func TestRealMemoryDB_TruncatedProcessNames(t *testing.T) {
	path := strings.TrimSpace(os.Getenv("TRACEFALL_REAL_MEMORY_DB"))
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_DB to a copy of a case database to run the real check")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("stat real memory DB: %v", err)
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("opening %s read-only: %v", path, err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()

	mem := realMemoryProcessEvents(t, db)
	req := Extract(mem, Options{})

	diskNames := realDiskProcessNames(t, db)
	ix := NewIndex(Options{}, nil)
	for _, name := range diskNames {
		ix.Add(model.Event{
			ID: "disk:" + name, EventType: model.EventPrefetchExecution,
			ArtifactType: model.ArtifactPrefetch, ProcessName: name,
			Extra: map[string]string{},
		})
	}
	results := ix.Results(req)
	byEvent := map[string]NoveltyResult{}
	for _, r := range results {
		for _, id := range r.EventIDs {
			byEvent[id] = r
		}
	}

	truncated := 0
	var truncatedNames []string
	diskSet := map[string]bool{}
	for _, name := range diskNames {
		if key := normalizeImage(name); key != "" {
			diskSet[key] = true
		}
	}
	for _, p := range req.procs {
		if !p.truncated {
			continue
		}
		truncated++
		truncatedNames = append(truncatedNames, p.name)
		var candidates []string
		for disk := range diskSet {
			if disk != p.name && (strings.HasPrefix(disk, p.name) || strings.HasPrefix(disk+".exe", p.name)) {
				candidates = append(candidates, disk)
			}
		}
		sort.Strings(candidates)
		r, ok := byEvent[p.eventID]
		if !ok {
			t.Fatalf("memory process %s (%q) has no novelty result", p.eventID, p.name)
		}
		// An exact disk record of the same normalized name (a binary whose
		// own name is 14 characters long) is not a prefix case: the exact
		// match wins and the result says the name is on disk at another
		// time. Only when no exact record exists does the prefix fallback
		// decide between memory_only, one candidate and an ambiguity.
		if diskSet[p.name] {
			if r.Status == StatusMemoryOnly || r.Status == StatusUncomparable {
				t.Errorf("truncated %q is recorded on disk under the same name but the result is %s", p.name, r.Status)
			}
			if strings.Contains(strings.ToLower(r.Note), "truncat") {
				t.Errorf("an exact disk name needs no prefix note, but the note says %q", r.Note)
			}
			continue
		}
		switch len(candidates) {
		case 0:
			if r.Status != StatusMemoryOnly {
				t.Errorf("truncated %q has no disk prefix but the result is %s", p.name, r.Status)
			}
		case 1:
			if r.Status != StatusNameOnDiskOtherTime {
				t.Errorf("truncated %q has one disk prefix %q but the result is %s", p.name, candidates[0], r.Status)
			}
			if note := strings.ToLower(r.Note); !strings.Contains(note, "truncat") || !strings.Contains(note, candidates[0]) {
				t.Errorf("truncated %q note %q does not name the truncation and the prefix %q", p.name, r.Note, candidates[0])
			}
		default:
			if r.Status != StatusUncomparable {
				t.Errorf("truncated %q has %d disk prefixes but the result is %s", p.name, len(candidates), r.Status)
			}
		}
	}
	if truncated == 0 {
		t.Skipf("the database copy holds %d memory process events but none with an EPROCESS-truncated name", len(req.procs))
	}
	t.Logf("real memory process events: %d, EPROCESS-truncated: %d %v, distinct disk process names: %d", len(req.procs), truncated, truncatedNames, len(diskSet))
	if len(diskSet) == 0 {
		t.Skip("the database copy holds no disk process names (memory-only import), so only the truncation detection was exercised")
	}
}

func realMemoryProcessEvents(t *testing.T, db *sql.DB) []model.Event {
	t.Helper()
	rows, err := db.Query(`
SELECT id, host, timestamp, process_name, process_path, extra_json
FROM events
WHERE event_type = ? AND artifact_type = ? AND process_name <> ''
ORDER BY timestamp`, model.EventProcessCreate, model.ArtifactMemoryAnalysis)
	if err != nil {
		t.Fatalf("querying memory process events: %v", err)
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var (
			id, host, name string
			ts, procPath   sql.NullString
			extraRaw       sql.NullString
		)
		if err := rows.Scan(&id, &host, &ts, &name, &procPath, &extraRaw); err != nil {
			t.Fatalf("scanning a memory process event: %v", err)
		}
		e := model.Event{
			ID: id, Host: host, EventType: model.EventProcessCreate,
			ArtifactType: model.ArtifactMemoryAnalysis, ProcessName: name,
			ProcessPath: procPath.String,
		}
		if ts.Valid {
			if at, err := time.Parse(time.RFC3339Nano, ts.String); err == nil {
				e.Timestamp = at
			}
		}
		if extraRaw.Valid && extraRaw.String != "" {
			_ = json.Unmarshal([]byte(extraRaw.String), &e.Extra)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading memory process events: %v", err)
	}
	return out
}

func realDiskProcessNames(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`
SELECT process_name
FROM events
WHERE process_name <> '' AND artifact_type <> ?
  AND event_type IN (?, ?, ?, ?, ?, ?, ?, ?)
GROUP BY lower(process_name)`,
		model.ArtifactMemoryAnalysis,
		model.EventPrefetchExecution, model.EventProcessCreate,
		model.EventBAMActivity, model.EventDAMActivity,
		model.EventSRUMAppUsage, model.EventSRUMNetworkUsage,
		model.EventAntimalwareHistory, model.EventAntimalwareAction)
	if err != nil {
		t.Fatalf("querying disk process names: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scanning a disk process name: %v", err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading disk process names: %v", err)
	}
	return out
}

// TestRealMemoryDB_NoveltyCountsUnchanged is the read-only regression check
// over a copy of the 24 Nov memory+disk case database. That image is not
// intact, so it holds none of the artifact types added later; the check pins
// the counts the existing comparison already produced (the stored
// memory-novelty.json of the same run) and proves the new artifact handling
// changed none of them.
//
// It is skipped unless TRACEFALL_REAL_MEMORY_DB points at a copy and
// TRACEFALL_REAL_MEMORY_COLLECTION names the memory collection.
func TestRealMemoryDB_NoveltyCountsUnchanged(t *testing.T) {
	path := strings.TrimSpace(os.Getenv("TRACEFALL_REAL_MEMORY_DB"))
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_DB to a copy of a case database to run the real check")
	}
	memCol := strings.TrimSpace(os.Getenv("TRACEFALL_REAL_MEMORY_COLLECTION"))
	if memCol == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_COLLECTION to the memory collection id")
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("opening %s read-only: %v", path, err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()

	diskCols := realNoveltyDiskCollections(t, db, memCol)
	if len(diskCols) == 0 {
		t.Skip("the database copy holds no disk collection to compare with")
	}

	mem := realNoveltyEvents(t, db, memCol)
	req := Extract(mem, Options{})
	ix := NewIndex(Options{}, req.IndicatorPatterns())
	ix.WatchPaths(req.DLLPaths())
	start := time.Now()
	diskEvents := 0
	for _, id := range diskCols {
		realNoveltyStream(t, db, id, func(e model.Event) {
			diskEvents++
			ix.Add(e)
		})
	}
	results := ix.Results(req)
	elapsed := time.Since(start)

	counts := map[string]int{}
	for _, r := range results {
		counts[string(r.Kind)+"|"+string(r.Status)]++
	}
	want := map[string]int{
		"process|name_on_disk_other_time": 55,
		"process|memory_only":             0,
		"string_indicator|also_on_disk":   1763,
		"string_indicator|memory_only":    90353,
		"evtx_record|also_on_disk":        2,
		"evtx_record|memory_only":         99,
		"command_fragment|memory_only":    65,
		"scheduled_task|memory_only":      0,
		"scheduled_task|also_on_disk":     0,
		"service|memory_only":             0,
		"amcache|memory_only":             0,
		"shimcache|uncomparable":          0,
		"userassist|memory_only":          0,
		"dll|memory_only":                 0,
		"psxview|uncomparable":            0,
	}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("%s = %d, want %d", k, counts[k], n)
		}
	}
	if len(results) != 92337 {
		t.Errorf("total novelty results = %d, want 92337", len(results))
	}
	t.Logf("compared %d memory events with %d disk events from %d collection(s) in %s; %d results",
		len(mem), diskEvents, len(diskCols), elapsed, len(results))
}

func realNoveltyDiskCollections(t *testing.T, db *sql.DB, memCol string) []string {
	t.Helper()
	rows, err := db.Query(`
SELECT id FROM collections
WHERE id <> ? AND source_type <> ?
ORDER BY id`, memCol, model.SourceTypeMemoryImage)
	if err != nil {
		t.Fatalf("querying collections: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scanning a collection id: %v", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading collections: %v", err)
	}
	return out
}

func realNoveltyEvents(t *testing.T, db *sql.DB, collectionID string) []model.Event {
	t.Helper()
	var out []model.Event
	realNoveltyStream(t, db, collectionID, func(e model.Event) { out = append(out, e) })
	return out
}

func realNoveltyStream(t *testing.T, db *sql.DB, collectionID string, fn func(model.Event)) {
	t.Helper()
	rows, err := db.Query(`
SELECT id, event_type, artifact_type, timestamp, process_name, process_path,
       command_line, file_path, network_dest, network_dest_port, extra_json, host
FROM events WHERE collection_id = ?`, collectionID)
	if err != nil {
		t.Fatalf("querying events of %s: %v", collectionID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id, eventType, artifactType, host         string
			ts, processName, processPath, commandLine sql.NullString
			filePath, networkDest, extraRaw           sql.NullString
			networkPort                               sql.NullInt64
		)
		if err := rows.Scan(&id, &eventType, &artifactType, &ts, &processName, &processPath,
			&commandLine, &filePath, &networkDest, &networkPort, &extraRaw, &host); err != nil {
			t.Fatalf("scanning an event of %s: %v", collectionID, err)
		}
		e := model.Event{
			ID: id, CollectionID: collectionID, Host: host,
			EventType: eventType, ArtifactType: artifactType,
			ProcessName: processName.String, ProcessPath: processPath.String,
			CommandLine: commandLine.String, FilePath: filePath.String,
			NetworkDest: networkDest.String, NetworkDestPort: int(networkPort.Int64),
		}
		if ts.Valid {
			if at, err := time.Parse(time.RFC3339Nano, ts.String); err == nil {
				e.Timestamp = at
			}
		}
		if extraRaw.Valid && extraRaw.String != "" {
			_ = json.Unmarshal([]byte(extraRaw.String), &e.Extra)
		}
		fn(e)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading events of %s: %v", collectionID, err)
	}
}
