package detect

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	nativeevtx "tracefall/internal/parsers/evtx"
)

// Real-data check, skipped unless pointed at evidence that is NOT in the
// repository. No case identifiers live here; the expected per-host counts
// come from the environment, e.g.
//
//	TRACEFALL_EDR_REAL_EVTX="/path/a.evtx:/path/b.evtx"  (PowerShell/Operational)
//	TRACEFALL_EDR_REAL_DB=/path/snapshot.db               (read-only Tracefall DB copy)
//	TRACEFALL_EDR_REAL_EXPECT="HOSTSUBSTR=43,OTHER=67"     (unique target paths per host)
//	TRACEFALL_EDR_REAL_OUT=/path/out-dir                    (optional JSON output)
//
// Each configured source is evaluated on its own and must reproduce every
// expected count.
func TestRealEDRContainment(t *testing.T) {
	expect := parseExpect(os.Getenv("TRACEFALL_EDR_REAL_EXPECT"))
	evtxList := os.Getenv("TRACEFALL_EDR_REAL_EVTX")
	dbPath := os.Getenv("TRACEFALL_EDR_REAL_DB")
	if len(expect) == 0 || (evtxList == "" && dbPath == "") {
		t.Skip("set TRACEFALL_EDR_REAL_EXPECT plus TRACEFALL_EDR_REAL_EVTX and/or TRACEFALL_EDR_REAL_DB")
	}
	if evtxList != "" {
		var evs []model.Event
		for _, p := range strings.Split(evtxList, ":") {
			res, err := nativeevtx.New().Parse(p)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			evs = append(evs, byType(res.Events, model.EventPowerShellScript)...)
		}
		checkReal(t, "evtx", evs, expect)
	}
	if dbPath != "" {
		fs := checkReal(t, "db", loadSnapshotScripts(t, dbPath), expect)
		pivotReal(t, dbPath, fs)
	}
}

// pivotReal runs the bounded exact-basename pivot for every containment
// finding against the snapshot's other named events.
func pivotReal(t *testing.T, path string, fs []model.Finding) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT id, host, timestamp, event_type, artifact_type, file_path, process_path, process_name FROM events WHERE event_type <> ? AND (file_path <> '' OR process_path <> '' OR process_name <> '')`, model.EventPowerShellScript)
	if err != nil {
		t.Fatal(err)
	}
	var evs []model.Event
	meta := map[string]string{}
	for rows.Next() {
		var e model.Event
		var ts string
		if err := rows.Scan(&e.ID, &e.Host, &ts, &e.EventType, &e.ArtifactType, &e.FilePath, &e.ProcessPath, &e.ProcessName); err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
		meta[e.ID] = e.Host + " " + ts + " " + e.ArtifactType + "/" + e.EventType + " " + e.FilePath + e.ProcessPath
	}
	rows.Close()
	type out struct {
		Finding string
		Pivots  []TargetPivot
		Matches map[string][]string
	}
	var all []out
	for _, f := range fs {
		tg := ContainmentTargets(f)
		if len(tg) == 0 {
			continue
		}
		ps := PivotContainmentTargets(tg, evs, 20)
		o := out{Finding: f.Title, Pivots: ps, Matches: map[string][]string{}}
		hit, skipped := 0, 0
		for _, p := range ps {
			if p.Skipped != "" {
				skipped++
			}
			if p.Total > 0 {
				hit++
				for _, id := range p.EventIDs {
					o.Matches[p.Target] = append(o.Matches[p.Target], meta[id])
				}
			}
		}
		t.Logf("[pivot] %s: %d named events scanned, %d targets with >=1 exact-basename match, %d skipped as generic", f.Title, len(evs), hit, skipped)
		all = append(all, o)
	}
	if dir := os.Getenv("TRACEFALL_EDR_REAL_OUT"); dir != "" {
		b, _ := json.MarshalIndent(all, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "real-target-pivot-db.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func parseExpect(s string) map[string]int {
	out := map[string]int{}
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if n, err := strconv.Atoi(v); ok && err == nil {
			out[strings.ToUpper(strings.TrimSpace(k))] = n
		}
	}
	return out
}

func loadSnapshotScripts(t *testing.T, path string) []model.Event {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT id, timestamp, host, event_type, event_id, artifact_type, command_line, extra_json FROM events WHERE event_type = ?`, model.EventPowerShellScript)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var ts, extra string
		if err := rows.Scan(&e.ID, &ts, &e.Host, &e.EventType, &e.EventID, &e.ArtifactType, &e.CommandLine, &extra); err != nil {
			t.Fatal(err)
		}
		e.Timestamp, _ = time.Parse(time.RFC3339Nano, ts)
		if err := json.Unmarshal([]byte(extra), &e.Extra); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func checkReal(t *testing.T, label string, evs []model.Event, expect map[string]int) []model.Finding {
	t.Helper()
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Timestamp.Before(evs[j].Timestamp) })
	blocks := ReassembleScriptBlocks(evs)
	status := map[string]int{}
	multi := 0
	for _, b := range blocks {
		status[b.Status]++
		if len(b.Parts) > 1 {
			multi++
		}
	}
	t.Logf("[%s] %d script-block events -> %d blocks (%d multi-part), status %v", label, len(evs), len(blocks), multi, status)

	fs := edrContainmentActivity{}.Evaluate(evs)
	type rec struct {
		Title, Severity, Confidence string
		FirstSeen, LastSeen         time.Time
		Supporting                  int
		Targets                     []string
		Description                 string
	}
	var dump []rec
	got := map[string]int{}
	for _, f := range fs {
		tg := ContainmentTargets(f)
		t.Logf("[%s] %s | %s/%s | %s..%s | %d events | %d targets", label, f.Title, f.Severity, f.Confidence, fmtTime(f.FirstSeen), fmtTime(f.LastSeen), len(f.SupportingEvents), len(tg))
		dump = append(dump, rec{f.Title, f.Severity, f.Confidence, f.FirstSeen, f.LastSeen, len(f.SupportingEvents), tg, f.Description})
		for k := range expect {
			if len(tg) > 0 && strings.Contains(strings.ToUpper(f.Title), k) {
				got[k] += len(tg)
			}
		}
	}
	for k, want := range expect {
		if got[k] != want {
			t.Errorf("[%s] host %s: %d unique targets, want %d", label, k, got[k], want)
		}
	}
	if dir := os.Getenv("TRACEFALL_EDR_REAL_OUT"); dir != "" {
		b, _ := json.MarshalIndent(dump, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "real-findings-"+label+".json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return fs
}
