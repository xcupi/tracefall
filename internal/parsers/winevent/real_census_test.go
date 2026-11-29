package winevent_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"tracefall/internal/evtx"
	"tracefall/internal/model"
	native "tracefall/internal/parsers/evtx"
)

// Real-log tests are env-gated: the case paths and expected per-ID counts are
// never compiled into the repository. The expected counts come from an
// independent byte-record census (internal/evtx Walk), not from the mapping
// under test.
//
//	TRACEFALL_REAL_<NAME>_EVTX       path (required)
//	TRACEFALL_REAL_<NAME>_SHA256     pinned file sha256 (optional but used here)
//	TRACEFALL_REAL_<NAME>_EXPECT     mapped counts, e.g. "131=21,226=9"

func realLogPath(t *testing.T, pathEnv, shaEnv string) string {
	t.Helper()
	path := os.Getenv(pathEnv)
	if path == "" {
		t.Skipf("%s not set", pathEnv)
	}
	if want := strings.ToLower(strings.TrimSpace(os.Getenv(shaEnv))); want != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", pathEnv, err)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("%s sha256 = %s, want %s", path, got, want)
		}
	}
	return path
}

// byteRecordCensus counts every physical record by EventID using the EVTX
// reader directly, and independently checks the provider/channel of every
// record. It returns the counts and the total.
func byteRecordCensus(t *testing.T, path, provider, channel string) (map[int]int, int) {
	t.Helper()
	f, err := evtx.Open(path, evtx.DefaultLimits())
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	counts := map[int]int{}
	total := 0
	stats, err := f.Walk(func(r evtx.Record) error {
		if r.System.Provider != provider {
			t.Fatalf("record %d provider = %q, want %q", r.System.EventRecordID, r.System.Provider, provider)
		}
		if r.System.Channel != channel {
			t.Fatalf("record %d channel = %q, want %q", r.System.EventRecordID, r.System.Channel, channel)
		}
		counts[r.System.EventID]++
		total++
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", path, err)
	}
	if stats.RecordsFailed != 0 || stats.ChunksFailed != 0 {
		t.Fatalf("%s: records_failed=%d chunks_failed=%d, want 0/0", path, stats.RecordsFailed, stats.ChunksFailed)
	}
	if stats.RecordsRead != total {
		t.Fatalf("%s: stats read=%d, walked=%d", path, stats.RecordsRead, total)
	}
	return counts, total
}

func expectedIDCounts(t *testing.T, env string) map[int]int {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv(env))
	if raw == "" {
		t.Fatalf("%s not set", env)
	}
	out := map[int]int{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		idStr, nStr, ok := strings.Cut(part, "=")
		if !ok {
			t.Fatalf("%s: malformed %q", env, part)
		}
		id, err := strconv.Atoi(strings.TrimSpace(idStr))
		if err != nil {
			t.Fatalf("%s: id %q: %v", env, idStr, err)
		}
		n, err := strconv.Atoi(strings.TrimSpace(nStr))
		if err != nil {
			t.Fatalf("%s: count %q: %v", env, nStr, err)
		}
		out[id] = n
	}
	return out
}

// realLogSpec describes one real log and the mapped shape expected of it.
type realLogSpec struct {
	pathEnv, shaEnv, expectEnv string
	provider, channel          string
	defaultType                string
	typeByID                   map[int]string
	allowUser                  map[int]bool
}

// assertRealLogMapped proves, against one real log:
//   - the reader and an independent byte walk agree on every EventID count;
//   - the coverage census records the same counts per ID;
//   - exactly the expected records are mapped, each to the expected type;
//   - the mapped total rises to the sum of the expected per-ID counts;
//   - no record or chunk failed to parse.
func assertRealLogMapped(t *testing.T, spec realLogSpec) {
	t.Helper()
	path := realLogPath(t, spec.pathEnv, spec.shaEnv)
	expect := expectedIDCounts(t, spec.expectEnv)
	census, total := byteRecordCensus(t, path, spec.provider, spec.channel)
	for id, want := range expect {
		if census[id] == 0 {
			t.Errorf("expected mapped id %d has no records in the file", id)
		}
		if want > census[id] {
			t.Errorf("expected mapped id %d count %d exceeds its record count %d", id, want, census[id])
		}
	}

	res, err := native.New().Parse(path)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	cov := res.Coverage
	if cov == nil {
		t.Fatal("parse returned no coverage")
	}
	if cov.RecordsRead != total {
		t.Errorf("coverage records_read=%d, byte census=%d", cov.RecordsRead, total)
	}
	if cov.RecordsFailed != 0 || cov.ChunksFailed != 0 {
		t.Errorf("records_failed=%d chunks_failed=%d, want 0/0", cov.RecordsFailed, cov.ChunksFailed)
	}

	byID := map[int]*model.CoverageEvent{}
	for i := range cov.ByEvent {
		row := &cov.ByEvent[i]
		byID[row.EventID] = row
	}
	gotEvents := map[int]int{}
	for _, e := range res.Events {
		gotEvents[e.EventID]++
		wantType := spec.defaultType
		if spec.typeByID != nil {
			if typ, ok := spec.typeByID[e.EventID]; ok {
				wantType = typ
			}
		}
		if e.EventType != wantType {
			t.Errorf("record %s id %d type = %q, want %q", e.Extra["evtx_record_id"], e.EventID, e.EventType, wantType)
		}
		if e.User != "" && !spec.allowUser[e.EventID] {
			t.Errorf("record %s id %d puts an account on User: %q", e.Extra["evtx_record_id"], e.EventID, e.User)
		}
		if e.Extra["evtx_provider"] != spec.provider || e.Extra["evtx_channel"] != spec.channel {
			t.Errorf("record %s lacks provider/channel provenance", e.Extra["evtx_record_id"])
		}
	}

	ids := make([]int, 0, len(census))
	for id := range census {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	mappedTotal := 0
	for _, id := range ids {
		want := expect[id]
		mappedTotal += want
		if got := gotEvents[id]; got != want {
			t.Errorf("id %d emitted %d events, want %d", id, got, want)
		}
		row := byID[id]
		if row == nil {
			t.Errorf("id %d missing from coverage census", id)
			continue
		}
		if row.Records != census[id] {
			t.Errorf("id %d coverage records=%d, byte census=%d", id, row.Records, census[id])
		}
		if row.Mapped != want {
			t.Errorf("id %d coverage mapped=%d, want %d (records=%d)", id, row.Mapped, want, row.Records)
		}
	}
	if cov.Mapped != mappedTotal {
		t.Errorf("coverage mapped=%d, want %d", cov.Mapped, mappedTotal)
	}
	if cov.Unmapped != total-mappedTotal {
		t.Errorf("coverage unmapped=%d, want %d", cov.Unmapped, total-mappedTotal)
	}
	if len(res.Events) != mappedTotal {
		t.Errorf("emitted events=%d, want %d", len(res.Events), mappedTotal)
	}
	t.Logf("%s: records_read=%d mapped=%d unmapped=%d", path, cov.RecordsRead, cov.Mapped, cov.Unmapped)
}
