package msdb

// Real-file test. It is skipped unless MSDB_REAL_MDF names an extracted
// MSDBData.mdf; the case evidence used for validation is not checked into the
// repository. Run with, for example:
//
//	MSDB_REAL_MDF=/path/to/MSDBData.mdf go test ./internal/parsers/msdb -run TestRealMSDB -v

import (
	"os"
	"strings"
	"testing"

	"tracefall/internal/model"
)

func TestRealMSDB(t *testing.T) {
	path := os.Getenv("MSDB_REAL_MDF")
	if path == "" {
		t.Skip("set MSDB_REAL_MDF to an extracted MSDBData.mdf")
	}
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cov := res.Coverage
	if cov == nil || cov.EmittedEvents == nil {
		t.Fatal("no coverage recorded")
	}
	byType := map[string]int{}
	var names []string
	for _, e := range res.Events {
		byType[e.EventType]++
		if e.EventType == model.EventMSDBJobDefinition {
			names = append(names, e.Extra["job_name"])
		}
	}
	if byType[model.EventMSDBJobDefinition] == 0 || byType[model.EventMSDBJobStep] == 0 || byType[model.EventMSDBJobRun] == 0 {
		t.Fatalf("incomplete event set: %v", byType)
	}
	if cov.RecordsRead == 0 || cov.Undated != len(res.Events) || cov.Mapped != len(res.Events) {
		t.Fatalf("coverage counts: read=%d mapped=%d undated=%d events=%d", cov.RecordsRead, cov.Mapped, cov.Undated, len(res.Events))
	}
	t.Logf("events=%d tables=%d notes=%d", len(res.Events), len(cov.Tables), len(cov.Notes))
	t.Logf("counts: %v", byType)
	t.Logf("jobs (%d): %s", len(names), strings.Join(names, " | "))
	joined := strings.Join(cov.Notes, " | ")
	if !strings.Contains(joined, "MSDBLog.ldf") {
		t.Errorf("coverage does not state the log caveat: %v", cov.Notes)
	}
}
