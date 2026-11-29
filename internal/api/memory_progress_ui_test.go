package api

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// The evidence list is where an analyst looks during a multi-hour hash. This
// test renders the REAL payload of a case whose memory pass is held mid-read,
// through the dashboard's own renderCollectionsList, and asserts the card the
// API produces is actually a progress card -- with a bar, a percentage and
// the measured byte counts -- not a collection row.
func TestUI_PendingMemoryScanCardShowsProgressBar(t *testing.T) {
	waitForMemoryScanGrace(t, 0)
	svc := newTestService(t)
	mux := routerFor(svc)
	c, err := svc.CreateCase("pending card", "")
	if err != nil {
		t.Fatal(err)
	}

	const size = int64(4) << 20
	img := sparseMemoryImage(t, size, [2]int64{0, 1 << 20})
	g := useGatedMemoryImage(t, img)

	type outcome struct {
		res DiscoverResult
		err error
	}
	discovered := make(chan outcome, 1)
	go func() {
		res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
		discovered <- outcome{res, err}
	}()
	var out outcome
	select {
	case out = <-discovered:
	case <-time.After(30 * time.Second):
		t.Fatal("discovery did not return while the pass was held")
	}
	if out.err != nil {
		t.Fatal(out.err)
	}
	select {
	case <-g.first:
	case <-time.After(10 * time.Second):
		t.Fatal("the coverage pass never attempted a read")
	}
	g.permits <- struct{}{} // one 1 MiB block

	var payload string
	waitForCondition(t, 15*time.Second, "the evidence payload to report one read block", func() bool {
		rec := rawGet(t, mux, "/api/cases/"+c.ID+"/evidence")
		if rec.Code != http.StatusOK {
			return false
		}
		var cards []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &cards); err != nil || len(cards) != 1 {
			return false
		}
		p, ok := cards[0]["pending_scan"].(map[string]any)
		if !ok {
			return false
		}
		read, _ := p["bytes_read"].(float64)
		if read != float64(1<<20) {
			return false
		}
		payload = rec.Body.String()
		return true
	})
	if payload == "" {
		t.Fatal("no evidence payload was captured")
	}

	src := appJS(t)
	for _, want := range []string{`data-pending-scan`, `wirePendingScanRefresh(caseId`} {
		if !strings.Contains(string(src), want) {
			t.Errorf("app.js does not contain %q", want)
		}
	}

	js := `const assert=require('node:assert/strict'); const fmtDate = s => String(s || "");`
	for _, decl := range []string{
		"function esc(", "function fmtBytes(", "function pendingMemoryScanInfo(",
		"function scanPhaseLabel(", "function scanETALabel(",
		"function renderPendingMemoryScanCard(", "function renderCollectionsList(",
	} {
		js += "\n" + decl + memoryUIFn(t, src, decl)
	}
	js += `
const SOURCE_TYPE_LABELS = {memory_image: "Memory image"};
const FAILED_COLLECTION_NOTE = "";
const payload = ` + payload + `;
const html = renderCollectionsList("case-id", payload);
assert.match(html, /Pending memory scan/);
assert.match(html, /role="progressbar"/);
assert.match(html, /progress-fill/);
assert.match(html, /width:25%/);
assert.match(html, /1\.0 MB of 4\.0 MB read/);
assert.ok(!html.includes("Collection #1"), "a pending scan must not be numbered as a collection");
assert.match(html, /No collection row exists yet/);

const failed = renderCollectionsList("case-id", [{
  collection_id: "plan-2", source_type: "memory_image", ingestion_status: "failed",
  original_filename: "/evidence/host.raw", created_at: "2026-11-14T00:00:00Z",
  pending_scan: {
    collection_id: "plan-2", path: "/evidence/host.raw", phase: "failed",
    error: "input/output error at block 1", bytes_read: 0, bytes_total: 0,
    percent: -1, eta_seconds: -1, started_at: "2026-11-14T00:00:00Z"
  }
}]);
assert.match(failed, /Memory scan failed/);
assert.match(failed, /input\/output error/);
console.log("pending memory scan card rendered with a progress bar");`

	outBytes, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("card render assertion: %v\n%s", err, outBytes)
	}
	if !strings.Contains(string(outBytes), "pending memory scan card rendered") {
		t.Fatal("node assertions did not execute")
	}
	t.Log(strings.TrimSpace(string(outBytes)))

	// Leave no pass running: the scan must complete into the normal card.
	g.releaseAll()
	waitForCondition(t, 60*time.Second, "the collection row after the card was rendered", func() bool {
		col, err := svc.store.GetCollection(out.res.Collection.ID)
		return err == nil && col.ArchiveHash != ""
	})
	cards := getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	if len(cards) != 1 {
		t.Fatalf("evidence after completion = %v", cards)
	}
	if _, pending := cards[0]["pending_scan"]; pending {
		t.Error("the completed scan is still a pending card")
	}
	if got := stringField(t, cards[0], "source_type"); got != model.SourceTypeMemoryImage {
		t.Errorf("source_type = %q", got)
	}
}
