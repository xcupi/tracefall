package api

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"tracefall/internal/ad1/ad1gen"
	"tracefall/internal/model"
)

// When two files in an AD1 without embedded hashes share identical content,
// both start as "discovered". Once import detects the duplicate SHA-256 and
// skips the second file with "duplicate content already imported in this
// collection", its persisted import_status must become "duplicate" (never
// left behind as "discovered"), so API queries, coverage counts and the
// dashboard UI all report it honestly.
func TestDuplicateSkippedAtImportPersistsDuplicateStatusAndRendersInUI(t *testing.T) {
	mux := newTestRouter(t)
	c := mustCreateCase(t, mux, "Duplicate import status")

	// Deliberately no embedded MD5/SHA1 so both files start as "discovered".
	img := buildAD1(t, `E:\`, []ad1gen.File{
		{Path: "EvtxECmd/first_EvtxECmd_Output.csv", Data: []byte(bruteForceCSV)},
		{Path: "EvtxECmd/second_EvtxECmd_Output.csv", Data: []byte(bruteForceCSV)},
	})
	rec := uploadAD1(t, mux, c.ID, img, "dup-no-hash.ad1")
	if rec.Code != http.StatusOK {
		t.Fatalf("upload AD1: status %d, body %s", rec.Code, rec.Body.String())
	}
	var disc DiscoverResult
	mustDecode(t, rec, &disc)
	if len(disc.SourceFiles) != 2 {
		t.Fatalf("got %d source files, want 2", len(disc.SourceFiles))
	}
	first, ok := sourceFileByPath(disc.SourceFiles, "EvtxECmd/first_EvtxECmd_Output.csv")
	if !ok || first.ImportStatus != model.SourceFileDiscovered {
		t.Fatalf("first file = %+v, want discovered", first)
	}
	second, ok := sourceFileByPath(disc.SourceFiles, "EvtxECmd/second_EvtxECmd_Output.csv")
	if !ok || second.ImportStatus != model.SourceFileDiscovered {
		t.Fatalf("second file = %+v, want discovered", second)
	}

	// Import both in one batch: first succeeds, second is skipped as duplicate.
	impRec := doJSON(t, mux, "POST", "/api/cases/"+c.ID+"/evidence/"+disc.Collection.ID+"/import",
		map[string][]string{"source_file_ids": {first.ID, second.ID}}, nil)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import: status %d, body %s", impRec.Code, impRec.Body.String())
	}
	var imp ImportResult
	mustDecode(t, impRec, &imp)
	if len(imp.Imported) != 1 || imp.Imported[0].ID != first.ID {
		t.Fatalf("imported = %+v, want only first (%s)", imp.Imported, first.ID)
	}
	if len(imp.Skipped) != 1 || imp.Skipped[0].SourceFileID != second.ID ||
		imp.Skipped[0].Reason != "duplicate content already imported in this collection" {
		t.Fatalf("skipped = %+v, want second skipped as duplicate", imp.Skipped)
	}

	// Persisted status in GET /sources must now be "duplicate", not "discovered".
	sfs := listSourceFiles(t, mux, c.ID)
	secondAfter, ok := sourceFileByPath(sfs, "EvtxECmd/second_EvtxECmd_Output.csv")
	if !ok {
		t.Fatal("second file missing from /sources")
	}
	if secondAfter.ImportStatus != model.SourceFileDuplicate {
		t.Fatalf("second file import_status = %q, want %q", secondAfter.ImportStatus, model.SourceFileDuplicate)
	}

	// Coverage counts must reflect 1 imported, 1 duplicate, 0 not_imported.
	cov := computeCoverage(sfs)
	if cov.Imported != 1 || cov.Duplicates != 1 || cov.NotImported != 0 {
		t.Fatalf("coverage = %+v, want imported=1 duplicates=1 not_imported=0", cov)
	}

	// Verify the dashboard JS renders the updated source file as Duplicate
	// (disabled checkbox, not selectable as supported).
	t.Run("ui", func(t *testing.T) {
		sfJSON, err := json.Marshal(secondAfter)
		if err != nil {
			t.Fatal(err)
		}
		src := appJS(t)
		js := `const assert = require('node:assert/strict');
const esc = (s) => s === null || s === undefined ? "" : String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const EVIDENCE_STATUS_LABELS = {` + strings.TrimPrefix(functionBodyOrConst(t, string(src), "const EVIDENCE_STATUS_LABELS = {"), "const EVIDENCE_STATUS_LABELS = {") + `};
const SOURCE_FILE_STATUS_LABELS = {` + strings.TrimPrefix(functionBodyOrConst(t, string(src), "const SOURCE_FILE_STATUS_LABELS = {"), "const SOURCE_FILE_STATUS_LABELS = {") + `};
const partialSourceBadge = () => "";
function evidenceStatusValue(` + memoryUIFn(t, src, "function evidenceStatusValue(") + `
function evidenceStatusBadge(` + memoryUIFn(t, src, "function evidenceStatusBadge(") + `
const f = ` + string(sfJSON) + `;
assert.equal(f.import_status, "duplicate");
assert.equal(evidenceStatusValue(f), "duplicate");
const badge = evidenceStatusBadge(f);
assert.match(badge, /Duplicate/);
assert.doesNotMatch(badge, /ok-badge/);
assert.equal(SOURCE_FILE_STATUS_LABELS[f.import_status], "duplicate in this batch");
console.log("duplicate status ui ok");`
		out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "duplicate status ui ok") {
			t.Fatalf("UI assertion failed: %v\n%s", err, out)
		}
	})
}
