package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/report"
)

// buildSyntheticSubsetZip zips a chosen set of relative paths from
// testdata/synthetic_case so batch-upload tests can submit distinct evidence
// packages that belong to the same host and incident window.
func buildSyntheticSubsetZip(t *testing.T, relPaths []string) []byte {
	t.Helper()
	root := filepath.Join("..", "..", "testdata", "synthetic_case")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, rel := range relPaths {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read fixture %s: %v", rel, err)
		}
		fw, err := zw.Create(rel)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func verifyStoredReportBundle(t *testing.T, mux http.Handler, caseID, wantBundleSHA string) map[string][]byte {
	t.Helper()
	rec := rawGet(t, mux, "/api/cases/"+caseID+"/report/latest")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /report/latest: %d %s", rec.Code, rec.Body.String())
	}
	gotSHA := sha(rec.Body.Bytes())
	if wantBundleSHA != "" && gotSHA != wantBundleSHA {
		t.Fatalf("stored report SHA-256 = %s, want %s", gotSHA, wantBundleSHA)
	}
	files := unzip(t, rec.Body.Bytes())
	for _, name := range []string{"report.html", "manifest.json", "timeline.csv", "findings.csv"} {
		if len(files[name]) == 0 {
			t.Fatalf("report bundle missing %s", name)
		}
	}
	var list []report.File
	for n, d := range files {
		list = append(list, report.File{Name: n, Data: d})
	}
	if mm, err := report.Verify(files["manifest.json"], list); err != nil || len(mm) != 0 {
		t.Fatalf("report bundle failed verification: err=%v mismatches=%+v", err, mm)
	}
	return files
}

func TestPipeline_AutoUploadToVerifiedReportEndToEnd(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Auto Upload Report")
	zipBytes := buildKAPEZip(t)

	u := initUpload(t, mux, c.ID, "kape-bundle.zip", zipBytes, true)
	sendInChunks(t, mux, c.ID, u.ID, zipBytes, 3)
	if rec := completeUpload(t, mux, c.ID, u.ID); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}

	rec, job := enqueue(t, mux, c.ID, map[string]any{"upload_id": u.ID, "analyze": true})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enqueue: %d %s", rec.Code, rec.Body.String())
	}
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded || done.Stage != model.StageComplete {
		t.Fatalf("job = %+v", done)
	}
	if done.Result["analyzed"] != true {
		t.Fatalf("expected analyzed=true, got %+v", done.Result)
	}
	if num(done.Result, "findings") == 0 || num(done.Result, "events") == 0 {
		t.Fatalf("expected findings and events, got %+v", done.Result)
	}
	reportFile, _ := done.Result["report_file"].(string)
	reportSHA, _ := done.Result["report_sha256"].(string)
	if reportFile == "" || reportSHA == "" {
		t.Fatalf("expected report_file and report_sha256, got %+v", done.Result)
	}
	wantHTML := "/api/cases/" + c.ID + "/report.html"
	wantZip := "/api/cases/" + c.ID + "/report.zip"
	wantPDF := "/api/cases/" + c.ID + "/report.pdf"
	if done.Result["report_html_path"] != wantHTML || done.Result["report_zip_path"] != wantZip || done.Result["report_pdf_path"] != wantPDF {
		t.Fatalf("unexpected report paths: %+v", done.Result)
	}
	if done.Result["ai_status"] != PipelineAISkippedUnconfigured || done.Result["ai_insight_added"] != false {
		t.Fatalf("unexpected AI status when unconfigured: %+v", done.Result)
	}
	if done.Result["ai_review_status"] != PipelineAISkippedUnconfigured || done.Result["ai_review_insight_added"] == true {
		t.Fatalf("unexpected AI review status when unconfigured: %+v", done.Result)
	}

	files := verifyStoredReportBundle(t, mux, c.ID, reportSHA)
	if !strings.Contains(string(files["report.html"]), "Auto Upload Report") {
		t.Error("stored report.html does not name the case")
	}
	if htmlRec := rawGet(t, mux, wantHTML); htmlRec.Code != http.StatusOK || !strings.Contains(htmlRec.Body.String(), "Auto Upload Report") {
		t.Fatalf("GET %s failed: %d", wantHTML, htmlRec.Code)
	}
	if zipRec := rawGet(t, mux, wantZip); zipRec.Code != http.StatusOK {
		t.Fatalf("GET %s failed: %d", wantZip, zipRec.Code)
	}
}

func TestPipeline_AutoEnrichWithFakeLLMAndPseudonymization(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Auto Enrich")

	stub := newLLMStub(t, svc, false)
	stub.answer = func(user string) (int, string) {
		h := hostTokRe.FindString(user)
		u := userTokRe.FindString(user)
		if h == "" {
			h = "[HOST_1]"
		}
		if u == "" {
			u = "[USER_1]"
		}
		if strings.Contains(user, "BOUNDED PARSED CASE REVIEW:") {
			return http.StatusOK, chatBody(
				"gap | Additional script-block telemetry is not recorded on " + h + " for the " + u + " execution window. [F1, K1]\n" +
					"next_check | Review surrounding persistence artifacts on " + h + " for follow-on activity. [F2, E1]")
		}
		return http.StatusOK, chatBody(
			u + " launched suspicious activity on " + h + " matching the deterministic detections. [F1, E1]\n" +
				"Persistence and execution artifacts corroborate the primary finding. [F2]")
	}

	// Raise egress to pseudonymized before running the autonomous pipeline.
	if rec := doJSON(t, mux, "PUT", "/api/cases/"+c.ID+"/egress", map[string]string{"level": "pseudonymized"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("set egress: %d %s", rec.Code, rec.Body.String())
	}

	zipBytes := buildKAPEZip(t)
	u := initUpload(t, mux, c.ID, "kape-enrich.zip", zipBytes, true)
	sendInChunks(t, mux, c.ID, u.ID, zipBytes, 2)
	if rec := completeUpload(t, mux, c.ID, u.ID); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}

	rec, job := enqueue(t, mux, c.ID, map[string]any{"upload_id": u.ID})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enqueue: %d %s", rec.Code, rec.Body.String())
	}
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded || done.Stage != model.StageComplete {
		t.Fatalf("job = %+v", done)
	}
	if done.Result["ai_status"] != PipelineAIAdded || done.Result["ai_insight_added"] != true {
		t.Fatalf("expected ai_status=added ai_insight_added=true, got %+v", done.Result)
	}
	if done.Result["ai_review_status"] != PipelineAIAdded || done.Result["ai_review_insight_added"] != true {
		t.Fatalf("expected ai_review_status=added ai_review_insight_added=true, got %+v", done.Result)
	}
	if stub.count() != 2 {
		t.Fatalf("expected 2 outbound LLM calls (narrative + case review), got %d", stub.count())
	}
	stub.mu.Lock()
	reqs := append([]llmReq(nil), stub.reqs...)
	stub.mu.Unlock()
	for i, rq := range reqs {
		sentLower := strings.ToLower(string(rq.Raw))
		for _, rawVal := range []string{"wkstn-042", "jdoe"} {
			if strings.Contains(sentLower, rawVal) {
				t.Fatalf("raw identifying value %q leaked to fake LLM payload #%d: %s", rawVal, i+1, rq.User)
			}
		}
		if !hostTokRe.MatchString(rq.User) {
			t.Errorf("expected pseudonymized host token in LLM payload #%d, got: %s", i+1, rq.User)
		}
	}

	reportSHA, _ := done.Result["report_sha256"].(string)
	files := verifyStoredReportBundle(t, mux, c.ID, reportSHA)
	html := string(files["report.html"])
	if !strings.Contains(html, "launched suspicious activity on") {
		t.Error("expected validated AI narrative sentence to be included in generated report Appendix E")
	}
	if !strings.Contains(html, "<h3>Appendix F") || !strings.Contains(html, "Additional script-block telemetry is not recorded on") {
		t.Error("expected validated Additional AI Case Review commentary to be included in generated report Appendix F")
	}
}

func TestPipeline_AutoEnrichLLMErrorIsNonFatalAndReportStillGenerated(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Auto Enrich HTTP 500")

	stub := newLLMStub(t, svc, false)
	stub.answer = func(string) (int, string) {
		return http.StatusInternalServerError, `{"error":{"message":"upstream failure"}}`
	}
	if rec := doJSON(t, mux, "PUT", "/api/cases/"+c.ID+"/egress", map[string]string{"level": "pseudonymized"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("set egress: %d %s", rec.Code, rec.Body.String())
	}

	zipBytes := buildKAPEZip(t)
	u := initUpload(t, mux, c.ID, "kape-err.zip", zipBytes, true)
	sendInChunks(t, mux, c.ID, u.ID, zipBytes, 2)
	if rec := completeUpload(t, mux, c.ID, u.ID); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}

	_, job := enqueue(t, mux, c.ID, map[string]any{"upload_id": u.ID})
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded || done.Stage != model.StageComplete {
		t.Fatalf("pipeline must succeed even when LLM returns HTTP 500: %+v", done)
	}
	if done.Result["ai_status"] != PipelineAIFailedNonFatal || done.Result["ai_insight_added"] != false {
		t.Fatalf("expected ai_status=failed_nonfatal ai_insight_added=false, got %+v", done.Result)
	}
	if done.Result["ai_review_status"] != PipelineAIFailedNonFatal || done.Result["ai_review_insight_added"] == true {
		t.Fatalf("expected ai_review_status=failed_nonfatal, got %+v", done.Result)
	}
	reportFile, _ := done.Result["report_file"].(string)
	reportSHA, _ := done.Result["report_sha256"].(string)
	if reportFile == "" || reportSHA == "" {
		t.Fatalf("deterministic report must still be generated when LLM fails: %+v", done.Result)
	}
	verifyStoredReportBundle(t, mux, c.ID, reportSHA)
}

func TestPipeline_AutoEnrichNoAdditionalInsightIsNonFatal(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Auto Enrich No Insight")

	stub := newLLMStub(t, svc, false)
	stub.answer = func(string) (int, string) {
		return http.StatusOK, chatBody("No additional insight beyond deterministic findings.")
	}
	if rec := doJSON(t, mux, "PUT", "/api/cases/"+c.ID+"/egress", map[string]string{"level": "pseudonymized"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("set egress: %d %s", rec.Code, rec.Body.String())
	}

	_, job := enqueue(t, mux, c.ID, map[string]any{"local_path": synthPath})
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	if done.Result["ai_status"] != PipelineAINoAdditionalInsight || done.Result["ai_insight_added"] != false {
		t.Fatalf("expected no_additional_insight, got %+v", done.Result)
	}
	if done.Result["ai_review_status"] != PipelineAINoAdditionalInsight || done.Result["ai_review_insight_added"] == true {
		t.Fatalf("expected ai_review_status=no_additional_insight, got %+v", done.Result)
	}
	reportSHA, _ := done.Result["report_sha256"].(string)
	files := verifyStoredReportBundle(t, mux, c.ID, reportSHA)
	if strings.Contains(string(files["report.html"]), "Appendix F") {
		t.Fatal("Appendix F must be omitted when case review added no additional insight")
	}
}

func TestPipeline_AutoEnrichRespectsEgressNoneAndMakesZeroLLMCalls(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Auto Enrich Egress None")

	stub := newLLMStub(t, svc, false) // remote provider; default case egress is "none"

	_, job := enqueue(t, mux, c.ID, map[string]any{"local_path": synthPath, "include_ai": true})
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	if done.Result["ai_status"] != PipelineAISkippedEgress || done.Result["ai_insight_added"] != false {
		t.Fatalf("expected skipped_egress, got %+v", done.Result)
	}
	if done.Result["ai_review_status"] != PipelineAISkippedEgress || done.Result["ai_review_insight_added"] == true {
		t.Fatalf("expected ai_review_status=skipped_egress, got %+v", done.Result)
	}
	if stub.count() != 0 {
		t.Fatalf("remote LLM was called %d times despite egress=none", stub.count())
	}
	reportSHA, _ := done.Result["report_sha256"].(string)
	verifyStoredReportBundle(t, mux, c.ID, reportSHA)
}

func TestPipeline_MultiEvidenceBatchUploadCorrelatesWithinCaseAndIsolatesAcrossCases(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)

	// Build two separate evidence archives for the same host (WKSTN-042):
	//   - Archive 1: Security EVTX logon + Office -> PowerShell process execution
	//   - Archive 2: PowerShell/Sysmon follow-on + Prefetch + Registry Run keys
	// Both archives identify WKSTN-042, and span distinct artifact types
	// (windows_event_log + prefetch + registry), so uploading both in one batch
	// produces 2 collections and cross-collection correlations inside Case A.
	evtxRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "synthetic_case", "EvtxECmd", "20260115_090000_EvtxECmd_Output.csv"))
	if err != nil {
		t.Fatal(err)
	}
	pecmdRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "synthetic_case", "PECmd", "20260115_090000_PECmd_Output.csv"))
	if err != nil {
		t.Fatal(err)
	}
	recmdRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "synthetic_case", "RECmd", "20260115_090000_RECmd_Batch_RunKeys_Output.csv"))
	if err != nil {
		t.Fatal(err)
	}
	evtxLines := strings.Split(strings.TrimSpace(string(evtxRaw)), "\n")
	if len(evtxLines) < 8 {
		t.Fatalf("unexpected fixture line count: %d", len(evtxLines))
	}
	part1CSV := strings.Join(evtxLines[:5], "\n") + "\n"
	part2CSV := evtxLines[0] + "\n" + strings.Join(evtxLines[5:], "\n") + "\n"
	zip1 := buildZipBytes(t, map[string]string{
		"EvtxECmd/20260115_090000_EvtxECmd_Part1_Output.csv": part1CSV,
	})
	zip2 := buildZipBytes(t, map[string]string{
		"EvtxECmd/20260115_090000_EvtxECmd_Part2_Output.csv":   part2CSV,
		"PECmd/20260115_090000_PECmd_Output.csv":               string(pecmdRaw),
		"RECmd/20260115_090000_RECmd_Batch_RunKeys_Output.csv": string(recmdRaw),
	})

	// Case A: upload BOTH evidence packages in one batch pipeline job.
	caseA := mustCreateCase(t, mux, "Project A Multi-Evidence")
	u1 := initUpload(t, mux, caseA.ID, "host-a-evtx.zip", zip1, true)
	sendInChunks(t, mux, caseA.ID, u1.ID, zip1, 2)
	if rec := completeUpload(t, mux, caseA.ID, u1.ID); rec.Code != http.StatusOK {
		t.Fatalf("complete u1: %d %s", rec.Code, rec.Body.String())
	}
	u2 := initUpload(t, mux, caseA.ID, "host-a-artifacts.zip", zip2, true)
	sendInChunks(t, mux, caseA.ID, u2.ID, zip2, 2)
	if rec := completeUpload(t, mux, caseA.ID, u2.ID); rec.Code != http.StatusOK {
		t.Fatalf("complete u2: %d %s", rec.Code, rec.Body.String())
	}

	recA, jobA := enqueue(t, mux, caseA.ID, map[string]any{"upload_ids": []string{u1.ID, u2.ID}, "analyze": true})
	if recA.Code != http.StatusAccepted {
		t.Fatalf("enqueue batch Case A: %d %s", recA.Code, recA.Body.String())
	}
	doneA := waitPipelineJob(t, mux, caseA.ID, jobA.ID)
	if doneA.Status != model.JobSucceeded || doneA.Stage != model.StageComplete {
		t.Fatalf("Case A batch job = %+v", doneA)
	}
	colsA, err := svc.store.ListCollections(caseA.ID)
	if err != nil || len(colsA) != 2 {
		t.Fatalf("Case A collections = %d (err %v), want 2", len(colsA), err)
	}
	rawColIDs, _ := doneA.Result["collection_ids"].([]any)
	if len(rawColIDs) != 2 {
		t.Fatalf("Case A result collection_ids = %+v, want 2", doneA.Result["collection_ids"])
	}
	if num(doneA.Result, "correlations") == 0 || num(doneA.Result, "findings") == 0 {
		t.Fatalf("Case A expected findings and correlations, got %+v", doneA.Result)
	}
	reportSHAA, _ := doneA.Result["report_sha256"].(string)
	verifyStoredReportBundle(t, mux, caseA.ID, reportSHAA)

	// Verify cross-collection correlation happened INSIDE Case A.
	eventsA, err := svc.store.ListEvents(caseA.ID)
	if err != nil || len(eventsA) == 0 {
		t.Fatalf("Case A events: %d err=%v", len(eventsA), err)
	}
	evColA := make(map[string]string, len(eventsA))
	for _, ev := range eventsA {
		evColA[ev.ID] = ev.CollectionID
	}
	corrsA, err := svc.store.ListCorrelations(caseA.ID)
	if err != nil || len(corrsA) == 0 {
		t.Fatalf("Case A correlations: %d err=%v", len(corrsA), err)
	}
	crossCollectionFound := false
	for _, cr := range corrsA {
		seenCols := map[string]bool{}
		for _, eid := range cr.EventIDs {
			cid, ok := evColA[eid]
			if !ok {
				t.Fatalf("Case A correlation %s references unknown event %s", cr.ID, eid)
			}
			seenCols[cid] = true
		}
		if len(seenCols) >= 2 {
			crossCollectionFound = true
		}
	}
	if !crossCollectionFound {
		t.Fatal("expected at least one correlation in Case A spanning events from BOTH uploaded evidence collections")
	}

	// Case B: upload the EXACT SAME overlapping host/user/timestamp evidence
	// into a separate project and prove strict cross-project isolation.
	caseB := mustCreateCase(t, mux, "Project B Separate")
	uB1 := initUpload(t, mux, caseB.ID, "host-b-evtx.zip", zip1, true)
	sendInChunks(t, mux, caseB.ID, uB1.ID, zip1, 1)
	if rec := completeUpload(t, mux, caseB.ID, uB1.ID); rec.Code != http.StatusOK {
		t.Fatalf("complete uB1: %d %s", rec.Code, rec.Body.String())
	}
	uB2 := initUpload(t, mux, caseB.ID, "host-b-artifacts.zip", zip2, true)
	sendInChunks(t, mux, caseB.ID, uB2.ID, zip2, 1)
	if rec := completeUpload(t, mux, caseB.ID, uB2.ID); rec.Code != http.StatusOK {
		t.Fatalf("complete uB2: %d %s", rec.Code, rec.Body.String())
	}
	recB, jobB := enqueue(t, mux, caseB.ID, map[string]any{"upload_ids": []string{uB1.ID, uB2.ID}})
	if recB.Code != http.StatusAccepted {
		t.Fatalf("enqueue batch Case B: %d %s", recB.Code, recB.Body.String())
	}
	doneB := waitPipelineJob(t, mux, caseB.ID, jobB.ID)
	if doneB.Status != model.JobSucceeded {
		t.Fatalf("Case B batch job = %+v", doneB)
	}

	// Re-analyze Case A now that Case B also exists with identical host/user/timestamps.
	if _, err := svc.AnalyzeCase(caseA.ID); err != nil {
		t.Fatalf("re-analyze Case A: %v", err)
	}

	eventsB, err := svc.store.ListEvents(caseB.ID)
	if err != nil || len(eventsB) == 0 {
		t.Fatalf("Case B events: %d err=%v", len(eventsB), err)
	}
	evSetA := make(map[string]bool, len(eventsA))
	for _, ev := range eventsA {
		evSetA[ev.ID] = true
	}
	evSetB := make(map[string]bool, len(eventsB))
	for _, ev := range eventsB {
		evSetB[ev.ID] = true
		if evSetA[ev.ID] {
			t.Fatalf("event ID %s collides across Case A and Case B", ev.ID)
		}
	}

	assertCaseOnlyReferencesOwnEvents := func(label, caseID string, own, other map[string]bool) {
		t.Helper()
		corrs, err := svc.store.ListCorrelations(caseID)
		if err != nil || len(corrs) == 0 {
			t.Fatalf("%s correlations: %d err=%v", label, len(corrs), err)
		}
		for _, cr := range corrs {
			if cr.CaseID != caseID {
				t.Fatalf("%s correlation %s has wrong case_id %q", label, cr.ID, cr.CaseID)
			}
			for _, eid := range cr.EventIDs {
				if other[eid] || !own[eid] {
					t.Fatalf("%s correlation %s leaked cross-case event %s", label, cr.ID, eid)
				}
			}
		}
		findings, err := svc.store.ListFindings(caseID)
		if err != nil || len(findings) == 0 {
			t.Fatalf("%s findings: %d err=%v", label, len(findings), err)
		}
		for _, f := range findings {
			if f.CaseID != caseID {
				t.Fatalf("%s finding %s has wrong case_id %q", label, f.ID, f.CaseID)
			}
			for _, eid := range f.SupportingEvents {
				if other[eid] || !own[eid] {
					t.Fatalf("%s finding %s leaked cross-case event %s", label, f.ID, eid)
				}
			}
		}
	}

	assertCaseOnlyReferencesOwnEvents("Case A", caseA.ID, evSetA, evSetB)
	assertCaseOnlyReferencesOwnEvents("Case B", caseB.ID, evSetB, evSetA)
}

func TestUpload_MultipartAutoAnalyzeTriggersAutonomousPipeline(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Multipart Auto Pipeline")

	zip1 := buildSyntheticSubsetZip(t, []string{"EvtxECmd/20260115_090000_EvtxECmd_Output.csv"})
	zip2 := buildSyntheticSubsetZip(t, []string{"PECmd/20260115_090000_PECmd_Output.csv"})

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	p1, err := mw.CreateFormFile("file", "part1.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = p1.Write(zip1)
	p2, err := mw.CreateFormFile("file", "part2.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = p2.Write(zip2)
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("POST", "/api/cases/"+c.ID+"/evidence?auto_analyze=1", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /evidence?auto_analyze=1: %d %s", rec.Code, rec.Body.String())
	}
	var job jobView
	if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded || done.Result["analyzed"] != true {
		t.Fatalf("job = %+v", done)
	}
	cols, _ := svc.store.ListCollections(c.ID)
	if len(cols) != 2 {
		t.Fatalf("expected 2 collections from multipart auto_analyze batch, got %d", len(cols))
	}
	reportSHA, _ := done.Result["report_sha256"].(string)
	verifyStoredReportBundle(t, mux, c.ID, reportSHA)
}

func TestPipeline_AutoEnrichDisableAndLocalAndBatchValidation(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)

	// 1. Local loopback LLM runs automatically when include_ai is omitted,
	//    and is skipped cleanly ("skipped_disabled") when include_ai=false.
	stub := newLLMStub(t, svc, true)
	stub.answer = func(user string) (int, string) {
		h := hostTokRe.FindString(user)
		if h == "" {
			h = "[HOST_1]"
		}
		return http.StatusOK, chatBody("Local model summarized activity on " + h + ". [F1]")
	}

	cDisabled := mustCreateCase(t, mux, "AI Disabled")
	_, jobDis := enqueue(t, mux, cDisabled.ID, map[string]any{"local_path": synthPath, "include_ai": false})
	doneDis := waitPipelineJob(t, mux, cDisabled.ID, jobDis.ID)
	if doneDis.Status != model.JobSucceeded || doneDis.Result["ai_status"] != PipelineAISkippedDisabled || doneDis.Result["ai_insight_added"] != false || doneDis.Result["ai_review_status"] != PipelineAISkippedDisabled {
		t.Fatalf("expected skipped_disabled, got %+v", doneDis)
	}
	if stub.count() != 0 {
		t.Fatalf("local LLM called %d times despite include_ai=false", stub.count())
	}

	cLocal := mustCreateCase(t, mux, "Local LLM Auto")
	_, jobLoc := enqueue(t, mux, cLocal.ID, map[string]any{"local_path": synthPath})
	doneLoc := waitPipelineJob(t, mux, cLocal.ID, jobLoc.ID)
	if doneLoc.Status != model.JobSucceeded || doneLoc.Result["ai_status"] != PipelineAIAdded || doneLoc.Result["ai_insight_added"] != true || doneLoc.Result["ai_review_status"] != PipelineAIAdded || doneLoc.Result["ai_review_insight_added"] != true {
		t.Fatalf("expected local LLM auto-enrich added for both narrative and review, got %+v", doneLoc)
	}
	if stub.count() != 2 {
		t.Fatalf("expected 2 local LLM calls (narrative + case review), got %d", stub.count())
	}

	// 2. Batch upload_ids validation: duplicates, mixed modes, and cross-case uploads are rejected.
	c1 := mustCreateCase(t, mux, "Batch Validate 1")
	c2 := mustCreateCase(t, mux, "Batch Validate 2")
	payload := []byte("0123456789")
	u1 := initUpload(t, mux, c1.ID, "a.zip", payload, false)
	sendInChunks(t, mux, c1.ID, u1.ID, payload, 1)
	completeUpload(t, mux, c1.ID, u1.ID)
	u2 := initUpload(t, mux, c2.ID, "b.zip", payload, false)
	sendInChunks(t, mux, c2.ID, u2.ID, payload, 1)
	completeUpload(t, mux, c2.ID, u2.ID)

	if rec, _ := enqueue(t, mux, c1.ID, map[string]any{"upload_ids": []string{u1.ID, u1.ID}}); rec.Code != http.StatusBadRequest {
		t.Errorf("duplicate upload_ids: status %d, want 400", rec.Code)
	}
	if rec, _ := enqueue(t, mux, c1.ID, map[string]any{"upload_id": u1.ID, "upload_ids": []string{u1.ID}}); rec.Code != http.StatusBadRequest {
		t.Errorf("mixed upload_id + upload_ids: status %d, want 400", rec.Code)
	}
	if rec, _ := enqueue(t, mux, c1.ID, map[string]any{"upload_ids": []string{u1.ID, u2.ID}}); rec.Code != http.StatusNotFound {
		t.Errorf("cross-case upload in batch: status %d, want 404", rec.Code)
	}
	// Verify u1 was NOT consumed by the rejected batch request.
	st, err := svc.store.GetUploadSession(u1.ID)
	if err != nil || st.Status != model.UploadComplete {
		t.Fatalf("u1 status after rejected batch = %q (err=%v), want complete", st.Status, err)
	}
}

func TestPipeline_AutoEnrichCaseReviewNoAdditionalInsightOmitsAppendixF(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Case Review No Additional Insight")

	stub := newLLMStub(t, svc, false)
	stub.answer = func(user string) (int, string) {
		if strings.Contains(user, "BOUNDED PARSED CASE REVIEW:") {
			return http.StatusOK, chatBody("NO_ADDITIONAL_INSIGHT")
		}
		h := hostTokRe.FindString(user)
		if h == "" {
			h = "[HOST_1]"
		}
		return http.StatusOK, chatBody("Cross-artifact execution on " + h + " links the primary findings. [F1, E1]")
	}
	if rec := doJSON(t, mux, "PUT", "/api/cases/"+c.ID+"/egress", map[string]string{"level": "pseudonymized"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("set egress: %d %s", rec.Code, rec.Body.String())
	}

	_, job := enqueue(t, mux, c.ID, map[string]any{"local_path": synthPath})
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded || done.Stage != model.StageComplete {
		t.Fatalf("job = %+v", done)
	}
	if done.Result["ai_status"] != PipelineAIAdded || done.Result["ai_insight_added"] != true {
		t.Fatalf("expected narrative added, got %+v", done.Result)
	}
	if done.Result["ai_review_status"] != PipelineAINoAdditionalInsight || done.Result["ai_review_insight_added"] == true {
		t.Fatalf("expected ai_review_status=no_additional_insight and ai_review_insight_added=false, got %+v", done.Result)
	}
	if stub.count() != 2 {
		t.Fatalf("expected 2 LLM calls, got %d", stub.count())
	}

	reportSHA, _ := done.Result["report_sha256"].(string)
	files := verifyStoredReportBundle(t, mux, c.ID, reportSHA)
	html := string(files["report.html"])
	if !strings.Contains(html, "<h3>Appendix E") {
		t.Error("expected Appendix E to remain present when narrative added insight")
	}
	if strings.Contains(html, "Appendix F") {
		t.Fatal("Appendix F must be completely omitted when Case Review replied NO_ADDITIONAL_INSIGHT")
	}
}

func TestPipeline_AutoEnrichCaseReviewHTTP500IsNonFatal(t *testing.T) {
	svc := newTestService(t)
	svc.pipe.poll = 10 * time.Millisecond
	mux := routerFor(svc)
	startWorker(t, svc)
	c := mustCreateCase(t, mux, "Case Review HTTP 500")

	stub := newLLMStub(t, svc, false)
	stub.answer = func(user string) (int, string) {
		if strings.Contains(user, "BOUNDED PARSED CASE REVIEW:") {
			return http.StatusInternalServerError, `{"error":{"message":"upstream review outage"}}`
		}
		h := hostTokRe.FindString(user)
		if h == "" {
			h = "[HOST_1]"
		}
		return http.StatusOK, chatBody("Correlated detections observed on " + h + ". [F1]")
	}
	if rec := doJSON(t, mux, "PUT", "/api/cases/"+c.ID+"/egress", map[string]string{"level": "pseudonymized"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("set egress: %d %s", rec.Code, rec.Body.String())
	}

	_, job := enqueue(t, mux, c.ID, map[string]any{"local_path": synthPath})
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded || done.Stage != model.StageComplete {
		t.Fatalf("pipeline must succeed even when Case Review returns HTTP 500: %+v", done)
	}
	if done.Result["ai_status"] != PipelineAIAdded || done.Result["ai_insight_added"] != true {
		t.Fatalf("expected narrative added, got %+v", done.Result)
	}
	if done.Result["ai_review_status"] != PipelineAIFailedNonFatal || done.Result["ai_review_insight_added"] == true {
		t.Fatalf("expected ai_review_status=failed_nonfatal, got %+v", done.Result)
	}
	reportSHA, _ := done.Result["report_sha256"].(string)
	files := verifyStoredReportBundle(t, mux, c.ID, reportSHA)
	if strings.Contains(string(files["report.html"]), "Appendix F") {
		t.Fatal("Appendix F must be omitted when Case Review failed with HTTP 500")
	}
}
