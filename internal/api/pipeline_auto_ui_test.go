package api

import (
	"os/exec"
	"strings"
	"testing"
)

func TestUI_AutonomousUploadAndReportReadyRendering(t *testing.T) {
	node := requireNode(t)
	src := appJS(t)
	s := string(src)

	// 1. Default autonomous upload + multi-file selection + drag-and-drop contracts.
	for _, want := range []string{
		`id="upload-auto-analyze" checked`,
		`id="upload-file" multiple`,
		`id="upload-dropzone"`,
		`generate forensic report`,
		`upload_ids`,
		`analyze: true`,
		`renderCaseDetail(caseId`,
		`enrich:`,
		`report:`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("app.js missing autonomous upload/report contract %q", want)
		}
	}

	// 2. Execute the real JS pipeline renderers in Node.js and verify
	//    stage rendering, report links, AI status badges, batch counts, and esc(...) safety.
	js := `const assert = require('node:assert/strict');
function fmtCount(n) { return String(n ?? 0); }
`
	extractConst := func(decl, endTok string) string {
		start := strings.Index(s, decl)
		if start < 0 {
			t.Fatalf("%q not found in app.js", decl)
		}
		rest := s[start:]
		end := strings.Index(rest, endTok)
		if end < 0 {
			t.Fatalf("%q missing closing %q in app.js", decl, endTok)
		}
		return rest[:end+len(endTok)]
	}
	js += "\n" + extractConst("const PIPELINE_STAGE_LABELS =", "\n};") + "\n"
	js += "\n" + extractConst("const PIPELINE_STAGE_ORDER =", "\n];") + "\n"
	for _, decl := range []string{
		"function esc(",
		"function uploadStep(",
		"function safeReportPath(",
		"function renderPipelineAIStatus(",
		"function renderPipelinePanel(",
		"function renderPipelineOutcome(",
	} {
		js += "\n" + decl + memoryUIFn(t, src, decl) + "\n"
	}

	js += `
// Stage panel renders enrich and report stages cleanly.
const enrichHtml = renderPipelinePanel({
  stage: "enrich",
  attempts: 1,
  cancel_requested: false,
  progress: { stage: "enrich", items_total: 2, items_done: 1 }
}, "");
assert.ok(enrichHtml.includes("Drafting optional pseudonymized AI narrative summary"), "enrich label missing");
assert.ok(enrichHtml.includes("AI Summary"), "enrich stage strip missing");

const reportStageHtml = renderPipelinePanel({
  stage: "report",
  attempts: 1,
  cancel_requested: false,
  progress: { stage: "report" }
}, "");
assert.ok(reportStageHtml.includes("Generating forensic report bundle"), "report stage label missing");

// Completed job renders HTML, ZIP, PDF links, SHA-256, batch collections, and AI badge.
const okHtml = renderPipelineOutcome({
  case_id: "case-123",
  status: "succeeded",
  stage: "complete",
  attempts: 1,
  result: {
    collection_id: "col-1",
    collection_ids: ["col-1", "col-2"],
    files_imported: 7,
    files_skipped: 0,
    files_failed: 0,
    events: 42,
    analyzed: true,
    findings: 5,
    correlations: 3,
    ai_status: "added",
    ai_insight_added: true,
    report_file: "report-20260115T090000Z.zip",
    report_sha256: "abcdef0123456789",
    report_html_path: "/api/cases/case-123/report.html",
    report_zip_path: "/api/cases/case-123/report.zip",
    report_pdf_path: "/api/cases/case-123/report.pdf"
  }
});
assert.ok(okHtml.includes("Forensic Report Ready"), "Report Ready heading missing");
assert.ok(okHtml.includes('href="/api/cases/case-123/report.html"'), "HTML report link missing");
assert.ok(okHtml.includes('href="/api/cases/case-123/report.zip"'), "ZIP report link missing");
assert.ok(okHtml.includes('href="/api/cases/case-123/report.pdf"'), "PDF report link missing");
assert.ok(okHtml.includes("AI summary included"), "AI added badge missing");
assert.ok(okHtml.includes("2 evidence collection(s) discovered"), "batch collection count missing");
assert.ok(okHtml.includes("abcdef0123456789"), "report SHA-256 missing");

// Non-fatal AI failure still shows deterministic report links and non-fatal badge.
const nonFatalHtml = renderPipelineOutcome({
  case_id: "case-123",
  status: "succeeded",
  stage: "complete",
  attempts: 1,
  result: {
    files_imported: 5,
    events: 20,
    analyzed: true,
    findings: 2,
    correlations: 1,
    ai_status: "failed_nonfatal",
    ai_insight_added: false,
    report_file: "report-ok.zip",
    report_sha256: "112233",
    report_html_path: "/api/cases/case-123/report.html",
    report_zip_path: "/api/cases/case-123/report.zip",
    report_pdf_path: "/api/cases/case-123/report.pdf"
  }
});
assert.ok(nonFatalHtml.includes("AI unavailable (non-fatal)"), "non-fatal AI badge missing");
assert.ok(nonFatalHtml.includes('href="/api/cases/case-123/report.zip"'), "deterministic ZIP link missing on AI failure");

// XSS & unsafe URI protection via esc(...) and safeReportPath(...).
const xssHtml = renderPipelineOutcome({
  case_id: "case-safe",
  status: "succeeded",
  stage: "complete",
  attempts: 1,
  result: {
    files_imported: 1,
    events: 1,
    analyzed: true,
    findings: 1,
    correlations: 0,
    ai_status: "<img src=x onerror=alert(1)>",
    ai_insight_added: false,
    report_file: "<script>alert(1)</script>.zip",
    report_sha256: "\"><script>alert(2)</script>",
    report_html_path: "javascript:alert(3)",
    report_zip_path: "/api/cases/case-safe/report.zip",
    report_pdf_path: "https://evil.example/p.pdf"
  }
});
assert.ok(!xssHtml.includes("<script>"), "unescaped <script> rendered in outcome HTML");
assert.ok(!xssHtml.includes("<img src=x"), "unescaped <img> rendered in AI status");
assert.ok(!xssHtml.includes("javascript:alert"), "unsafe javascript: URI accepted as report link");
assert.ok(!xssHtml.includes("https://evil.example"), "external URL accepted as report link");
assert.ok(xssHtml.includes("&lt;script&gt;alert(1)&lt;/script&gt;.zip"), "report_file was not HTML-escaped");
assert.ok(xssHtml.includes('href="/api/cases/case-safe/report.html"'), "unsafe report_html_path did not fall back to safe case route");
`

	cmd := exec.Command(node, "-e", js)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node UI assertion failed: %v\n%s", err, string(out))
	}
}
