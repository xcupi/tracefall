package api

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

// memoryUIFn extracts one function's source from app.js.
//
// functionBody finds the next "\nfunction ", which is wrong for a one-line
// helper that sits above a const block: it swallows the block. The
// functions here all end with a "}" in column zero, so that is the
// boundary. The extracted text is concatenated after the declaration's
// own prefix, exactly as functionBody is used elsewhere.
func memoryUIFn(t *testing.T, src []byte, decl string) string {
	t.Helper()
	start := bytes.Index(src, []byte(decl))
	if start < 0 {
		t.Fatalf("%q not found in app.js; update this test", decl)
	}
	rest := src[start+len(decl):]
	end := bytes.Index(rest, []byte("\n}"))
	if end < 0 {
		t.Fatalf("%q has no closing brace in app.js", decl)
	}
	return string(rest[:end+2])
}

// The native memory event types are strings fixed by the memory contract.
// The UI must name them and file them under a category, or a timeline row
// falls back to the raw internal string and the "Other" bucket.
func TestUI_MemoryNativeEventTypesHaveLabelsAndCategories(t *testing.T) {
	src := appJS(t)
	labels := map[string]string{
		"memory_image_coverage":   "Memory image coverage",
		"memory_string_indicator": "String indicator in memory",
		"memory_command_fragment": "Command fragment in memory",
		"memory_evtx_record":      "Carved event log record",
		"memory_pe_header":        "PE header in memory",
	}
	for typ, label := range labels {
		if !strings.Contains(string(src), "  "+typ+`: "`+label+`"`) {
			t.Errorf("%s lacks the readable label %q in app.js", typ, label)
		}
		if !strings.Contains(string(src), "  "+typ+`: "other",`) {
			t.Errorf("%s lacks an explicit timeline category in app.js", typ)
		}
	}

	js := `const assert=require('node:assert/strict');
const EVENT_TYPE_LABELS = {` + strings.TrimPrefix(functionBodyOrConst(t, string(src), "const EVENT_TYPE_LABELS = {"), "const EVENT_TYPE_LABELS = {") + `};
function eventTypeLabel(` + memoryUIFn(t, src, "function eventTypeLabel(") + `
const EVENT_CATEGORIES = {` + strings.TrimPrefix(functionBodyOrConst(t, string(src), "const EVENT_CATEGORIES = {"), "const EVENT_CATEGORIES = {") + `};
function eventCategory(` + memoryUIFn(t, src, "function eventCategory(") + `
assert.equal(eventTypeLabel("memory_image_coverage"), "Memory image coverage");
assert.equal(eventTypeLabel("memory_evtx_record"), "Carved event log record");
assert.equal(eventTypeLabel("process_create"), "process_create");
for (const t of ["memory_image_coverage","memory_string_indicator","memory_command_fragment","memory_evtx_record","memory_pe_header"]) {
  assert.equal(eventCategory({event_type:t}), "other", t+" must not read as execution or network activity");
}
console.log("memory native labels ok");`
	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "memory native labels ok") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// "from memory" and "carved" are provenance badges, and the timeline row
// must actually carry them: a reviewer has to be able to tell a native
// memory observation from a row parsed out of a log file on disk.
func TestUI_MemoryNativeProvenanceBadgesRenderOnTheRow(t *testing.T) {
	src := appJS(t)
	js := `const assert=require('node:assert/strict');
const esc = (s) => s === null || s === undefined ? "" : String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
function memoryProvenanceBadges(` + memoryUIFn(t, src, "function memoryProvenanceBadges(") + `
const native = { extra: { native_scanner: "memscan@1" } };
assert.match(memoryProvenanceBadges(native), />from memory</);
assert.doesNotMatch(memoryProvenanceBadges(native), />carved</);
const carved = { extra: { native_scanner: "memscan@1", carved_from_memory: "true" } };
assert.match(memoryProvenanceBadges(carved), />from memory</);
assert.match(memoryProvenanceBadges(carved), />carved</);
assert.equal(memoryProvenanceBadges({ extra: {} }), "");
assert.equal(memoryProvenanceBadges({}), "");
assert.equal(memoryProvenanceBadges(null), "");

const EVENT_TYPE_LABELS = { memory_evtx_record: "Carved event log record" };
function eventTypeLabel(t) { return EVENT_TYPE_LABELS[t] || t; }
const EVENT_CATEGORIES = { memory_evtx_record: "other" };
function eventCategory(e) { return EVENT_CATEGORIES[e.event_type] || "other"; }
const EVENT_CATEGORY_LABELS = { other: "Other" };
function categoryBadge(cat) { return "<span class=\"badge status category-"+esc(cat)+"\">"+esc(EVENT_CATEGORY_LABELS[cat]||cat)+"</span>"; }
const NO_TIMESTAMP_LABEL = "No timestamp";
function isNoTimestamp(ts) { return !ts; }
function fmtTime(ts) { return ts; }
function eventTimeCell(e) { return isNoTimestamp(e.timestamp) ? esc(NO_TIMESTAMP_LABEL) : esc(fmtTime(e.timestamp)); }
function severityBadge() { return ""; }
function techChips() { return ""; }
function maxSeverity() { return ""; }
function techniquesForFindings() { return []; }
function artifactLabel(s) { return s; }
function collectionBadge() { return ""; }
function detailCell(v) { return esc(v); }
function eventDetailValue(e) { return (e.extra && e.extra.indicator) || ""; }
function rowForEvent(` + memoryUIFn(t, src, "function rowForEvent(") + `
const ev = { id: "e1", timestamp: "2026-01-02T03:04:05Z", event_type: "memory_evtx_record",
  artifact_type: "memory_analysis", collection_id: "col-1", host: "HOST",
  extra: { native_scanner: "memscan@1", carved_from_memory: "true" } };
const html = rowForEvent(ev, [], []);
assert.match(html, /Carved event log record/);
assert.match(html, />from memory</);
assert.match(html, />carved</);
const disk = { id: "e2", timestamp: "2026-01-02T03:04:05Z", event_type: "logon_failure", artifact_type: "windows_event_log", extra: {} };
const diskHTML = rowForEvent(disk, [], []);
assert.doesNotMatch(diskHTML, /from memory/);
assert.doesNotMatch(diskHTML, />carved</);
console.log("memory native badges ok");`
	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "memory native badges ok") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A partial memory image is a coverage limit, not a benign finding. The
// collection card must show the warning the server recorded, escaped, and
// must show nothing when no warning was recorded.
func TestUI_MemoryCollectionCardShowsCoverageWarning(t *testing.T) {
	src := appJS(t)
	js := `const assert=require('node:assert/strict');
const esc = (s) => s === null || s === undefined ? "" : String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
function collectionCoverageWarning(` + memoryUIFn(t, src, "function collectionCoverageWarning(") + `
function renderCollectionCoverageWarning(` + memoryUIFn(t, src, "function renderCollectionCoverageWarning(") + `
assert.equal(renderCollectionCoverageWarning({}), "");
assert.equal(renderCollectionCoverageWarning({ coverage_warning: "   " }), "");
const html = renderCollectionCoverageWarning({ coverage_warning: "image <truncated> at 9.42 GiB; absence is not evidence" });
assert.match(html, /Memory image coverage warning/);
assert.match(html, /role="note"/);
assert.match(html, /image &lt;truncated&gt; at 9\.42 GiB/);
assert.doesNotMatch(html, /<truncated>/);
console.log("memory coverage warning ok");`
	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "memory coverage warning ok") {
		t.Fatalf("%v\n%s", err, out)
	}

	body := memoryUIFn(t, src, "function renderCollectionsList(")
	if !strings.Contains(body, "renderCollectionCoverageWarning(col)") {
		t.Error("renderCollectionsList does not render the memory coverage warning on the collection card")
	}
}
