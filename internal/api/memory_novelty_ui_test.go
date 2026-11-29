package api

import (
	"os/exec"
	"strings"
	"testing"
)

// The memory-novelty lens is a separate block in app.js: a badge vocabulary,
// a filter predicate, and a summary renderer for the endpoint's payload. It
// must not share state with the memory progress card owned by another
// developer.
func TestUI_MemoryNoveltyBadgeAndFilter(t *testing.T) {
	src := appJS(t)
	js := `const assert=require('node:assert/strict');
const esc = (s) => s === null || s === undefined ? "" : String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const NOVELTY_STATUS_LABELS = {` + strings.TrimPrefix(functionBodyOrConst(t, string(src), "const NOVELTY_STATUS_LABELS = {"), "const NOVELTY_STATUS_LABELS = {") + `};
function noveltyStatusLabel(` + memoryUIFn(t, src, "function noveltyStatusLabel(") + `
function noveltyStatusBadge(` + memoryUIFn(t, src, "function noveltyStatusBadge(") + `
function noveltyMatchesFilter(` + memoryUIFn(t, src, "function noveltyMatchesFilter(") + `
function renderMemoryNoveltySummary(` + memoryUIFn(t, src, "function renderMemoryNoveltySummary(") + `
function memoryNoveltyPanel(` + memoryUIFn(t, src, "function memoryNoveltyPanel(") + `
assert.equal(noveltyStatusLabel("memory_only"), "Memory-only");
assert.match(noveltyStatusBadge("memory_only"), /Memory-only/);
assert.match(noveltyStatusBadge("memory_only"), /novelty-memory_only/);
assert.equal(noveltyStatusBadge(""), "");
assert.equal(noveltyMatchesFilter({status:"memory_only"}, "all"), true);
assert.equal(noveltyMatchesFilter({status:"also_on_disk"}, "memory_only"), false);
assert.equal(noveltyMatchesFilter({status:"also_on_disk"}, "also_on_disk"), true);
const data = { memory_only: [
  {kind:"process", status:"memory_only", title:"curl.exe", detail:"no disk record", event_ids:["m1"]},
  {kind:"process", status:"also_on_disk", title:"cmd.exe", detail:"seen on disk", event_ids:["m2"]}
], status_counts:{memory_only:1, also_on_disk:1}, caveat:"ada di memory saat akuisisi" };
const html = renderMemoryNoveltySummary(data, "memory_only");
assert.match(html, /curl\.exe/);
assert.doesNotMatch(html, /cmd\.exe/);
assert.match(html, /ada di memory saat akuisisi/);
assert.match(html, /Memory-only/);
const escaped = renderMemoryNoveltySummary({memory_only:[{kind:"process", status:"memory_only", title:"<script>x</script>", event_ids:[]}]}, "all");
assert.match(escaped, /&lt;script&gt;/);
assert.doesNotMatch(escaped, /<script>x<\/script>/);
assert.equal(memoryNoveltyPanel({source_type:"kape_upload"}), "");
assert.match(memoryNoveltyPanel({source_type:"memory_image", collection_id:"c1"}), /Memory-only findings/);
console.log("memory novelty ui ok");`
	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "memory novelty ui ok") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The panel must be mounted only on memory collection cards, and the JS must
// call the endpoint with the collection id -- a badge vocabulary that nothing
// renders is not a feature.
func TestUI_MemoryNoveltyPanelIsMountedOnMemoryCollections(t *testing.T) {
	src := string(appJS(t))
	if !strings.Contains(src, "${memoryNoveltyPanel(col)}") {
		t.Error("renderCollectionsList does not mount the memory novelty panel")
	}
	if !strings.Contains(src, "wireMemoryNovelty(caseId") {
		t.Error("the collections view does not wire the memory novelty panel")
	}
	if !strings.Contains(src, "/memory-novelty?memory_collection=") {
		t.Error("the UI never calls the memory-novelty endpoint")
	}
}
