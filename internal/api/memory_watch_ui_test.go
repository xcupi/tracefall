package api

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUI_MemoryWatchFormAndCardRendering(t *testing.T) {
	src := appJS(t)
	js := `const assert = require('node:assert/strict');
const esc = (s) => s === null || s === undefined ? "" : String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const fmtBytes = (n) => n + " B";
const MEMORY_WATCH_PHASE_LABELS = {` + strings.TrimPrefix(functionBodyOrConst(t, string(src), "const MEMORY_WATCH_PHASE_LABELS = {"), "const MEMORY_WATCH_PHASE_LABELS = {") + `};
function memoryWatchPhaseLabel(` + memoryUIFn(t, src, "function memoryWatchPhaseLabel(") + `
function memoryWatchIsTerminal(` + memoryUIFn(t, src, "function memoryWatchIsTerminal(") + `
function memoryWatchHashLine(` + memoryUIFn(t, src, "function memoryWatchHashLine(") + `
function renderMemoryWatchForm(` + memoryUIFn(t, src, "function renderMemoryWatchForm(") + `
function buildMemoryWatchPayload(` + memoryUIFn(t, src, "function buildMemoryWatchPayload(") + `
function renderMemoryWatchCard(` + memoryUIFn(t, src, "function renderMemoryWatchCard(") + `

let captured = null;
async function api(path, opts) {
  captured = { path, opts };
  return { id: "w-1", path: JSON.parse(opts.body).path, phase: "waiting_for_writer" };
}
async function submitMemoryWatch(` + memoryUIFn(t, src, "async function submitMemoryWatch(") + `

(async () => {
  // 1. Form renders all required fields and escapes caseId against XSS.
  const formHtml = renderMemoryWatchForm('case-"<script>alert(1)</script>');
  assert.match(formHtml, /id="memory-watch-form"/);
  assert.match(formHtml, /id="memory-watch-path"/);
  assert.match(formHtml, /id="memory-watch-sha256"/);
  assert.match(formHtml, /id="memory-watch-md5"/);
  assert.match(formHtml, /id="memory-watch-sha1"/);
  assert.match(formHtml, /id="memory-watch-stable-minutes"/);
  assert.match(formHtml, /id="memory-watch-auto-analyze"/);
  assert.match(formHtml, /id="memory-watch-submit"/);
  assert.doesNotMatch(formHtml, /<script>alert\(1\)<\/script>/);
  assert.match(formHtml, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);

  // 2. Payload validation and normalization.
  assert.ok(buildMemoryWatchPayload({ path: "   " }).error, "blank path must fail validation");
  assert.ok(buildMemoryWatchPayload({ path: "/ev/a.raw", stable_minutes: "0" }).error, "zero stable_minutes must fail");
  assert.ok(buildMemoryWatchPayload({ path: "/ev/a.raw", stable_minutes: "-2" }).error, "negative stable_minutes must fail");
  assert.ok(buildMemoryWatchPayload({ path: "/ev/a.raw", stable_minutes: "1.5" }).error, "fractional stable_minutes must fail");

  const built = buildMemoryWatchPayload({
    path: "  /evidence/host.raw  ",
    expected_sha256: "  " + "a".repeat(64) + "  ",
    expected_md5: "",
    expected_sha1: "  " + "b".repeat(40) + "  ",
    stable_minutes: "15",
    auto_analyze: false,
  });
  assert.equal(built.error, undefined);
  assert.deepEqual(built.payload, {
    path: "/evidence/host.raw",
    stable_minutes: 15,
    auto_analyze: false,
    expected_sha256: "a".repeat(64),
    expected_sha1: "b".repeat(40),
  });
  assert.equal("expected_md5" in built.payload, false, "empty optional hash must be omitted");

  // 3. Submit posts to POST /cases/{id}/memory-watch with X-Tracefall-Client header.
  const res = await submitMemoryWatch("case-42", built.payload);
  assert.equal(res.phase, "waiting_for_writer");
  assert.equal(captured.path, "/cases/case-42/memory-watch");
  assert.equal(captured.opts.method, "POST");
  assert.equal(captured.opts.headers["X-Tracefall-Client"], "dashboard");
  assert.deepEqual(JSON.parse(captured.opts.body), built.payload);

  // 4. Active watch card rendering & XSS safety.
  const activeCard = renderMemoryWatchCard({
    id: 'w-"<img onerror=alert(1)>',
    path: '/evidence/<script>x</script>.raw',
    phase: "hashing",
    stable_minutes: 15,
    bytes_read: 512,
    bytes_total: 1024,
    message: 'reading <b>image</b>',
    expected_sha256: "a".repeat(64),
    auto_analyze: true,
  });
  assert.match(activeCard, /hashing/);
  assert.match(activeCard, /512 B of 1024 B read/);
  assert.match(activeCard, /memory-watch-cancel-btn/);
  assert.doesNotMatch(activeCard, /<script>x<\/script>/);
  assert.doesNotMatch(activeCard, /<img onerror=alert\(1\)>/);
  assert.doesNotMatch(activeCard, /<b>image<\/b>/);

  // 5. Terminal watch card hides cancel button.
  const doneCard = renderMemoryWatchCard({
    id: "w-done",
    path: "/evidence/host.raw",
    phase: "done",
    stable_minutes: 15,
    auto_analyze: true,
  });
  assert.match(doneCard, /done/);
  assert.doesNotMatch(doneCard, /memory-watch-cancel-btn/);

  console.log("memory watch ui ok");
})().catch((e) => { console.error(e); process.exit(1); });`

	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "memory watch ui ok") {
		t.Fatalf("memory watch UI assertion failed: %v\n%s", err, out)
	}
}

func TestUI_MemoryWatchFormMountedAndRendersRealAPIPayload(t *testing.T) {
	src := string(appJS(t))
	for _, want := range []string{
		"${renderMemoryWatchForm(caseId)}",
		"wireMemoryWatchForm(caseId",
		"/memory-watch",
		`"X-Tracefall-Client"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js missing %q", want)
		}
	}

	// Create a real watch via POST /api/cases/{id}/memory-watch with X-Tracefall-Client
	// and verify renderMemoryWatchCard renders the exact API JSON response.
	svc := newTestService(t)
	mux := routerFor(svc)
	c, err := svc.CreateCase("watch UI payload", "")
	if err != nil {
		t.Fatal(err)
	}
	imgPath := filepath.Join(t.TempDir(), "host.raw")
	if err := os.WriteFile(imgPath, []byte("not-yet-complete"), 0o644); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"path":            imgPath,
		"expected_sha256": strings.Repeat("c", 64),
		"stable_minutes":  10,
		"auto_analyze":    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := watchHTTP(t, mux, "POST", "/api/cases/"+c.ID+"/memory-watch", string(body), "dashboard")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST memory-watch: status %d, body %s", rec.Code, rec.Body.String())
	}

	srcBytes := appJS(t)
	js := `const assert = require('node:assert/strict');
const esc = (s) => s === null || s === undefined ? "" : String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const fmtBytes = (n) => n + " B";
const MEMORY_WATCH_PHASE_LABELS = {` + strings.TrimPrefix(functionBodyOrConst(t, src, "const MEMORY_WATCH_PHASE_LABELS = {"), "const MEMORY_WATCH_PHASE_LABELS = {") + `};
function memoryWatchPhaseLabel(` + memoryUIFn(t, srcBytes, "function memoryWatchPhaseLabel(") + `
function memoryWatchIsTerminal(` + memoryUIFn(t, srcBytes, "function memoryWatchIsTerminal(") + `
function memoryWatchHashLine(` + memoryUIFn(t, srcBytes, "function memoryWatchHashLine(") + `
function renderMemoryWatchCard(` + memoryUIFn(t, srcBytes, "function renderMemoryWatchCard(") + `
const watch = ` + rec.Body.String() + `;
const html = renderMemoryWatchCard(watch);
assert.match(html, /Memory image watch/);
assert.match(html, /waiting for writer/);
assert.match(html, /stable window: 10 minute\(s\)/);
assert.match(html, /expected SHA-256 c{64}/);
assert.match(html, /memory-watch-cancel-btn/);
console.log("real watch payload ui ok");`
	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "real watch payload ui ok") {
		t.Fatalf("real watch payload UI assertion failed: %v\n%s", err, out)
	}
}
