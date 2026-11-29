package api

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestGlobalSearchUI_HTMLStructureAndAccessibility(t *testing.T) {
	htmlBytes, err := os.ReadFile("../web/static/index.html")
	if err != nil {
		t.Fatalf("reading index.html: %v", err)
	}
	html := string(htmlBytes)

	required := []string{
		`id="global-search-trigger"`,
		`aria-haspopup="dialog"`,
		`aria-controls="global-search-modal"`,
		`<kbd class="global-search-kbd">Ctrl K</kbd>`,
		`id="global-search-modal"`,
		`role="dialog"`,
		`aria-modal="true"`,
		`aria-label="Search case"`,
		`id="global-search-input"`,
		`type="search"`,
		`id="global-search-close"`,
		`id="global-search-tabs"`,
		`id="global-search-results"`,
		`id="global-search-footer"`,
	}
	for _, needle := range required {
		if !strings.Contains(html, needle) {
			t.Errorf("index.html missing required global search markup: %q", needle)
		}
	}
}

func TestGlobalSearchUI_CSSDarkLightAndResponsive(t *testing.T) {
	cssBytes, err := os.ReadFile("../web/static/style.css")
	if err != nil {
		t.Fatalf("reading style.css: %v", err)
	}
	css := string(cssBytes)

	required := []string{
		".global-search-trigger",
		".global-search-backdrop",
		".global-search-dialog",
		".global-search-tabs",
		".global-search-item.is-active",
		".global-search-mark",
		".global-search-footer-btn",
		".search-jump-highlight",
		`:root[data-theme="light"] .global-search-trigger`,
		`:root[data-theme="light"] .global-search-dialog`,
		`:root[data-theme="light"] .global-search-item.is-active`,
		"@media (max-width: 768px)",
		"@media (max-width: 480px)",
	}
	for _, needle := range required {
		if !strings.Contains(css, needle) {
			t.Errorf("style.css missing required global search style rule: %q", needle)
		}
	}
}

func TestGlobalSearchUI_AppJSWiringAndSyntax(t *testing.T) {
	src := string(appJS(t))

	// Static wiring contracts in app.js
	required := []string{
		"const GLOBAL_SEARCH_DEBOUNCE_MS = 180;",
		"new AbortController()",
		"initGlobalSearch()",
		"updateGlobalSearchTrigger()",
		"openGlobalSearch()",
		"closeGlobalSearch()",
		"jumpToCaseFinding(",
		"jumpToCaseTimeline(",
		"jumpToCaseCorrelation(",
		"jumpToCaseEvidenceFile(",
		"applyPendingTimelineJump(",
		"preparePendingFindingPage(",
		"applyPendingFindingJump(",
		"applyPendingCorrelationJump(",
		"consumePendingEvidenceJump(",
		`id="ev-search"`,
		"View all ",
		"matching event",
		"in Timeline",
	}
	for _, needle := range required {
		if !strings.Contains(src, needle) {
			t.Errorf("app.js missing global search wiring: %q", needle)
		}
	}

	// Node syntax check on full app.js
	node := requireNode(t)
	if out, err := exec.Command(node, "--check", "../web/static/app.js").CombinedOutput(); err != nil {
		t.Fatalf("node --check app.js failed: %v\n%s", err, out)
	}
}

func TestGlobalSearchUI_HelpersAndXSSSafetyInNode(t *testing.T) {
	src := appJS(t)
	node := requireNode(t)

	// Extract real functions from app.js and execute behavioral + XSS tests in Node.js.
	var js strings.Builder
	js.WriteString(`const assert = require('node:assert/strict');
const CORR_LABELS = { process_chain: 'Process chain' };
const artifactLabel = (t) => String(t || '');
const eventTypeLabel = (t) => String(t || '');
const fmtTime = (t) => String(t || '');
const GLOBAL_SEARCH_CATEGORIES = [
  { key: 'all', label: 'All' },
  { key: 'findings', label: 'Findings' },
  { key: 'events', label: 'Events' },
  { key: 'correlations', label: 'Correlations' },
  { key: 'files', label: 'Files' },
  { key: 'iocs', label: 'IOCs' },
];
`)
	for _, fn := range []string{
		"esc",
		"globalSearchHighlight",
		"globalSearchFilterCases",
		"globalSearchFlattenResults",
		"globalSearchBuildTabsData",
		"globalSearchRenderTabs",
		"globalSearchRenderResultItem",
	} {
		js.WriteString("function " + fn + "(" + functionBody(t, src, "function "+fn+"(") + "\n")
	}

	js.WriteString(`
// 1. Literal case-insensitive highlight + regex metacharacter safety
const hl1 = globalSearchHighlight('C:\\Users\\Alice\\beacon_100%.exe', 'BEACON_100%');
assert.ok(hl1.includes('<mark class="global-search-mark">beacon_100%</mark>'), hl1);

const hlRegex = globalSearchHighlight('price ($100.00) [test]+.*', '($100.00)');
assert.ok(hlRegex.includes('<mark class="global-search-mark">($100.00)</mark>'), hlRegex);

// 2. XSS escaping in highlight and result item rendering
const xss = '<img src=x onerror=alert(1)><script>evil()</script>';
const hlXss = globalSearchHighlight('Found ' + xss + ' here', 'onerror');
assert.ok(!hlXss.includes('<img'), 'unescaped <img> in highlight: ' + hlXss);
assert.ok(!hlXss.includes('<script>'), 'unescaped <script> in highlight: ' + hlXss);
assert.ok(hlXss.includes('&lt;img'), 'expected escaped &lt;img: ' + hlXss);
assert.ok(hlXss.includes('<mark class="global-search-mark">onerror</mark>'), hlXss);

// 3. Flattening, category filtering, and tab count rendering
const sampleData = {
  counts: { findings: 2, events: 145, correlations: 1, files: 1, iocs: 3, total: 152 },
  findings: [{ id: 'f1', severity: 'critical', rule_id: 'r1', title: xss, snippet: 'bad ' + xss }],
  events: [{ id: 'e1', timestamp: '2026-06-15T10:00:00Z', event_type: 'process_create', artifact_type: 'windows_event_log', host: 'WKSTN-1', user: 'alice', process_name: 'cmd.exe', snippet: 'cmd.exe /c ' + xss }],
  correlations: [{ id: 'c1', type: 'process_chain', title: 'Chain ' + xss, snippet: 'desc', first_seen: '2026-06-15T10:00:00Z' }],
  files: [{ id: 'sf1', path: 'logs/' + xss, original_filename: 'evil.evtx', artifact_type: 'windows_event_log', event_count: 10, import_status: 'imported' }],
  iocs: [{ type: 'domain', value: 'evil.example', defanged: 'evil[.]example', count: 4, max_severity: 'high' }],
};

const allFlat = globalSearchFlattenResults(sampleData, 'all');
assert.equal(allFlat.length, 5);
assert.deepEqual(allFlat.map((x) => x.kind), ['findings', 'events', 'correlations', 'files', 'iocs']);

const onlyEvents = globalSearchFlattenResults(sampleData, 'events');
assert.equal(onlyEvents.length, 1);
assert.equal(onlyEvents[0].kind, 'events');

const tabsHtml = globalSearchRenderTabs(sampleData, 'events');
assert.ok(tabsHtml.includes('data-search-cat="all"') && tabsHtml.includes('>152<'), tabsHtml);
assert.ok(tabsHtml.includes('data-search-cat="events"') && tabsHtml.includes('>145<'), tabsHtml);
assert.ok(tabsHtml.includes('class="global-search-tab is-selected" role="tab" aria-selected="true" data-search-cat="events"'), tabsHtml);

// 4. Every result kind renders safely with active class & XSS protection
allFlat.forEach((item, idx) => {
  const html = globalSearchRenderResultItem(item, idx, 0, 'evil');
  assert.ok(!html.includes('<img'), 'unescaped <img> in item ' + item.kind + ': ' + html);
  assert.ok(!html.includes('<script>'), 'unescaped <script> in item ' + item.kind + ': ' + html);
  if (idx === 0) {
    assert.ok(html.includes('is-active') && html.includes('aria-selected="true"'), html);
  } else {
    assert.ok(!html.includes('is-active') && html.includes('aria-selected="false"'), html);
  }
});

// 5. Case list quick filter (home page mode)
const cases = [
  { id: 'c-1', name: 'Ransomware Incident', description: 'DC01 triage', case_status: 'investigating', priority: 'critical' },
  { id: 'c-2', name: 'Phishing Check', description: 'Mailbox review', case_status: 'open', priority: 'low' },
];
const filteredCases = globalSearchFilterCases(cases, 'dc01');
assert.equal(filteredCases.length, 1);
assert.equal(filteredCases[0].id, 'c-1');
const caseHtml = globalSearchRenderResultItem({ kind: 'case', entry: cases[0] }, 0, 0, 'ransom');
assert.ok(caseHtml.includes('Ransom') && caseHtml.includes('global-search-mark'), caseHtml);

console.log('global search UI helper + XSS assertions passed');
`)

	out, err := exec.Command(node, "-e", js.String()).CombinedOutput()
	if err != nil {
		t.Fatalf("Node global search UI test failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "global search UI helper + XSS assertions passed") {
		t.Fatalf("Node assertions did not complete: %s", out)
	}
}
