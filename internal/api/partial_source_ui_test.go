package api

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"tracefall/internal/model"
)

// UI contract for a source whose final record was cut short (a default
// SQL Server trace still being written when the evidence was acquired).
// The import is honest -- every complete record is imported -- but the
// file is NOT complete, and an investigator must be able to see that
// without expanding a dialog and reading to the end of the coverage text.
//
// A real case (redacted) had this shape: import_status "imported", a single
// failed record, and a truncated_tail claim. The numbers below are synthetic.

const partialUIClaim = "PARTIAL: 1000 records imported; the final record was cut short at byte offset 4096; " +
	"67 bytes were not read. The bytes that were read are valid; absence of activity in the unread bytes is not evidence of absence."

// partialUISourceFile builds the measured fixture. The tail claim and its
// historical Notes sentence are both present with a tail, and both absent
// without one, so the test can tell "did not render" from "was never there".
func partialUISourceFile(t *testing.T, withTail bool) string {
	t.Helper()
	notes := []string{"record 2949: column 66 is not in the published column table; kept as a raw value"}
	if withTail {
		notes = append(notes, "partial: 1000 records imported; the final record was cut short at byte offset 4096, so 67 bytes of the file were not read")
	}
	cov := &model.ParseCoverage{
		RecordsRead:   1000,
		Mapped:        1000,
		Undated:       1000,
		RecordsFailed: 1,
		Notes:         notes,
	}
	if withTail {
		cov.TruncatedTail = &model.TruncatedTail{Records: 1000, StartOffset: 4096, BytesUnread: 67}
	}
	sf := model.SourceFile{
		ID:               "6d6a6b05-d0fe-4b84-92bf-bd6f0c6d6d3c",
		OriginalFilename: "log_857.trc",
		Path:             "Program Files/Microsoft SQL Server/MSSQL16.INST01/MSSQL/Log/log_857.trc",
		ArtifactType:     "sql_trace_file",
		ImportStatus:     model.SourceFileImported,
		EventCount:       1000,
		ParseCoverage:    cov,
	}
	raw, err := json.Marshal(sf)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// partialUIHarness concatenates the real functions from app.js with just
// enough constants stubbed to call them, then runs body under node. The
// functions are the ones that render a source's status or coverage.
func partialUIHarness(t *testing.T, body string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node unavailable")
	}
	src := appJS(t)
	js := `const assert=require('node:assert/strict');
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const artifactLabel=s=>String(s||''), fmtCount=n=>String(n??0), fmtTime=s=>String(s||''), fmtBytes=n=>String(n??0), collectionLabel=s=>String(s||'');
const PRIORITY_LABELS={},EVIDENCE_STATUS_LABELS={imported:'Imported',failed:'Parse error',duplicate:'Duplicate',importing:'Importing',supported:'Supported (not imported)',unsupported:'Unsupported'};
const SOURCE_FILE_STATUS_LABELS={unsupported:'unsupported',duplicate:'duplicate in this batch',imported:'imported',importing:'importing (not evidence until verified)',failed:'failed to parse'};
const LEGACY_UNAVAILABLE='not recorded';
const evidenceStatusValue=f=>f.import_status, capabilityClassification=()=>'', renderCapabilityBoundary=()=>'';
const renderProvenanceCollection=()=>'', renderSourceFileRecords=()=>'', renderAnalysisRunRef=()=>'', sha256Cell=()=>'h', canDelete=()=>false;
`
	for _, name := range []string{
		"parseCoverageText", "noEventNote",
		"evidenceStatusBadge", "evidenceDetails", "renderSourceFileProvenance",
		"renderFindingProvenance", "integrityFileRow", "rowForEvidenceFile",
	} {
		js += "function " + name + "(" + functionBody(t, src, "function "+name+"(") + "\n"
	}
	js += body
	out, err := exec.Command("node", "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("node assertion: %v\n%s", err, out)
	}
	return string(out)
}

func TestUI_PartialSourceStatesTheTruncatedTail(t *testing.T) {
	out := partialUIHarness(t, `const files={partial:`+partialUISourceFile(t, true)+`,full:`+partialUISourceFile(t, false)+`};
const text=parseCoverageText(files.partial.parse_coverage);
assert.ok(text.startsWith(`+jsonString(partialUIClaim)+`),'coverage text must OPEN with the claim: '+text);
assert.ok(text.includes('read=1000'),'the counters must survive: '+text);
assert.ok(text.includes('record 2949'),'an ordinary note must survive: '+text);
assert.equal((text.match(/the final record was cut short/g)||[]).length,1,'the tail sentence is printed twice: '+text);
assert.ok(!text.includes('Coverage not recorded'),text);

const withSentence={
  'source detail':renderSourceFileProvenance({source_file:files.partial,event_count:1000,finding_count:0}),
  'file details':evidenceDetails(files.partial),
  'finding detail':renderFindingProvenance({title:'t',rule_id:'r',supporting_event_count:1,resolved_event_count:1,timestampless_event_count:0,source_files:[files.partial],collections:[],analysis_run_available:false})
};
for(const [name,html] of Object.entries(withSentence)){
  assert.ok(html.includes('PARTIAL: 1000 records imported'),name+' lost the explicit claim: '+html);
  assert.ok(html.includes('badge partial'),name+' lost the partial badge: '+html);
}
const badgeOnly={
  'status badge':evidenceStatusBadge(files.partial),
  'integrity row':integrityFileRow(files.partial),
  'evidence file row':rowForEvidenceFile(files.partial)
};
for(const [name,html] of Object.entries(badgeOnly)){
  assert.ok(html.includes('badge partial'),name+' lost the partial badge: '+html);
}
const status=evidenceStatusBadge(files.partial);
assert.ok(status.includes('Imported'),'the raw import status was replaced: '+status);
assert.ok(status.includes('>partial<'),'the badge does not read partial: '+status);
assert.ok(noEventNote(Object.assign({},files.partial,{event_count:0}),0).includes('PARTIAL: 1000 records imported'),'the zero-event note lost the claim');
console.log('partial claim and badge on every consumer: ok');`)
	if !strings.Contains(out, "partial claim and badge on every consumer: ok") {
		t.Fatalf("node assertions did not run: %s", out)
	}
}

func TestUI_PartialSourceIsNotShownWithoutTheClaim(t *testing.T) {
	out := partialUIHarness(t, `const f=`+partialUISourceFile(t, false)+`;
const text=parseCoverageText(f.parse_coverage);
assert.ok(text.startsWith('read=1000'),'a complete source no longer opens with its counters: '+text);
assert.ok(!text.includes('PARTIAL'),'a complete source invented a truncated tail: '+text);
assert.ok(!/partial/i.test(text),'a complete source says partial somewhere: '+text);
assert.ok(text.includes('record 2949'),'an ordinary note was lost: '+text);
const outputs={
  'status badge':evidenceStatusBadge(f),
  'source detail':renderSourceFileProvenance({source_file:f,event_count:1000,finding_count:0}),
  'file details':evidenceDetails(f),
  'finding detail':renderFindingProvenance({title:'t',rule_id:'r',supporting_event_count:1,resolved_event_count:1,timestampless_event_count:0,source_files:[f],collections:[],analysis_run_available:false}),
  'integrity row':integrityFileRow(f),
  'evidence file row':rowForEvidenceFile(f)
};
for(const [name,html] of Object.entries(outputs)){
  assert.ok(!html.includes('badge partial'),name+' marked a complete source partial: '+html);
  assert.ok(!html.includes('PARTIAL'),name+' stated a truncated tail it does not have: '+html);
  assert.ok(!/partial/i.test(html),name+' says partial somewhere: '+html);
}
console.log('complete source stays complete: ok');`)
	if !strings.Contains(out, "complete source stays complete: ok") {
		t.Fatalf("node assertions did not run: %s", out)
	}
}

func TestUI_PartialSourceRejectsMalformedClaim(t *testing.T) {
	out := partialUIHarness(t, `const broken=[
  {records:1.5,start_offset:5,bytes_unread:2},
  {records:'1000',start_offset:5,bytes_unread:2},
  {records:1000,start_offset:-1,bytes_unread:2},
  {records:1000,start_offset:5,bytes_unread:0},
  {records:9007199254740993,start_offset:5,bytes_unread:2},
  {start_offset:5,bytes_unread:2}
];
for(const t of broken){
  const c={records_read:10,mapped:10,truncated_tail:t};
  const text=parseCoverageText(c);
  assert.ok(!text.includes('PARTIAL'),'malformed claim '+JSON.stringify(t)+' became a partial sentence: '+text);
  assert.ok(!evidenceStatusBadge({import_status:'imported',parse_coverage:c}).includes('badge partial'),'malformed claim '+JSON.stringify(t)+' became a badge');
}
console.log('malformed claims are not measurements: ok');`)
	if !strings.Contains(out, "malformed claims are not measurements: ok") {
		t.Fatalf("node assertions did not run: %s", out)
	}
}

func TestUI_PartialSourceEscapesEvidenceDerivedText(t *testing.T) {
	out := partialUIHarness(t, `const evil={import_status:'imported',parse_coverage:{records_read:1,mapped:1,notes:['<img src=x onerror=alert(1)>'],truncated_tail:{records:1,start_offset:5,bytes_unread:2}}};
const outputs={
  'file details':evidenceDetails(evil),
  'source detail':renderSourceFileProvenance({source_file:evil,event_count:1,finding_count:0})
};
for(const [name,html] of Object.entries(outputs)){
  assert.ok(!html.includes('<img'),name+' left evidence-derived text unescaped: '+html);
  assert.ok(html.includes('&lt;img'),name+' did not escape the note at all: '+html);
  assert.ok(html.includes('badge partial'),name+' lost the badge while escaping: '+html);
}
console.log('partial claim escapes data: ok');`)
	if !strings.Contains(out, "partial claim escapes data: ok") {
		t.Fatalf("node assertions did not run: %s", out)
	}
}

// jsonString quotes a Go string as a JavaScript string literal.
func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}
