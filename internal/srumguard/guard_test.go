package srumguard

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"tracefall/internal/correlate"
	"tracefall/internal/detect"
	"tracefall/internal/investigate"
	"tracefall/internal/model"
	"tracefall/internal/narrative"
	"tracefall/internal/novelty"
)

// bigSent is a counter that, read as a transfer, would be a striking number.
const (
	bigSent = "53687091200"
	bigRecv = "1073741824"
)

var claim = regexp.MustCompile(`(?i)exfil|upload|download|transferr?ed|sent to|destination|remote (host|party|server|address)|stolen|\bleak|staging`)

func srumNetEvents(at time.Time) []model.Event {
	mk := func(i int, typ string, extra map[string]string) model.Event {
		extra["srum_table"] = "{T}"
		return model.Event{
			ID: fmt.Sprintf("srum-%d", i), CaseID: "case01", CollectionID: "col01", SourceFileID: "sf01", Host: "host01", User: "S-1-5-21-1-2-3-1001",
			Timestamp: at.Add(time.Duration(i) * time.Hour), ArtifactType: model.ArtifactSRUM, EventType: typ, ProcessName: "tool.exe",
			SourceReference: fmt.Sprintf("table:{T}#id:%d", i), Extra: extra,
		}
	}
	return []model.Event{
		mk(1, model.EventSRUMNetworkUsage, map[string]string{"bytes_sent": bigSent, "bytes_received": bigRecv, "interface_type_name": "wifi"}),
		mk(2, model.EventSRUMNetworkConnection, map[string]string{"connected_seconds": "86400"}),
		mk(3, model.EventSRUMSDPNetwork, map[string]string{"bytes_in_bound": bigRecv, "bytes_out_bound": bigSent, "bytes_total": "54760833024"}),
	}
}

func isSRUMNet(e model.Event) bool {
	return e.EventType == model.EventSRUMNetworkUsage || e.EventType == model.EventSRUMNetworkConnection || e.EventType == model.EventSRUMSDPNetwork
}

// A case with real process activity of the same program next to the counters:
// every rule and correlation sees both, and none may take the counters in.
func caseEvents() []model.Event {
	at := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)
	ev := srumNetEvents(at)
	ev = append(ev, model.Event{ID: "p1", CaseID: "case01", CollectionID: "col01", SourceFileID: "sf02", Host: "host01", User: "alice", Timestamp: at.Add(30 * time.Minute),
		ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventProcessCreate, ProcessName: "tool.exe", ProcessPath: `C:\Users\alice\tool.exe`,
		CommandLine: `C:\Users\alice\tool.exe --sync`, EventID: 4688, Extra: map[string]string{}})
	return ev
}

func TestNoRuleCorrelationOrInvestigationConsumesSRUMNetworkCounters(t *testing.T) {
	events := caseEvents()
	findings := detect.Run("case01", events)
	corrs := correlate.Run("case01", events)
	invs := investigate.Run("case01", events, findings, corrs)
	for _, f := range findings {
		for _, id := range f.SupportingEvents {
			for _, e := range events {
				if e.ID == id && isSRUMNet(e) {
					t.Errorf("finding %s (%s) cites SRUM network counters %s", f.RuleID, f.Title, id)
				}
			}
		}
		if s := f.Title + " " + f.Description; claim.MatchString(s) || strings.Contains(s, bigSent) {
			t.Errorf("finding %s states a transfer: %q", f.RuleID, s)
		}
	}
	for _, c := range corrs {
		// Audit finding, recorded in docs/srum-coverage.md: the entity correlation
		// groups events by process name across artifact types, so a SRUM row whose
		// application resolved to the same name is listed among them. It reads the
		// name only (never a counter, a direction or an interface) and its sentence
		// says nothing about traffic; the checks below pin that. Every other
		// correlation type must not cite SRUM network rows at all.
		if c.Type == model.CorrelationEntity {
			continue
		}
		for _, id := range c.EventIDs {
			for _, e := range events {
				if e.ID == id && isSRUMNet(e) {
					t.Errorf("correlation %s cites SRUM network counters %s", c.Type, id)
				}
			}
		}
		if s := c.Title + " " + c.Description; claim.MatchString(s) || strings.Contains(s, bigSent) {
			t.Errorf("correlation %s states a transfer: %q", c.Type, s)
		}
	}
	for _, c := range corrs {
		if c.Type == model.CorrelationEntity && (strings.Contains(c.Description, bigSent) || strings.Contains(c.Description, bigRecv) || claim.MatchString(c.Title+" "+c.Description)) {
			t.Errorf("entity correlation words a counter or a transfer: %q", c.Description)
		}
	}
	for _, iv := range invs {
		if s := iv.Title + " " + iv.Summary + " " + strings.Join(iv.ScoreRationale, " "); claim.MatchString(s) || strings.Contains(s, bigSent) {
			t.Errorf("investigation states a transfer: %q", s)
		}
	}
}

func TestSRUMNetworkCountersAloneProduceNothing(t *testing.T) {
	events := srumNetEvents(time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC))
	if f := detect.Run("case01", events); len(f) != 0 {
		t.Errorf("findings from SRUM network counters alone: %+v", f)
	}
	if c := correlate.Run("case01", events); len(c) != 0 {
		t.Errorf("correlations from SRUM network counters alone: %+v", c)
	}
}

func TestNarrativePacketNeverCarriesSRUMCounters(t *testing.T) {
	events := caseEvents()
	p, err := narrative.PrepareReview(narrative.ReviewInput{CaseID: "case01", Events: events})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{bigSent, bigRecv, "54760833024"} {
		if strings.Contains(p.User, v) || strings.Contains(p.System, v) {
			t.Errorf("a SRUM counter (%s) reached the narrative packet", v)
		}
	}
	if m := claim.FindString(p.User); m != "" {
		t.Errorf("the narrative packet states %q", m)
	}
}

// consumerDirs are the places that decide, score or word a conclusion. None of
// them may so much as name a SRUM event type or a SRUM counter.
var consumerDirs = []string{"detect", "correlate", "investigate", "report", "narrative", "attck", "egress", "enrich", "gate", "authseq", "clockskew"}

// Dynamic ways to build a counter or event-type name defeat the literal match
// above, so they are matched too: a prefix or concatenation that spells part of
// a counter or SRUM type. This guard is a tripwire, not proof: only code review
// shows that no decision reads SRUM counters.
var dynamicNames = regexp.MustCompile(`(?i)"(bytes|srum)[_a-z]*"\s*\+|\+\s*"(_?sent|_?recv|_?received|_?network_usage|_?sdp[_a-z]*)"|(HasPrefix|Contains|Index)\([^)]*"(bytes|srum)`)

var forbiddenInConsumers = regexp.MustCompile(`EventSRUM|ArtifactSRUM|srum_(app|network|sdp|push)|"(bytes_sent|bytes_received|bytes_in_bound|bytes_out_bound|bytes_total)"`)

func TestNoDecisionCodeNamesSRUMOrItsCounters(t *testing.T) {
	root := ".."
	for _, d := range consumerDirs {
		dir := filepath.Join(root, d)
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
			if err != nil || de.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			b, _ := os.ReadFile(p)
			if _, ok := reviewedSRUMNameOnly[rel]; ok {
				for _, v := range reviewedSRUMViolations(string(b)) {
					t.Errorf("%s breaks its name-only SRUM review: %s", rel, v)
				}
				return nil
			}
			for i, line := range strings.Split(string(b), "\n") {
				if forbiddenInConsumers.MatchString(line) {
					t.Errorf("%s:%d names SRUM or a SRUM counter: %s", p, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
	}
}

// Outside the parser, only plumbing may name the SRUM artifact: the model that
// defines it, dedup identity, the artifact catalogue, and the import paths that
// route it to the bounded reader.
var plumbing = map[string]bool{
	"model/model.go": true, "model/dedup.go": true, "model/parse_coverage.go": true, "artifacts/artifacts.go": true,
	"api/import_stream.go": true, "ingest/isolate.go": true, "ingest/ingest.go": true, "api/service.go": true,
	"api/report_event_details.go": true,
}

// reviewedSRUMNameOnly records the files that both decide something and name a
// SRUM type, each under a written no-transfer review. The review is a promise
// about the whole file: a SRUM row may contribute only the names and text it
// records, never a counter read as a value. The main test holds every
// registered file to the promise through reviewedSRUMViolations; a file that
// starts reading a counter, building a name dynamically or wording a transfer
// fails the guard.
var reviewedSRUMNameOnly = map[string]string{
	"novelty/novelty.go": "the memory-versus-disk comparison reads a SRUM application (EventSRUMAppUsage) " +
		"or network-usage (EventSRUMNetworkUsage) row for the application image name the row records " +
		"(ProcessName or ProcessPath; the basename is taken when a path is recorded), so the same image can " +
		"be labelled also_on_disk. The row time is used as the disk record time; a SRUM time is the end of " +
		"an aggregation interval. No byte counter, direction, interface, connected duration or SDP total is " +
		"read as a value, and no result sentence words a transfer. Like every disk row, a SRUM row's string " +
		"fields also go through the generic indicator text scan: a memory indicator string may be found there, " +
		"and the result then says only that the string appears in a disk record. A SRUM row can confirm that a " +
		"program is recorded on disk; it can never show that data moved.",
	"detect/rules_enterprise_sql_edr.go": "srumSQLServiceLOLBinRule reads EventSRUMAppUsage rows strictly for " +
		"application image names (ProcessName/ProcessPath/app) and user SID (user_sid/User) to identify command shells " +
		"and utility binaries executed under the same SID that runs sqlservr.exe. No byte counter, direction, " +
		"interface, connected duration, or SDP network total is read as a value, and no finding wording claims a " +
		"network transfer or exfiltration.",
}

// reviewedSRUMValues are the SRUM value keys a name-only reviewer may never read
// or construct. The event types stay allowed: a name-only use has to select the
// rows it takes a name from.
var reviewedSRUMValues = regexp.MustCompile(`"(bytes_(sent|received|in_bound|out_bound|total)|connected_seconds|connect_start|interface_(luid|type|type_name)|l2_profile_(id|flags)|payload_size|notification_type|network_type|srum_[a-z_]+)"`)

// srumName is the literal naming this guard polices outside the parser.
var srumName = regexp.MustCompile(`ArtifactSRUM|EventSRUM|"srum_`)

// srumTypeToken is one SRUM artifact or event type as the code spells it.
var srumTypeToken = regexp.MustCompile(`\b(?:Artifact|Event)SRUM[A-Za-z]*\b`)

func TestSRUMIsNamedOnlyByPlumbingAndTheParser(t *testing.T) {
	filepath.WalkDir("..", func(p string, de fs.DirEntry, err error) error {
		rel, _ := filepath.Rel("..", p)
		rel = filepath.ToSlash(rel)
		if err != nil || de.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") ||
			strings.HasPrefix(rel, "parsers/srum/") || strings.HasPrefix(rel, "srumguard/") || plumbing[rel] {
			return nil
		}
		b, _ := os.ReadFile(p)
		if reason, ok := reviewedSRUMNameOnly[rel]; ok {
			if strings.TrimSpace(reason) == "" {
				t.Errorf("%s names SRUM under a review with no written reason", rel)
			}
			for _, v := range reviewedSRUMViolations(string(b)) {
				t.Errorf("%s breaks its name-only SRUM review: %s", rel, v)
			}
			return nil
		}
		for i, line := range strings.Split(string(b), "\n") {
			if srumName.MatchString(line) {
				t.Errorf("%s:%d names SRUM outside the parser and plumbing; if it decides or words anything, it needs the no-transfer review: %s", rel, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
}

// A review that no longer matches a file must be removed, and every SRUM type
// the file names must appear in its written reason, so a new type cannot ride
// on an old review and the allowlist cannot accumulate blanket permissions.
func TestReviewedSRUMFilesStillNameSRUM(t *testing.T) {
	for rel, reason := range reviewedSRUMNameOnly {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("%s: empty review reason", rel)
		}
		b, err := os.ReadFile(filepath.Join("..", rel))
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			continue
		}
		if !srumName.Match(b) {
			t.Errorf("%s no longer names SRUM; remove the stale review", rel)
		}
		for _, token := range srumTypeToken.FindAllString(string(b), -1) {
			if !strings.Contains(reason, token) {
				t.Errorf("%s names %s but its written review does not mention that type", rel, token)
			}
		}
	}
}

// The UI may label and group SRUM event types; any line of app.js that names
// SRUM must not word a transfer.
func TestUIStringsAboutSRUMStateNoTransfer(t *testing.T) {
	b, err := os.ReadFile("../web/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(b), "\n") {
		l := strings.ToLower(line)
		if (strings.Contains(l, "srum") || strings.Contains(l, "bytes_sent") || strings.Contains(l, "bytes_received") || strings.Contains(l, "bytes_in_bound") || strings.Contains(l, "bytes_out_bound")) && claim.MatchString(line) {
			t.Errorf("app.js:%d words a transfer next to SRUM: %s", i+1, strings.TrimSpace(line))
		}
	}
}

func TestNoDecisionCodeBuildsCounterNamesDynamically(t *testing.T) {
	for _, d := range consumerDirs {
		dir := filepath.Join("..", d)
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
			if err != nil || de.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, _ := os.ReadFile(p)
			for i, line := range strings.Split(string(b), "\n") {
				if dynamicNames.MatchString(line) {
					t.Errorf("%s:%d builds or matches a SRUM counter or type name dynamically: %s", p, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
	}
}

// The matcher itself must catch the constructions it exists for.
func TestDynamicNameMatcherCatchesTheBypasses(t *testing.T) {
	for _, s := range []string{`k := "bytes_" + dir`, `k := "srum" + "_network_usage"`, `if strings.HasPrefix(key, "bytes") {`, `x := base + "_sent"`} {
		if !dynamicNames.MatchString(s) {
			t.Errorf("not caught: %s", s)
		}
	}
	for _, s := range []string{`x := "hello" + name`, `strings.HasPrefix(p, "/tmp")`} {
		if dynamicNames.MatchString(s) {
			t.Errorf("false positive: %s", s)
		}
	}
}

// The review is not a blanket skip: a reviewed file that names a counter, or
// builds a counter name dynamically, or words a transfer next to SRUM, breaks
// its review and must fail the guard.
func TestReviewedSRUMChecksRejectCounterUse(t *testing.T) {
	allowed := []string{
		`case model.EventSRUMAppUsage, model.EventSRUMNetworkUsage:`,
		`// SRUM rows are read for the application image name.`,
		`if name := diskProcessName(e); name != "" {`,
	}
	if v := reviewedSRUMViolations(strings.Join(allowed, "\n")); len(v) != 0 {
		t.Errorf("name-only source rejected: %v", v)
	}
	for _, line := range []string{
		`v := e.Extra["bytes_sent"]`,
		`v := e.Extra["connected_seconds"]`,
		`k := "srum_" + kind`,
		`k := "bytes" + "_received"`,
		`// SRUM proves the transfer to the destination.`,
	} {
		if v := reviewedSRUMViolations(line); len(v) == 0 {
			t.Errorf("review accepted %q", line)
		}
	}
}

// reviewedSRUMViolations holds a reviewed file to its name-only promise. It
// reports every line that reads or builds a SRUM value and every line that
// words a transfer next to the SRUM name.
func reviewedSRUMViolations(src string) []string {
	var out []string
	for i, line := range strings.Split(src, "\n") {
		if reviewedSRUMValues.MatchString(line) {
			out = append(out, fmt.Sprintf("line %d reads or names a SRUM value: %s", i+1, strings.TrimSpace(line)))
		}
		if dynamicNames.MatchString(line) {
			out = append(out, fmt.Sprintf("line %d builds a SRUM name dynamically: %s", i+1, strings.TrimSpace(line)))
		}
		if strings.Contains(strings.ToLower(line), "srum") && claim.MatchString(line) {
			out = append(out, fmt.Sprintf("line %d words a transfer next to SRUM: %s", i+1, strings.TrimSpace(line)))
		}
	}
	return out
}

// A SRUM network row records that an interface profile was connected during an
// interval. It names no remote endpoint. A row that a caller has decorated with
// a destination and a port still cannot confirm that the host held that socket,
// so the memory socket must stay memory_only rather than inherit a transfer.
func TestSRUMNetworkRowCannotConfirmAMemorySocket(t *testing.T) {
	at := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)
	memory := model.Event{
		ID: "mem-socket", ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventNetworkConnection,
		ProcessName: "tool.exe", NetworkDest: "203.0.113.9", NetworkDestPort: 443, Timestamp: at,
	}
	disk := model.Event{
		ID: "disk-srum", ArtifactType: model.ArtifactSRUM, EventType: model.EventSRUMNetworkConnection,
		ProcessName: "tool.exe", NetworkDest: "203.0.113.9", NetworkDestPort: 443, Timestamp: at,
		Extra: map[string]string{"connected_seconds": "86400"},
	}
	got := novelty.Compare([]model.Event{memory}, []model.Event{disk}, novelty.Options{})
	if len(got) != 1 {
		t.Fatalf("results = %d, want 1", len(got))
	}
	if got[0].Status != novelty.StatusMemoryOnly {
		t.Errorf("status = %q, want %q: a SRUM row names no remote endpoint, so it cannot confirm a socket", got[0].Status, novelty.StatusMemoryOnly)
	}
	if len(got[0].DiskEventIDs) != 0 {
		t.Errorf("the SRUM row is cited as a disk match for a socket: %v", got[0].DiskEventIDs)
	}
}

// The reviewed name-only use: an application or network-usage row records the
// application image name, so it may corroborate that the same program is
// recorded on disk. It must never put a counter in the result, and the result
// must not word a transfer.
func TestSRUMRowConfirmsOnlyTheApplicationName(t *testing.T) {
	at := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)
	for _, typ := range []string{model.EventSRUMAppUsage, model.EventSRUMNetworkUsage} {
		t.Run(typ, func(t *testing.T) {
			memory := model.Event{
				ID: "mem-process", ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
				ProcessName: "tool.exe", Timestamp: at,
			}
			disk := model.Event{
				ID: "disk-srum", ArtifactType: model.ArtifactSRUM, EventType: typ, ProcessName: "tool.exe", Timestamp: at,
				Extra: map[string]string{"bytes_sent": bigSent, "bytes_received": bigRecv},
			}
			got := novelty.Compare([]model.Event{memory}, []model.Event{disk}, novelty.Options{})
			if len(got) != 1 {
				t.Fatalf("results = %d, want 1", len(got))
			}
			if got[0].Status != novelty.StatusAlsoOnDisk {
				t.Errorf("status = %q, want %q: the row records the application image name", got[0].Status, novelty.StatusAlsoOnDisk)
			}
			for _, s := range []string{got[0].Key, got[0].Name, got[0].Note} {
				if strings.Contains(s, bigSent) || strings.Contains(s, bigRecv) || claim.MatchString(s) {
					t.Errorf("a counter or a transfer reached the result: %q", s)
				}
			}
		})
	}
}
