package detect

import (
	"os"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// The redacted fixture keeps the real NEST layout (banner, helper
// functions, $MalFiles quoted list, FalconComplete folder, .zip.AES) with
// placeholder paths. splitNest cuts it inside a path in the $MalFiles list,
// exactly where the real 4104 records were cut ("...C:\Window" | "s\Temp\").
func loadNest(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/falcon_nest_redacted.ps1.txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func splitNest(t *testing.T, text string) (string, string) {
	t.Helper()
	cut := strings.Index(text, `\Windows\Temp\wc.txt`)
	if cut < 0 {
		t.Fatal("fixture marker missing")
	}
	cut += len(`\Window`)
	return text[:cut], text[cut:]
}

var nestTargets = []string{
	`C:\Users\svc-placeholder\AppData\Local\Temp\a.bat`,
	`C:\Users\svc-placeholder\AppData\Local\Temp\\b.txt`,
	`C:\Windows\Temp\tool1.exe`,
	`C:\Windows\Temp\out1.txt`,
	`C:\Windows\Temp\scan.cfg`,
	`C:\Windows\Temp\wc.txt`,
	`C:\Windows\tempnc1.zip`,
}

func edrFindings(evs []model.Event) []model.Finding {
	return edrContainmentActivity{}.Evaluate(evs)
}

func TestParseMalFiles_QuotedListGeneric(t *testing.T) {
	got, truncated := parseMalFiles("x\n$malfiles = @( \"C:\\a b\\c.txt\",\n 'D:\\it''s.bin' , \"E:\\q`\"z\" )\n$other = \"C:\\no\"")
	want := []string{`C:\a b\c.txt`, `D:\it's.bin`, `E:\q"z`}
	if truncated || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q truncated=%v", got, truncated)
	}
	if got, _ := parseMalFiles(`$MalFilesCount = 3`); len(got) != 0 {
		t.Fatalf("a different variable must not parse: %q", got)
	}
	if got, tr := parseMalFiles(`$MalFiles = "C:\a","C:\Win`); !tr || len(got) != 1 {
		t.Fatalf("unterminated list: got %q truncated=%v", got, tr)
	}
}

func TestEDRContainment_ReassembledSplitNestYieldsTargets(t *testing.T) {
	p1, p2 := splitNest(t, loadNest(t))
	evs := []model.Event{
		sbPart("HOST-X", "sb-nest", 2, 2, "5002", p2),
		sbPart("HOST-X", "sb-nest", 1, 2, "5001", p1),
	}
	fs := edrFindings(evs)
	if len(fs) != 1 {
		t.Fatalf("findings=%d want 1: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.RuleID != "edr-containment-activity" || f.Severity != model.SeverityMedium || f.Confidence != model.ConfidenceHigh {
		t.Fatalf("rule/sev/conf %q %q %q", f.RuleID, f.Severity, f.Confidence)
	}
	for _, want := range append([]string{"responder", "not attacker", "7 unique", `%SystemDrive%\FalconComplete\20260115[_N].zip.AES`, "5001", "5002", "sb-nest"}, nestTargets...) {
		if !strings.Contains(f.Description, want) {
			t.Errorf("description lacks %q:\n%s", want, f.Description)
		}
	}
	// The split path must come back whole, never as its two halves.
	if strings.Contains(f.Description, "\"C:\\Window\"") || strings.Contains(f.Description, "\n  - s\\Temp") {
		t.Errorf("split path leaked as fragments:\n%s", f.Description)
	}
	if len(f.SupportingEvents) != 2 || f.FirstSeen.IsZero() {
		t.Fatalf("supporting=%v first=%v", f.SupportingEvents, f.FirstSeen)
	}
	got := ContainmentTargets(f)
	if strings.Join(got, "|") != strings.Join(nestTargets, "|") {
		t.Fatalf("targets %q", got)
	}
}

func TestEDRContainment_UnionsTargetsAcrossBlocksPerHost(t *testing.T) {
	nest := loadNest(t)
	second := strings.Replace(nest, `"C:\Windows\tempnc1.zip"`, `"C:\Windows\tempnc1.zip","C:\Windows\Temp\extra.log"`, 1)
	fs := edrFindings([]model.Event{
		sbPart("HOST-X", "sb-a", 1, 1, "1", nest),
		sbPart("HOST-X", "sb-b", 1, 1, "2", second),
		sbPart("HOST-Y", "sb-c", 1, 1, "3", nest),
	})
	if len(fs) != 2 {
		t.Fatalf("findings=%d want one per host", len(fs))
	}
	counts := map[int]bool{}
	for _, f := range fs {
		counts[len(ContainmentTargets(f))] = true
	}
	if !counts[8] || !counts[7] {
		t.Fatalf("unique target counts %v want 8 (HOST-X) and 7 (HOST-Y)", counts)
	}
}

func TestEDRContainment_PartialBlockLowersConfidenceAndNamesMissing(t *testing.T) {
	p1, _ := splitNest(t, loadNest(t))
	fs := edrFindings([]model.Event{sbPart("HOST-X", "sb-nest", 1, 3, "5001", p1)})
	if len(fs) != 1 {
		t.Fatalf("findings=%d", len(fs))
	}
	f := fs[0]
	if f.Confidence != model.ConfidenceMedium {
		t.Fatalf("confidence=%q want medium for partial block", f.Confidence)
	}
	if !strings.Contains(f.Description, "partial") || !strings.Contains(f.Description, "missing parts 2,3") || !strings.Contains(f.Description, "may be truncated") {
		t.Fatalf("partial not explained:\n%s", f.Description)
	}
	for _, tgt := range ContainmentTargets(f) {
		if strings.HasSuffix(tgt, `\Window`) {
			t.Fatalf("cut-off fragment reported as a target: %q", tgt)
		}
	}
}

func TestEDRContainment_RTRNamespaceIsLowResponderNote(t *testing.T) {
	text := "using System;\r\nnamespace CrowdstrikeRealtimeResponse\r\n{\r\n    public static class Native {}\r\n}"
	fs := edrFindings([]model.Event{sbPart("HOST-X", "sb-rtr", 1, 1, "77", text)})
	if len(fs) != 1 {
		t.Fatalf("findings=%d", len(fs))
	}
	f := fs[0]
	if f.Severity != model.SeverityLow || !strings.Contains(f.Title, "Real Time Response") || !strings.Contains(f.Description, "responder") {
		t.Fatalf("%+v", f)
	}
	if len(ContainmentTargets(f)) != 0 {
		t.Fatal("RTR note must not claim targets")
	}
}

func TestEDRContainment_NegativeOrdinaryScripts(t *testing.T) {
	for name, text := range map[string]string{
		"zip only":         `Compress-Archive -Path C:\data\*.log -DestinationPath C:\backup\logs.zip`,
		"falcon only":      `Write-Host "Falcon sensor version check"; Get-Service CSFalconService`,
		"zip and falcon":   `$falcon = Get-Service CSFalconService; Compress-Archive C:\x C:\x.zip`,
		"malfiles no nest": `$MalFiles = "C:\Temp\a.txt"; Remove-Item $MalFiles`,
		"rtr word only":    `# CrowdStrike Real Time Response is documented at https://example.invalid`,
	} {
		t.Run(name, func(t *testing.T) {
			if fs := edrFindings([]model.Event{sbPart("HOST-X", "sb-"+name, 1, 1, "1", text)}); len(fs) != 0 {
				t.Fatalf("fired on ordinary script: %+v", fs)
			}
		})
	}
}

func TestEDRContainment_BannerOnlySpoofIsLowConfidenceNote(t *testing.T) {
	fs := edrFindings([]model.Event{sbPart("HOST-X", "sb-spoof", 1, 1, "1", "### FALCON NEST ###\nWrite-Host 'hello'")})
	if len(fs) > 1 {
		t.Fatalf("findings=%d", len(fs))
	}
	for _, f := range fs {
		if f.Severity != model.SeverityLow || f.Confidence != model.ConfidenceLow || len(ContainmentTargets(f)) != 0 {
			t.Fatalf("banner-only must be at most a low/low note: %+v", f)
		}
	}
}

func TestEDRContainment_RegisteredWithCatalog(t *testing.T) {
	found := false
	for _, r := range All() {
		if r.ID() == "edr-containment-activity" {
			found = true
		}
	}
	if !found {
		t.Fatal("rule not registered in All()")
	}
	if _, ok := DocFor("edr-containment-activity"); !ok {
		t.Fatal("no catalog entry")
	}
}

// Real RTR evidence arrives through 4103 module logging (no ScriptBlockId):
// the Add-Type TypeDefinition text and the Namespace parameter binding.
func TestEDRContainment_RTRFromModuleLogging(t *testing.T) {
	mod := func(id, text string, offset time.Duration) model.Event {
		return model.Event{ID: id, Host: "HOST-X", Timestamp: sbBase.Add(offset), EventType: model.EventPowerShellScript, EventID: 4103,
			ArtifactType: model.ArtifactWindowsEventLog, CommandLine: text, Extra: map[string]string{"log_type": "module_logging", "evtx_record_id": id}}
	}
	fs := edrFindings([]model.Event{
		mod("m1", "CommandInvocation(Add-Type): \"Add-Type\"\r\nParameterBinding(Add-Type): name=\"TypeDefinition\"; value=\"using System;\r\nnamespace CrowdstrikeRealtimeResponse\r\n{", 0),
		mod("m2", "CommandInvocation(Add-Type): \"Add-Type\"\r\nParameterBinding(Add-Type): name=\"Namespace\"; value=\"CrowdstrikeRealtimeResponse\"", time.Second),
		mod("m3", "ParameterBinding(Write-Host): name=\"Object\"; value=\"CrowdstrikeRealtimeResponse docs\"", 2*time.Second),
	})
	if len(fs) != 1 {
		t.Fatalf("findings=%d want 1 RTR note: %+v", len(fs), fs)
	}
	if f := fs[0]; f.Severity != model.SeverityLow || len(f.SupportingEvents) != 2 || !strings.Contains(f.Title, "Real Time Response") {
		t.Fatalf("%+v", f)
	}
}
