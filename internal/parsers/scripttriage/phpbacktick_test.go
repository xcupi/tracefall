package scripttriage

import (
	"strings"
	"testing"

	"tracefall/internal/detect"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// PHP's backtick operator runs shell commands. Combined with HTTP request
// input it is a webshell that names no execution sink, so the indicator and
// the event routing must both work: standalone-malicious-script-or-plasmoid
// only consumes script_triage events.

func TestPHPBacktickSuperglobalDirect(t *testing.T) {
	cases := map[string]string{
		"simple.php":  `<?php echo ` + "`" + `$_GET['cmd']` + "`" + `; ?>`,
		"wrapped.php": `<?php echo ` + "`" + `{$_POST['cmd']}` + "`" + `; ?>`,
		"request.php": `<?php $o = ` + "`" + `$_REQUEST['c']` + "`" + `; print $o; ?>`,
	}
	for name, payload := range cases {
		res := AnalyzeContent(name, []byte(payload))
		if !res.Suspicious {
			t.Fatalf("%s: expected direct backtick webshell to be suspicious", name)
		}
		if !containsString(res.Indicators, "php_backtick_webshell") {
			t.Fatalf("%s: missing php_backtick_webshell indicator, got %v", name, res.Indicators)
		}
		if res.SeverityHint != "high" {
			t.Fatalf("%s: got severity %q, want high", name, res.SeverityHint)
		}
		if res.EventType != model.EventScriptTriage {
			t.Fatalf("%s: got event type %q, want %q so the standalone-script rule fires", name, res.EventType, model.EventScriptTriage)
		}
		if res.ScriptKind != "php_webshell" {
			t.Fatalf("%s: got script kind %q", name, res.ScriptKind)
		}
	}
}

func TestPHPBacktickIndirectSuperglobalVariable(t *testing.T) {
	payload := `<?php
$testc = $_GET['s1'];
echo ` + "`" + `$testc` + "`" + `;
?>`
	res := AnalyzeContent("upload.php", []byte(payload))
	if !res.Suspicious || !containsString(res.Indicators, "php_backtick_webshell") {
		t.Fatalf("expected indirect backtick webshell, got suspicious=%v indicators=%v", res.Suspicious, res.Indicators)
	}
	if res.EventType != model.EventScriptTriage {
		t.Fatalf("got event type %q, want %q", res.EventType, model.EventScriptTriage)
	}
}

func TestPHPBacktickParserEmitsScriptTriageEvent(t *testing.T) {
	dir := t.TempDir()
	rel := "var/www/html/uploads/gallery.php"
	payload := `<?php $testc = $_POST['s1']; echo ` + "`" + `$testc` + "`" + `; ?>`
	full := writeTempScript(t, dir, rel, []byte(payload))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventScriptTriage {
		t.Fatalf("got event type %q, want %q", ev.EventType, model.EventScriptTriage)
	}
	if ev.Extra["script_kind"] != "php_webshell" {
		t.Fatalf("got script_kind %q", ev.Extra["script_kind"])
	}
	if !strings.Contains(ev.Extra["indicators"], "php_backtick_webshell") {
		t.Fatalf("got indicators %q", ev.Extra["indicators"])
	}
	if ev.Extra["severity_hint"] != "high" {
		t.Fatalf("got severity_hint %q, want high", ev.Extra["severity_hint"])
	}
}

// Benign PHP must stay silent: backticks in SQL identifier quoting, template
// text, and constant shell commands are not webshells even when the file also
// reads request input.
func TestPHPBacktickBenignFilesReturnZeroEvents(t *testing.T) {
	dir := t.TempDir()

	cases := map[string]string{
		"app/Http/Controllers/UserController.php": `<?php
namespace App\Http\Controllers;

class UserController extends Controller
{
    public function show(Request $request)
    {
        $name = $_GET['name'];
        return view('user', ['name' => htmlspecialchars($name)]);
    }
}`,
		"public/report.php": "<?php\n" +
			"$sql = \"SELECT `id`, `name` FROM `users` WHERE id = \" . intval($_GET['id']);\n" +
			"$rows = $pdo->query($sql)->fetchAll();\n" +
			"foreach ($rows as $row) { echo htmlspecialchars($row['name']); }\n",
		"public/multiline.php": "<?php\n" +
			"$sql = \"SELECT id, name\n  FROM `$table`\n  WHERE id = \" . intval($_GET['id']);\n" +
			"$rows = $pdo->query($sql)->fetchAll();\n",
		"bin/maintenance.php": "<?php\n" +
			"if (PHP_SAPI !== 'cli') { exit(1); }\n" +
			"$argv = $_SERVER['argv'];\n" +
			"$cmd = 'df -h';\n" +
			"echo `$cmd`;\n",
		"public/date.php": "<?php echo `date`; ?>\n",
		"wp-admin/admin-ajax.php": "<?php\n" +
			"/**\n" +
			" * WordPress Ajax Process Execution.\n" +
			" * Fires authenticated Ajax actions for `$_REQUEST['action']` and `$action`.\n" +
			" */\n" +
			"// Also ignore line comment with `$action`.\n" +
			"$action = isset($_REQUEST['action']) ? $_REQUEST['action'] : '';\n" +
			"echo htmlspecialchars($action);\n" +
			"?>\n" +
			"<script>const msg = `hello ${action}`; console.log(msg);</script>\n",
		"public/heredoc.php": "<?php\n" +
			"$id = intval($_GET['id']);\n" +
			"$doc = <<<EOT\n" +
			"Use `$id` as identifier.\n" +
			"EOT;\n" +
			"echo $doc;\n",
	}

	for rel, payload := range cases {
		full := writeTempScript(t, dir, rel, []byte(payload))
		res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
		if err != nil {
			t.Fatalf("%s: ParseWithContext: %v", rel, err)
		}
		if len(res.Events) != 0 {
			t.Fatalf("%s: benign PHP produced %d events: %+v", rel, len(res.Events), res.Events[0].Extra)
		}
	}
}

// The routing contract this test guards: the parser emits script_triage for a
// backtick shell, and the standalone-script rule is what turns that event into
// a finding. If a later change sends this family back to webshell_file, the
// rule that actually reports command-execution payloads goes silent.
func TestPHPBacktickStandaloneRuleFires(t *testing.T) {
	dir := t.TempDir()
	rel := "Users/alice/Downloads/invoice.php"
	payload := `<?php $testc = $_GET['s1']; echo ` + "`" + `$testc` + "`" + `; ?>`
	full := writeTempScript(t, dir, rel, []byte(payload))

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	findings := detect.Run("c-backtick", res.Events)
	found := false
	for _, f := range findings {
		if f.RuleID == "standalone-malicious-script-or-plasmoid" {
			found = true
			if f.Severity != model.SeverityHigh {
				t.Fatalf("got severity %v, want high", f.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("standalone-malicious-script-or-plasmoid did not fire; got rules %v", ruleIDs(findings))
	}
}

func ruleIDs(findings []model.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
