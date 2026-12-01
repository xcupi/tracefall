package memory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltInYARARules_ContainsExpectedHighSignalRules(t *testing.T) {
	rules := BuiltInYARARules()
	if strings.TrimSpace(rules) == "" {
		t.Fatal("BuiltInYARARules returned empty text")
	}
	wantNames := []string{
		"mimikatz_sekurlsa_markers",
		"cobalt_strike_beacon_markers",
		"sliver_implant_markers",
		"softether_cascade_config_markers",
		"meterpreter_reflective_loader",
		"rubeus_kerberos_tool",
	}
	for _, name := range wantNames {
		if !strings.Contains(rules, "rule "+name+" {") {
			t.Errorf("BuiltInYARARules missing rule %q", name)
		}
	}
	if strings.Count(rules, "{") != strings.Count(rules, "}") {
		t.Errorf("unbalanced braces in BuiltInYARARules: {=%d }=%d", strings.Count(rules, "{"), strings.Count(rules, "}"))
	}
	for _, section := range []string{"meta:", "strings:", "condition:", "memory_byte_signature_presence"} {
		if !strings.Contains(rules, section) {
			t.Errorf("BuiltInYARARules missing %q", section)
		}
	}
}

func TestLoadCustomYARAFiles_SingleFileAndDirectory(t *testing.T) {
	dir := t.TempDir()
	ruleA := filepath.Join(dir, "01_alpha.yar")
	ruleB := filepath.Join(dir, "02_beta.yara")
	ignoredTxt := filepath.Join(dir, "notes.txt")
	emptyYar := filepath.Join(dir, "03_empty.yar")
	binaryYar := filepath.Join(dir, "04_binary.yar")
	noRuleYar := filepath.Join(dir, "05_comment_only.yar")

	const textA = "rule synth_alpha {\n  strings:\n    $a = \"SYNTH_ALPHA_01\"\n  condition:\n    $a\n}\n"
	const textB = "rule synth_beta {\n  strings:\n    $b = \"SYNTH_BETA_02\"\n  condition:\n    $b\n}\n"

	for path, data := range map[string][]byte{
		ruleA:      []byte(textA),
		ruleB:      []byte(textB),
		ignoredTxt: []byte("not a yara file"),
		emptyYar:   []byte("   \n\t\n"),
		binaryYar:  []byte("rule bad {\x00}\n"),
		noRuleYar:  []byte("// just a comment, no rule header\n"),
	} {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Single file load.
	single, err := LoadCustomYARAFiles(ruleA)
	if err != nil {
		t.Fatalf("LoadCustomYARAFiles(single): %v", err)
	}
	if len(single.Files) != 1 || single.Files[0].Name != "01_alpha.yar" || single.Truncated {
		t.Fatalf("single load = %+v", single)
	}

	// Directory load.
	rs, err := LoadCustomYARAFiles(dir)
	if err != nil {
		t.Fatalf("LoadCustomYARAFiles(dir): %v", err)
	}
	if len(rs.Files) != 2 {
		t.Fatalf("loaded %d files, want 2 (notes: %v)", len(rs.Files), rs.Notes)
	}
	if rs.Files[0].Name != "01_alpha.yar" || rs.Files[1].Name != "02_beta.yara" {
		t.Fatalf("unexpected deterministic order: %+v", rs.Files)
	}
	if rs.Truncated {
		t.Errorf("did not expect Truncated=true for 2 small files")
	}
	combined := rs.Combined()
	if !strings.Contains(combined, "rule synth_alpha") || !strings.Contains(combined, "rule synth_beta") {
		t.Errorf("Combined() missing rules:\n%s", combined)
	}
	if len(rs.Notes) < 3 {
		t.Errorf("expected skip notes for empty, binary, and comment-only files; got %v", rs.Notes)
	}
}

func TestLoadCustomYARAFiles_EnforcesFileCap32(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 40; i++ {
		name := filepath.Join(dir, fmt.Sprintf("rule_%02d.yar", i))
		content := fmt.Sprintf("rule synth_rule_%02d {\n  strings:\n    $a = \"MARKER_%02d\"\n  condition:\n    $a\n}\n", i, i)
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := LoadCustomYARAFiles(dir)
	if err != nil {
		t.Fatalf("LoadCustomYARAFiles: %v", err)
	}
	if len(rs.Files) != MaxCustomYARAFiles {
		t.Fatalf("loaded %d files, want cap %d", len(rs.Files), MaxCustomYARAFiles)
	}
	if !rs.Truncated {
		t.Fatal("expected Truncated=true when >32 files exist")
	}
}

func TestLoadCustomYARAFiles_EnforcesByteCap2MiB(t *testing.T) {
	dir := t.TempDir()
	// 5 files x 512 KiB = 2.5 MiB > 2 MiB cap.
	pad := strings.Repeat("A", 512*1024-128)
	for i := 0; i < 5; i++ {
		name := filepath.Join(dir, fmt.Sprintf("big_%02d.yar", i))
		content := fmt.Sprintf("rule synth_big_%02d {\n  // %s\n  strings:\n    $a = \"BIG_%02d\"\n  condition:\n    $a\n}\n", i, pad, i)
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := LoadCustomYARAFiles(dir)
	if err != nil {
		t.Fatalf("LoadCustomYARAFiles: %v", err)
	}
	if rs.TotalBytes > MaxCustomYARABytes {
		t.Fatalf("TotalBytes = %d exceeds cap %d", rs.TotalBytes, MaxCustomYARABytes)
	}
	if !rs.Truncated {
		t.Fatal("expected Truncated=true when total bytes exceed 2 MiB")
	}
	if len(rs.Files) == 0 || len(rs.Files) >= 5 {
		t.Fatalf("loaded %d files, want between 1 and 4 under 2 MiB cap", len(rs.Files))
	}
}

func TestLoadCustomYARAFiles_RejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	targetDir := t.TempDir()
	realFile := filepath.Join(targetDir, "outside.yar")
	if err := os.WriteFile(realFile, []byte("rule outside { condition: true }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkInside := filepath.Join(dir, "linked.yar")
	if err := os.Symlink(realFile, linkInside); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	rs, err := LoadCustomYARAFiles(dir)
	if err != nil {
		t.Fatalf("LoadCustomYARAFiles(dir): %v", err)
	}
	if len(rs.Files) != 0 {
		t.Fatalf("symlinked file inside dir should have been skipped, got %+v", rs.Files)
	}
	if _, err := LoadCustomYARAFiles(linkInside); err == nil {
		t.Fatal("expected error when root YARA path is a symlink")
	}
}

func TestPrepareVolatilityYARAFile_CustomAndBuiltin(t *testing.T) {
	cacheDir := t.TempDir()

	// Unset -> empty path, no error.
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")
	p, n, err := prepareVolatilityYARAFile(cacheDir)
	if err != nil || p != "" || n != 0 {
		t.Fatalf("unset: got (%q, %d, %v), want empty", p, n, err)
	}

	// Builtin mode.
	t.Setenv(EnvYARARules, "builtin")
	p, n, err = prepareVolatilityYARAFile(cacheDir)
	if err != nil || p == "" || n != 1 {
		t.Fatalf("builtin: got (%q, %d, %v)", p, n, err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "rule mimikatz_sekurlsa_markers") {
		t.Errorf("builtin yara bundle missing expected rule")
	}
}
