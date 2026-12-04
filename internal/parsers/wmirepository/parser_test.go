package wmirepository

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/wmirepo"
	"tracefall/internal/wmitest"
	"unicode/utf16"
)

func materializedBundle(t *testing.T) (string, parsers.ParseContext) {
	t.Helper()
	return materializeFiles(t, wmitest.Bundle("cmd.exe /c echo persistence-test"))
}

func materializeFiles(t *testing.T, bundle map[string][]byte) (string, parsers.ParseContext) {
	t.Helper()
	root := t.TempDir()
	ctx := parsers.ParseContext{EvidenceRoot: root, EvidencePath: "stored-primary"}
	for role, b := range bundle {
		name := "stored-" + role
		if role == "OBJECTS.DATA" {
			name = "stored-primary"
		}
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			t.Fatal(err)
		}
		ctx.BundleFiles = append(ctx.BundleFiles, parsers.BundleFile{Role: role, Path: name, SourceFileID: "source-" + role})
	}
	return filepath.Join(root, "stored-primary"), ctx
}

func TestParserAdmittedStoredBundleProjectsConsumerCommandsAndFiltersUndated(t *testing.T) {
	abs, ctx := materializedBundle(t)
	got, err := New().ParseWithContext(abs, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Events) != 3 || len(got.Raw) != 3 || got.Coverage == nil || got.Coverage.Mapped != 3 || got.Coverage.Undated != 3 {
		t.Fatalf("census: %+v", got.Coverage)
	}
	refs := map[string]bool{}
	seenClasses := map[string]bool{}
	for i, e := range got.Events {
		if !e.Timestamp.IsZero() || e.EventType != model.EventWMISnapshot || e.ArtifactType != model.ArtifactWMIRepository || e.ProcessPath != "" || e.FilePath != "" || e.Host != "" || e.User != "" {
			t.Fatalf("configuration became execution/path/actor event: %+v", e)
		}
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), ctx.EvidenceRoot) {
			t.Fatal("server evidence root leaked")
		}
		if !strings.Contains(e.Extra["claim_note"], "configured persistence") || !strings.Contains(e.Extra["claim_note"], "not execution timestamp") {
			t.Fatalf("unexpected claim_note: %q", e.Extra["claim_note"])
		}
		if e.SourceReference == "" || refs[e.SourceReference] || got.Raw[i].SourceReference != e.SourceReference {
			t.Fatal("object identity/reference collapsed")
		}
		refs[e.SourceReference] = true
		if !strings.Contains(got.Raw[i].Raw, "source-INDEX.BTR") || !strings.Contains(got.Raw[i].Raw, "MAPPING1.MAP") {
			t.Fatal("registered companion provenance lost")
		}
		cls := e.Extra["wmi_class"]
		seenClasses[cls] = true
		switch cls {
		case "CommandLineEventConsumer":
			if e.CommandLine != "cmd.exe /c echo persistence-test" {
				t.Fatalf("CommandLine = %q, want projected CommandLineTemplate", e.CommandLine)
			}
			if e.Extra["wmi_command_line"] != "cmd.exe /c echo persistence-test" {
				t.Fatalf("wmi_command_line = %q", e.Extra["wmi_command_line"])
			}
			if e.Extra["wmi_consumer_name"] != "consumer01" || e.Extra["wmi_consumer_type"] != "CommandLineEventConsumer" {
				t.Fatalf("consumer metadata mismatch: %+v", e.Extra)
			}
		case "__EventFilter":
			if e.CommandLine != "" {
				t.Fatalf("filter unexpectedly populated CommandLine: %q", e.CommandLine)
			}
			if e.Extra["wmi_filter_name"] != "filter01" || e.Extra["wmi_query"] != "cmd.exe /c echo persistence-test" {
				t.Fatalf("filter projection mismatch: %+v", e.Extra)
			}
		case "__FilterToConsumerBinding":
			if e.CommandLine != "" {
				t.Fatalf("binding unexpectedly populated CommandLine: %q", e.CommandLine)
			}
			if e.Extra["filter_reference_status"] != "resolved" || e.Extra["consumer_reference_status"] != "resolved" {
				t.Fatal("decoded binding not persisted structurally")
			}
			if e.Extra["wmi_filter_ref"] != `__EventFilter.Name="filter01"` || e.Extra["wmi_consumer_ref"] != `CommandLineEventConsumer.Name="consumer01"` {
				t.Fatalf("binding ref projection mismatch: %+v", e.Extra)
			}
		}
	}
	raw, _ := json.Marshal(got.Raw)
	if !strings.Contains(string(raw), "cmd.exe /c echo persistence-test") {
		t.Fatal("native properties lost from raw evidence")
	}
	for _, want := range []string{"CommandLineEventConsumer", "__EventFilter", "__FilterToConsumerBinding"} {
		if !seenClasses[want] {
			t.Fatalf("missing expected class %s", want)
		}
	}
}

type synthProp struct {
	name, value string
	typ         uint32
	key         bool
}

type synthObj struct {
	className string
	instName  string
	props     []synthProp
}

func buildSyntheticBundle(t *testing.T, objs []synthObj) map[string][]byte {
	t.Helper()
	const page = 8192
	u32 := func(b []byte, vs ...uint32) []byte {
		for _, v := range vs {
			b = binary.LittleEndian.AppendUint32(b, v)
		}
		return b
	}
	wmiID := func(prefix, name string) string {
		var b []byte
		for _, v := range utf16.Encode([]rune(strings.ToUpper(name))) {
			b = binary.LittleEndian.AppendUint16(b, v)
		}
		return fmt.Sprintf("%s%X", prefix, sha256.Sum256(b))
	}
	wmiText := func(b []byte, s string) ([]byte, uint32) {
		at := uint32(len(b))
		b = append(b, 0)
		b = append(b, s...)
		return append(b, 0), at
	}
	encodeClass := func(name string, props []synthProp) []byte {
		region, nameRef := wmiText(nil, name)
		refs := []byte{}
		for i, p := range props {
			var nr uint32
			region, nr = wmiText(region, p.name)
			mr := uint32(len(region))
			region = u32(region, p.typ)
			region = binary.LittleEndian.AppendUint16(region, uint16(i))
			region = u32(region, uint32(i*4), 0)
			if p.key {
				region = u32(region, 15, 0x80000001)
				region = append(region, 0)
				region = u32(region, 11)
				region = binary.LittleEndian.AppendUint16(region, 0xffff)
			} else {
				region = u32(region, 4)
			}
			refs = u32(refs, nr, mr)
		}
		states := (len(props) + 3) / 4
		defaults := make([]byte, states+len(props)*4)
		for i := range props {
			defaults[i/4] |= 1 << uint(2*(i%4))
		}
		b := u32(nil, 0, 0, 0, 0)
		b = append(b, 0)
		b = u32(b, nameRef, uint32(len(defaults)), 4, 4, uint32(len(props)))
		b = append(b, refs...)
		b = append(b, defaults...)
		b = u32(b, uint32(len(region)))
		b = append(b, region...)
		b = u32(b, 12, 0, 0x80000000)
		binary.LittleEndian.PutUint32(b[12:], uint32(len(b)-12))
		return b
	}
	encodeInstance := func(className, instKey string, props []synthProp) []byte {
		b := make([]byte, 128)
		hash := wmiID("", instKey)
		for i := range hash {
			b[i*2] = hash[i]
		}
		b = u32(b, 0, 0, 0, 0, 0, 0)
		b = append(b, 0)
		b = append(b, make([]byte, (len(props)+3)/4)...)
		region, _ := wmiText(nil, className)
		for _, p := range props {
			var ref uint32
			region, ref = wmiText(region, p.value)
			b = u32(b, ref)
		}
		b = u32(b, 4)
		b = append(b, 1)
		b = u32(b, uint32(len(region)))
		b = append(b, region...)
		binary.LittleEndian.PutUint32(b[144:], uint32(len(b)-144))
		return b
	}

	ns := wmiID("NS_", `root\subscription`)
	records := map[string][]byte{}
	defined := map[string]bool{}
	rid := uint32(1)
	for _, o := range objs {
		if !defined[o.className] {
			cd := encodeClass(o.className, o.props)
			records[fmt.Sprintf("%s/%s.0.%d.%d", ns, wmiID("CD_", o.className), rid, len(cd))] = cd
			rid++
			defined[o.className] = true
		}
		ci := encodeInstance(o.className, o.instName, o.props)
		records[fmt.Sprintf("%s/%s/%s.0.%d.%d", ns, wmiID("CI_", o.className), wmiID("IL_", o.instName), rid, len(ci))] = ci
		rid++
	}
	keys := make([]string, 0, len(records))
	for k := range records {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Pack into two data pages if needed.
	data := make([]byte, page*2)
	// Put all records on page 0 if they fit, otherwise split cleanly across pages 0 and 1.
	var pageRecs [2][]string
	pos0 := (len(keys) + 1) * 16
	for _, k := range keys {
		if pos0+len(records[k]) <= page {
			pageRecs[0] = append(pageRecs[0], k)
			pos0 += len(records[k])
		} else {
			pageRecs[1] = append(pageRecs[1], k)
		}
	}
	// Rebuild keys with accurate page numbers.
	finalKeys := make([]string, 0, len(keys))
	for pIdx := 0; pIdx < 2; pIdx++ {
		if len(pageRecs[pIdx]) == 0 {
			continue
		}
		base := pIdx * page
		pos := (len(pageRecs[pIdx]) + 1) * 16
		for i, k := range pageRecs[pIdx] {
			parts := strings.Split(k, ".")
			var recID uint32
			fmt.Sscan(parts[2], &recID)
			r := records[k]
			if pos+len(r) > page {
				t.Fatalf("synthetic record %s exceeds page %d", k, pIdx)
			}
			copy(data[base+i*16:], u32(nil, recID, uint32(pos), uint32(len(r)), 0))
			copy(data[base+pos:], r)
			pos += len(r)
			parts[1] = fmt.Sprintf("%d", pIdx)
			finalKeys = append(finalKeys, strings.Join(parts, "."))
		}
	}
	sort.Strings(finalKeys)
	n := len(finalKeys)
	node := u32(nil, 0xaccc, 1, 0, 0, uint32(n))
	for i := 0; i < n; i++ {
		node = u32(node, 0)
	}
	for i := 0; i <= n; i++ {
		node = u32(node, 0xffffffff)
	}
	for i := 0; i < n; i++ {
		node = binary.LittleEndian.AppendUint16(node, uint16(i*2))
	}
	node = binary.LittleEndian.AppendUint16(node, uint16(n*2))
	for i := 0; i < n; i++ {
		node = binary.LittleEndian.AppendUint16(node, 1)
		node = binary.LittleEndian.AppendUint16(node, uint16(i))
	}
	node = binary.LittleEndian.AppendUint16(node, uint16(n))
	off := 0
	for _, k := range finalKeys {
		node = binary.LittleEndian.AppendUint16(node, uint16(off))
		off += len(k) + 1
	}
	node = binary.LittleEndian.AppendUint16(node, uint16(off))
	for _, k := range finalKeys {
		node = append(node, k...)
		node = append(node, 0)
	}
	index := make([]byte, page*2)
	copy(index[page:], node)
	dm := u32(nil, 0xabcd, 1, 1, 2, 2, 2, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xdcba)
	im := u32(nil, 0xabcd, 1, 1, 2, 2, 2, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xdcba)
	return map[string][]byte{"OBJECTS.DATA": data, "INDEX.BTR": index, "MAPPING1.MAP": append(dm, im...)}
}

func TestParserActiveScriptFallbackAndBounds(t *testing.T) {
	longScript := "CreateObject(\"WScript.Shell\").Run \"" + strings.Repeat("A", 2500) + "\""
	longQuery := "SELECT * FROM __InstanceCreationEvent WITHIN 10 WHERE " + strings.Repeat("X", 1500)
	bundle := buildSyntheticBundle(t, []synthObj{
		{
			className: "CommandLineEventConsumer",
			instName:  "execOnly",
			props: []synthProp{
				{"Name", "execOnly", 8, true},
				{"CommandLineTemplate", "", 8, false},
				{"ExecutablePath", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, 8, false},
			},
		},
		{
			className: "ActiveScriptEventConsumer",
			instName:  "scriptInline",
			props: []synthProp{
				{"Name", "scriptInline", 8, true},
				{"ScriptingEngine", "VBScript", 8, false},
				{"ScriptText", longScript, 8, false},
				{"ScriptFileName", "", 8, false},
			},
		},
		{
			className: "ActiveScriptEventConsumer",
			instName:  "scriptFile",
			props: []synthProp{
				{"Name", "scriptFile", 8, true},
				{"ScriptingEngine", "JScript", 8, false},
				{"ScriptText", "", 8, false},
				{"ScriptFileName", `C:\ProgramData\maintenance.js`, 8, false},
			},
		},
		{
			className: "__EventFilter",
			instName:  "longFilter",
			props: []synthProp{
				{"Name", "longFilter", 8, true},
				{"Query", longQuery, 8, false},
				{"QueryLanguage", "WQL", 8, false},
			},
		},
	})
	abs, ctx := materializeFiles(t, bundle)
	got, err := New().ParseWithContext(abs, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Events) != 4 {
		t.Fatalf("got %d events, want 4", len(got.Events))
	}
	byName := map[string]model.Event{}
	for _, ev := range got.Events {
		if n := ev.Extra["wmi_consumer_name"]; n != "" {
			byName[n] = ev
		}
		if n := ev.Extra["wmi_filter_name"]; n != "" {
			byName[n] = ev
		}
	}

	execEv, ok := byName["execOnly"]
	if !ok {
		t.Fatal("missing execOnly consumer")
	}
	if execEv.CommandLine != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Fatalf("CommandLine fallback = %q", execEv.CommandLine)
	}
	if execEv.Extra["wmi_executable_path"] != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Fatalf("wmi_executable_path = %q", execEv.Extra["wmi_executable_path"])
	}
	if execEv.Extra["wmi_consumer_type"] != "CommandLineEventConsumer" {
		t.Fatalf("wmi_consumer_type = %q", execEv.Extra["wmi_consumer_type"])
	}

	inlineEv, ok := byName["scriptInline"]
	if !ok {
		t.Fatal("missing scriptInline consumer")
	}
	if len(inlineEv.CommandLine) != maxScriptTextBytes || len(inlineEv.Extra["wmi_script_text"]) != maxScriptTextBytes {
		t.Fatalf("script text not bounded to %d bytes: cmd=%d extra=%d", maxScriptTextBytes, len(inlineEv.CommandLine), len(inlineEv.Extra["wmi_script_text"]))
	}
	if inlineEv.Extra["wmi_scripting_engine"] != "VBScript" || inlineEv.Extra["wmi_consumer_type"] != "ActiveScriptEventConsumer" {
		t.Fatalf("ActiveScript metadata mismatch: %+v", inlineEv.Extra)
	}

	fileEv, ok := byName["scriptFile"]
	if !ok {
		t.Fatal("missing scriptFile consumer")
	}
	if fileEv.CommandLine != `C:\ProgramData\maintenance.js` || fileEv.Extra["wmi_script_filename"] != `C:\ProgramData\maintenance.js` {
		t.Fatalf("ScriptFileName fallback mismatch: cmd=%q extra=%+v", fileEv.CommandLine, fileEv.Extra)
	}
	if fileEv.Extra["wmi_scripting_engine"] != "JScript" {
		t.Fatalf("wmi_scripting_engine = %q", fileEv.Extra["wmi_scripting_engine"])
	}

	filterEv, ok := byName["longFilter"]
	if !ok {
		t.Fatal("missing longFilter event")
	}
	if len(filterEv.Extra["wmi_query"]) != maxQueryBytes {
		t.Fatalf("wmi_query length = %d, want %d", len(filterEv.Extra["wmi_query"]), maxQueryBytes)
	}
	if filterEv.Extra["wmi_query_language"] != "WQL" {
		t.Fatalf("wmi_query_language = %q", filterEv.Extra["wmi_query_language"])
	}
}
func TestParserNoAdjacentFallbackAndContainedNoSymlinks(t *testing.T) {
	for _, mode := range []string{"nocontext", "missing", "duplicate", "escape", "symlink", "parentsymlink", "wrongprimary", "mismatchedhash"} {
		t.Run(mode, func(t *testing.T) {
			abs, ctx := materializedBundle(t)
			switch mode {
			case "nocontext":
				ctx = parsers.ParseContext{}
			case "missing":
				ctx.BundleFiles = ctx.BundleFiles[:1]
			case "duplicate":
				ctx.BundleFiles = append(ctx.BundleFiles, ctx.BundleFiles[0])
			case "escape":
				ctx.BundleFiles[0].Path = "../outside"
			case "symlink":
				member := ctx.BundleFiles[0]
				old := filepath.Join(ctx.EvidenceRoot, member.Path)
				other := filepath.Join(t.TempDir(), "source")
				if err := os.Rename(old, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, old); err != nil {
					t.Fatal(err)
				}
			case "parentsymlink":
				if err := os.Symlink(ctx.EvidenceRoot, filepath.Join(ctx.EvidenceRoot, "link")); err != nil {
					t.Fatal(err)
				}
				ctx.BundleFiles[0].Path = "link/" + ctx.BundleFiles[0].Path
			case "wrongprimary":
				abs = filepath.Join(ctx.EvidenceRoot, "other")
			case "mismatchedhash":
				ctx.BundleFiles[0].SHA256 = strings.Repeat("0", 64)
			}
			if got, err := New().ParseWithContext(abs, ctx); err == nil || len(got.Events) != 0 {
				t.Fatalf("unsafe/unadmitted bundle accepted mode=%s", mode)
			}
		})
	}
	if _, err := New().Parse("OBJECTS.DATA"); !errors.Is(err, wmirepo.ErrMissingBundle) {
		t.Fatalf("standalone parser falsely supports adjacency: %v", err)
	} else if !strings.Contains(err.Error(), "missing companion WMI repository files (INDEX.BTR / MAPPING*.MAP required alongside OBJECTS.DATA)") {
		t.Fatalf("missing clear companion error message: %v", err)
	}
	p := New()
	if !p.Detect(`folder\objects.data`) || p.Detect("INDEX.BTR") || p.Detect("MAPPING1.MAP") {
		t.Fatal("bundle members claimed as independent repositories")
	}
}
