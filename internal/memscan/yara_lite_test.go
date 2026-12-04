package memscan

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

func findYaraEvent(t *testing.T, evs []model.Event, ruleName string) model.Event {
	t.Helper()
	for _, e := range evs {
		if e.EventType == EventYaraMatch && e.Extra["yara_rule"] == ruleName {
			return e
		}
	}
	t.Fatalf("missing %s event for rule %q (got %d yara events)", EventYaraMatch, ruleName, len(eventsOfType(evs, EventYaraMatch)))
	return model.Event{}
}

func TestYaraLite_MatchesBuiltInRulesASCIIAndUTF16(t *testing.T) {
	const size = 1 << 20
	img := imageBuffer(size, 0)

	// 1. Mimikatz: mixed case ASCII + UTF-16LE within locality span.
	putAt(t, img, 0x01000, ascii("SeKuRlSa::LogonPasswords"))
	putAt(t, img, 0x01100, utf16le("gentilkiwi"))

	// 2. Cobalt Strike Beacon: ReflectiveLoader + beacon.x64.dll.
	putAt(t, img, 0x20000, ascii("ReflectiveLoader"))
	putAt(t, img, 0x20200, utf16le("BEACON.X64.DLL"))

	// 3. Sliver C2 implant markers.
	putAt(t, img, 0x40000, ascii("github.com/bishopfox/sliver/implant/sliver"))
	putAt(t, img, 0x40180, ascii("sliverpb.Envelope"))

	// 4. SoftEther VPN cascade config markers.
	putAt(t, img, 0x60000, ascii("declare CascadeList"))
	putAt(t, img, 0x60080, ascii("bool UseSecureNAT"))

	// 5. Meterpreter reflective loader markers.
	putAt(t, img, 0x80000, utf16le("metsrv.x64.dll"))
	putAt(t, img, 0x80100, ascii("stdapi_sys_process_execute"))

	// 6. Rubeus Kerberos tool (RequireAll "Rubeus." + AnyOf "kerberoast" in UTF-16LE).
	putAt(t, img, 0xa0000, utf16le("Rubeus.exe"))
	putAt(t, img, 0xa0120, utf16le("KeRbErOaSt"))

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, baseOptions())

	if rep.Counts[EventYaraMatch] != 6 {
		t.Fatalf("Counts[%s] = %d, want 6", EventYaraMatch, rep.Counts[EventYaraMatch])
	}

	expected := []struct {
		rule     string
		category string
		severity string
	}{
		{"mimikatz_sekurlsa_markers", "credential_access", "high"},
		{"cobalt_strike_beacon_markers", "c2_implant", "high"},
		{"sliver_implant_markers", "c2_implant", "high"},
		{"softether_cascade_config_markers", "tunneling", "medium"},
		{"meterpreter_reflective_loader", "c2_implant", "high"},
		{"rubeus_kerberos_tool", "credential_access", "high"},
	}

	for _, want := range expected {
		e := findYaraEvent(t, evs, want.rule)
		if e.Extra["claim_scope"] != "memory_byte_signature_presence" {
			t.Errorf("%s claim_scope = %q, want memory_byte_signature_presence", want.rule, e.Extra["claim_scope"])
		}
		if e.Extra["yara_category"] != want.category {
			t.Errorf("%s category = %q, want %q", want.rule, e.Extra["yara_category"], want.category)
		}
		if e.Extra["yara_severity"] != want.severity {
			t.Errorf("%s severity = %q, want %q", want.rule, e.Extra["yara_severity"], want.severity)
		}
		if e.Extra["sample_offsets"] == "" || e.Extra["physical_offset"] == "" {
			t.Errorf("%s missing offsets: sample=%q phys=%q", want.rule, e.Extra["sample_offsets"], e.Extra["physical_offset"])
		}
		if e.Extra["context"] == "" {
			t.Errorf("%s missing context snippet", want.rule)
		}
		if e.ArtifactType != model.ArtifactMemoryAnalysis || e.Parser != Name {
			t.Errorf("%s provenance = %q/%q", want.rule, e.ArtifactType, e.Parser)
		}
	}

	cov := findByExtra(t, evs, "event_role", "coverage_summary")
	if cov.Extra["yara_matches"] != "6" {
		t.Errorf("coverage yara_matches = %q, want 6", cov.Extra["yara_matches"])
	}
}

func TestYaraLite_NoFalsePositivesOnBenignMemoryOrSingleTokens(t *testing.T) {
	const size = 1 << 20
	img := imageBuffer(size, 0)

	// Ordinary Windows memory text with synthetic RFC 5737 / RFC 2606 values.
	putAt(t, img, 0x01000, ascii(`C:\Windows\System32\ntdll.dll kernel32.dll services.exe svchost.exe`))
	putAt(t, img, 0x02000, ascii(`GET /health HTTP/1.1 Host: updates.example.com X-Forwarded-For: 192.0.2.10`))
	putAt(t, img, 0x03000, utf16le(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`))

	// Isolated single tokens (each > 128 KiB apart) must NEVER trigger multi-token rules.
	putAt(t, img, 0x10000, ascii("gentilkiwi"))
	putAt(t, img, 0x40000, ascii("ReflectiveLoader"))
	putAt(t, img, 0x70000, ascii("declare VirtualHUB"))
	putAt(t, img, 0xa0000, ascii("kerberoast")) // without Rubeus.

	// Two tokens from the same rule placed > MaxSpan (64 KiB) apart must NOT match.
	putAt(t, img, 0xc0000, ascii("sliverpb.Envelope"))
	putAt(t, img, 0xe0000, ascii("sliver/handlers")) // 128 KiB away > 64 KiB MaxSpan

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, baseOptions())
	yaraEvs := eventsOfType(evs, EventYaraMatch)
	if len(yaraEvs) != 0 || rep.Counts[EventYaraMatch] != 0 {
		t.Fatalf("benign/isolated fixture produced false-positive YARA matches: %+v", yaraEvs)
	}
}

func TestYaraLite_DedupBoundedSampleOffsetsAndChunkStraddle(t *testing.T) {
	const chunk = 64 << 10
	const size = 8 * chunk // 512 KiB
	img := imageBuffer(size, 0)

	// Place 24 distinct clusters (each spaced > 4 KiB apart, using MaxSpan=1024 so
	// every cluster is cleanly distinct) plus 1 cluster straddling chunk boundary.
	for i := 0; i < 24; i++ {
		off := 0x1000 + i*0x4000
		if off+0x200 >= size {
			break
		}
		putAt(t, img, off, ascii("SYNTH_TOKEN_ONE"))
		putAt(t, img, off+128, ascii("SYNTH_TOKEN_TWO"))
	}
	// Straddle the chunk boundary at 6*chunk (0x60000): token 1 before, token 2 after.
	putAt(t, img, 6*chunk-64, ascii("SYNTH_TOKEN_ONE"))
	putAt(t, img, 6*chunk+64, ascii("SYNTH_TOKEN_TWO"))

	opts := Options{
		ChunkSize: chunk,
		Overlap:   4096,
		YaraLiteRules: []YaraLiteRule{
			{
				Name:     "synthetic_straddle_rule",
				Severity: "high",
				Category: "test",
				AnyOf: []YaraLitePattern{
					{Literal: []byte("SYNTH_TOKEN_ONE"), ASCII: true},
					{Literal: []byte("SYNTH_TOKEN_TWO"), ASCII: true},
				},
				MinAnyOf: 2,
				MaxSpan:  1024,
			},
		},
	}

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, opts)
	if rep.Counts[EventYaraMatch] != 1 {
		t.Fatalf("expected 1 deduplicated YARA event, got %d", rep.Counts[EventYaraMatch])
	}
	e := findYaraEvent(t, evs, "synthetic_straddle_rule")
	if e.Extra["occurrences"] != "25" {
		t.Fatalf("occurrences = %q, want 25 (24 clusters + 1 boundary-straddling cluster)", e.Extra["occurrences"])
	}
	offs := strings.Split(e.Extra["sample_offsets"], ",")
	if len(offs) != maxSampleOffsets {
		t.Fatalf("sample_offsets count = %d, want bounded cap %d", len(offs), maxSampleOffsets)
	}
}

func TestYaraLite_RedactsSecretsInContextSnippet(t *testing.T) {
	const size = 64 << 10
	img := imageBuffer(size, 0)
	// Adjacent synthetic credentials + 32-char synthetic hex hash around matching tokens.
	payload := "password=SynthDemoSecret99! sekurlsa::logonpasswords gentilkiwi Bearer fake_demo_jwt_token_xyz hash=0123456789abcdef0123456789abcdef"
	putAt(t, img, 0x1000, ascii(payload))

	_, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, baseOptions())
	e := findYaraEvent(t, evs, "mimikatz_sekurlsa_markers")
	ctx := e.Extra["context"]

	for _, leaked := range []string{"SynthDemoSecret99!", "fake_demo_jwt_token_xyz", "0123456789abcdef0123456789abcdef"} {
		if strings.Contains(ctx, leaked) {
			t.Errorf("context snippet leaked sensitive value %q: %q", leaked, ctx)
		}
	}
	if !strings.Contains(ctx, "[REDACTED]") {
		t.Errorf("expected [REDACTED] placeholder in context snippet: %q", ctx)
	}
	if len(ctx) > yaraContextMax {
		t.Errorf("context snippet length %d exceeds max %d", len(ctx), yaraContextMax)
	}
	for i := 0; i < len(ctx); i++ {
		if ctx[i] < 0x20 || ctx[i] > 0x7e {
			t.Fatalf("context contains non-printable byte %#x at %d", ctx[i], i)
		}
	}
}

func TestYaraLite_CustomRawBytesAndRequireAllViaNativeScanContract(t *testing.T) {
	const size = 64 << 10
	img := imageBuffer(size, 0)

	magic := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99, 0x13, 0x37}
	putAt(t, img, 0x2000, magic)
	putAt(t, img, 0x2040, utf16le("SYNTH_STAGE2_LOADER"))

	opts := Options{
		ExtraYaraLiteRules: []YaraLiteRule{
			{
				Name:        "synthetic_raw_magic_loader",
				Severity:    "high",
				Category:    "shellcode",
				Description: "Synthetic raw-byte header + UTF-16LE stage2 marker",
				RequireAll: []YaraLitePattern{
					{Literal: magic, RawBytes: true},
				},
				AnyOf: []YaraLitePattern{
					{Literal: []byte("SYNTH_STAGE2_LOADER"), Wide: true},
				},
				MinAnyOf: 1,
				MaxSpan:  4096,
			},
		},
	}

	var out []model.Event
	rep, err := New(opts).Scan(context.Background(), bytes.NewReader(img), size,
		[]memory.Extent{{Off: 0, Len: size}},
		func(e model.Event) error { out = append(out, e); return nil })
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Counts[EventYaraMatch] != 1 {
		t.Fatalf("Counts[%s] = %d, want 1", EventYaraMatch, rep.Counts[EventYaraMatch])
	}
	e := findYaraEvent(t, out, "synthetic_raw_magic_loader")
	if e.Extra["physical_offset"] != itoa(0x2000) {
		t.Errorf("physical_offset = %q, want %d", e.Extra["physical_offset"], 0x2000)
	}
	if e.Extra["encoding"] != "bytes" {
		t.Errorf("encoding = %q, want bytes", e.Extra["encoding"])
	}
	if e.Extra["matched_patterns"] != "2" {
		t.Errorf("matched_patterns = %q, want 2", e.Extra["matched_patterns"])
	}
}

func TestYaraLite_DisableOptionAndCap(t *testing.T) {
	const size = 64 << 10
	img := imageBuffer(size, 0)
	putAt(t, img, 0x1000, ascii("sekurlsa::logonpasswords gentilkiwi"))
	putAt(t, img, 0x2000, ascii("declare CascadeList declare VirtualHUB"))
	putAt(t, img, 0x3000, ascii("sliverpb.Envelope sliver/handlers"))

	// Disabled -> 0 matches.
	repOff, evsOff := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{DisableYaraLite: true})
	if repOff.Counts[EventYaraMatch] != 0 || len(eventsOfType(evsOff, EventYaraMatch)) != 0 {
		t.Fatalf("DisableYaraLite still emitted matches: %d", repOff.Counts[EventYaraMatch])
	}

	// Capped at 2 distinct rules -> 2 events + Capped flag set.
	repCap, evsCap := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{MaxYaraMatches: 2})
	if repCap.Counts[EventYaraMatch] != 2 || len(eventsOfType(evsCap, EventYaraMatch)) != 2 {
		t.Fatalf("MaxYaraMatches=2 emitted %d events, want 2", repCap.Counts[EventYaraMatch])
	}
	if !repCap.Capped[EventYaraMatch] {
		t.Fatal("expected rep.Capped[EventYaraMatch] == true")
	}
}

func TestYaraLite_LinuxMemfdFilelessExec(t *testing.T) {
	// 1. Positive: Python memfd_create + /proc/self/fd/ in the same memory window.
	const size = 256 << 10
	img1 := imageBuffer(size, 0)
	putAt(t, img1, 0x1000, ascii("import os; fd = os.memfd_create('x', 0); os.execv(f'/proc/self/fd/{fd}', ['x'])"))

	rep1, evs1 := scanFixture(t, img1, []Span{{Off: 0, Len: size}}, baseOptions())
	if rep1.Counts[EventYaraMatch] != 1 {
		t.Fatalf("positive memfd_create+/proc/self/fd/ Counts[%s] = %d, want 1", EventYaraMatch, rep1.Counts[EventYaraMatch])
	}
	e1 := findYaraEvent(t, evs1, "linux_memfd_fileless_exec")
	if e1.Extra["yara_severity"] != "high" {
		t.Errorf("yara_severity = %q, want high", e1.Extra["yara_severity"])
	}
	if e1.Extra["technique"] != "T1620" || e1.Extra["yara_technique"] != "T1620" {
		t.Errorf("technique=%q yara_technique=%q, want T1620", e1.Extra["technique"], e1.Extra["yara_technique"])
	}

	// 2. Positive: syscall(319 + fexecve (and /proc/%d/fd/) within MaxSpan.
	img2 := imageBuffer(size, 0)
	putAt(t, img2, 0x2000, ascii("fd = libc.syscall(319, b'', 1)"))
	putAt(t, img2, 0x2100, ascii("libc.fexecve(fd, argv, envp)"))
	rep2, evs2 := scanFixture(t, img2, []Span{{Off: 0, Len: size}}, baseOptions())
	if rep2.Counts[EventYaraMatch] != 1 {
		t.Fatalf("positive syscall(319+fexecve Counts[%s] = %d, want 1", EventYaraMatch, rep2.Counts[EventYaraMatch])
	}
	_ = findYaraEvent(t, evs2, "linux_memfd_fileless_exec")

	// 3. Negative: bare glibc symbol "memfd_create" alone, or creation-only / exec-only / out-of-span tokens -> 0 matches.
	imgNeg := imageBuffer(size, 0)
	putAt(t, imgNeg, 0x01000, ascii("libc.so.6\x00memfd_create\x00"))
	putAt(t, imgNeg, 0x15000, ascii("memfd_create syscall(319"))    // creation group only, no exec indicator nearby
	putAt(t, imgNeg, 0x2a000, ascii("/proc/self/fd/ fexecve"))      // exec group only, no memfd creation nearby
	putAt(t, imgNeg, 0x3e000, ascii("/proc/%d/fd/"))                // > 64 KiB from previous creation indicator

	repNeg, evsNeg := scanFixture(t, imgNeg, []Span{{Off: 0, Len: size}}, baseOptions())
	yaraNeg := eventsOfType(evsNeg, EventYaraMatch)
	if len(yaraNeg) != 0 || repNeg.Counts[EventYaraMatch] != 0 {
		t.Fatalf("negative Linux memfd fixture produced false-positive YARA matches: %+v", yaraNeg)
	}
}
