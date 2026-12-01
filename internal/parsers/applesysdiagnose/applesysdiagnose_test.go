package applesysdiagnose

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func syntheticHighRiskIPS() string {
	hdr := `{"app_name":"IMTranscoderAgent","timestamp":"2025-05-10 14:22:01.123456 -0700","app_version":"10.0","slice_uuid":"11111111-2222-3333-4444-555555555555","build_version":"1400","bug_type":"309","os_version":"macOS 15.4 (24E248)","incident_id":"A1B2C3D4-E5F6-7890-ABCD-EF1234567890"}`
	body := `{
  "procName": "IMTranscoderAgent",
  "procPath": "/System/Library/PrivateFrameworks/IMTranscoderAgent.framework/XPCServices/IMTranscoderAgent.xpc/Contents/MacOS/IMTranscoderAgent",
  "pid": 2468,
  "parentProc": "launchd",
  "parentPid": 1,
  "coalitionName": "com.apple.imtranscoding.IMTranscoderAgent",
  "exception": {
    "type": "EXC_BAD_ACCESS",
    "signal": "SIGSEGV",
    "subtype": "KERN_INVALID_ADDRESS at 0x0000000000000018 possible PAC failure",
    "codes": "0x0000000000000001, 0x0000000000000018"
  },
  "termination": {
    "namespace": "SIGNAL",
    "code": 11,
    "indicator": "Segmentation fault: 11",
    "byProc": "exc handler",
    "reasons": ["Namespace SIGNAL, Code 11 Segmentation fault: 11"]
  },
  "faultingThread": 0,
  "threads": [
    {
      "triggered": true,
      "frames": [
        {"imageIndex": 0, "imageOffset": 4096, "symbol": "IIO_ReadPDFStream"},
        {"imageIndex": 1, "imageOffset": 8192, "symbol": "CGImageSourceCreateImageAtIndex"},
        {"imageIndex": 2, "imageOffset": 12288, "symbol": "IMTranscodePayload"},
        {"imageIndex": 2, "imageOffset": 16384, "symbol": "IMDispatchMessage"},
        {"imageIndex": 3, "imageOffset": 20480, "symbol": "_dispatch_client_callout"},
        {"imageIndex": 3, "imageOffset": 24576, "symbol": "sixth_frame_must_be_excluded"}
      ]
    }
  ],
  "usedImages": [
    {"name": "ImageIO", "path": "/System/Library/Frameworks/ImageIO.framework/ImageIO"},
    {"name": "CoreGraphics", "path": "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"},
    {"name": "IMTranscoderAgent", "path": "/System/Library/PrivateFrameworks/IMTranscoderAgent.framework/IMTranscoderAgent"},
    {"name": "libdispatch.dylib", "path": "/usr/lib/system/libdispatch.dylib"}
  ]
}`
	return hdr + "\n" + body
}

func syntheticBenignIPS() string {
	hdr := `{"app_name":"SampleCalc","timestamp":"2025-05-10T14:22:01Z","app_version":"2.1","slice_uuid":"99999999-8888-7777-6666-555555555555","build_version":"42","bug_type":"309","os_version":"macOS 15.4 (24E248)","incident_id":"11112222-3333-4444-5555-666677778888"}`
	body := `{
  "procName": "SampleCalc",
  "procPath": "/Applications/SampleCalc.app/Contents/MacOS/SampleCalc",
  "pid": 8888,
  "parentProc": "launchd",
  "parentPid": 1,
  "exception": {
    "type": "EXC_CRASH",
    "signal": "SIGABRT",
    "subtype": "assertion failed",
    "codes": "0x0000000000000000, 0x0000000000000000"
  },
  "termination": {
    "namespace": "SIGNAL",
    "code": 6,
    "indicator": "Abort trap: 6",
    "byProc": "SampleCalc"
  },
  "faultingThread": 0,
  "threads": [
    {
      "triggered": true,
      "frames": [
        {"imageIndex": 0, "imageOffset": 1024, "symbol": "abort"}
      ]
    }
  ],
  "usedImages": [
    {"name": "libsystem_c.dylib", "path": "/usr/lib/system/libsystem_c.dylib"}
  ]
}`
	return hdr + "\n" + body
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

type tarEntrySpec struct {
	name     string
	typeflag byte
	linkname string
	body     []byte
}

func buildTarGz(t *testing.T, entries []tarEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0644,
			Typeflag: tf,
			Linkname: e.linkname,
			Size:     int64(len(e.body)),
		}
		if tf != tar.TypeReg && tf != tar.TypeRegA {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%s): %v", e.name, err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar Write(%s): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func assertRawEvidenceInvariants(t *testing.T, res parsers.ParseResult, forbiddenSecrets ...string) {
	t.Helper()
	if len(res.Events) != len(res.Raw) {
		t.Fatalf("Events/Raw length mismatch: %d vs %d", len(res.Events), len(res.Raw))
	}
	for i, ev := range res.Events {
		raw := res.Raw[i]
		if ev.SourceReference == "" {
			t.Errorf("event[%d] has empty SourceReference", i)
		}
		if ev.SourceReference != raw.SourceReference {
			t.Errorf("event[%d] SourceReference mismatch: %q vs %q", i, ev.SourceReference, raw.SourceReference)
		}
		if ev.ArtifactType != artifactAppleSysdiagnose {
			t.Errorf("event[%d] ArtifactType = %q, want %q", i, ev.ArtifactType, artifactAppleSysdiagnose)
		}
		if ev.EventType != eventAppleSysdiagnoseEntry {
			t.Errorf("event[%d] EventType = %q, want %q", i, ev.EventType, eventAppleSysdiagnoseEntry)
		}
		if ev.Parser != parserName {
			t.Errorf("event[%d] Parser = %q, want %q", i, ev.Parser, parserName)
		}
		var js map[string]any
		if err := json.Unmarshal([]byte(raw.Raw), &js); err != nil {
			t.Errorf("raw[%d] is not valid JSON: %v (raw=%q)", i, err, raw.Raw)
		}
		for _, secret := range forbiddenSecrets {
			if strings.Contains(raw.Raw, secret) {
				t.Errorf("raw[%d] leaked secret %q", i, secret)
			}
			if strings.Contains(ev.CommandLine, secret) {
				t.Errorf("event[%d].CommandLine leaked secret %q", i, secret)
			}
			for k, v := range ev.Extra {
				if strings.Contains(v, secret) {
					t.Errorf("event[%d].Extra[%q] leaked secret %q", i, k, secret)
				}
			}
		}
	}
}

func TestIdentity(t *testing.T) {
	p := New()
	if p.Name() != "applesysdiagnose@1" {
		t.Fatalf("Name() = %q, want applesysdiagnose@1", p.Name())
	}
	if p.ArtifactType() != "apple_sysdiagnose" {
		t.Fatalf("ArtifactType() = %q, want apple_sysdiagnose", p.ArtifactType())
	}
}

func TestParseHighRiskIPSAndGzipVariant(t *testing.T) {
	p := New()
	dir := t.TempDir()

	plainPath := filepath.Join(dir, "IMTranscoderAgent-2025-05-10-142201.ips")
	ipsData := []byte(syntheticHighRiskIPS())
	if err := os.WriteFile(plainPath, ipsData, 0600); err != nil {
		t.Fatal(err)
	}

	gzPath := filepath.Join(dir, "IMTranscoderAgent-2025-05-10-142201.ips.gz")
	if err := os.WriteFile(gzPath, gzipBytes(t, ipsData), 0600); err != nil {
		t.Fatal(err)
	}

	wantTS := time.Date(2025, 5, 10, 21, 22, 1, 123456000, time.UTC)

	for _, tc := range []struct {
		name    string
		absPath string
		evPath  string
	}{
		{"plain_ips", plainPath, "Library/Logs/DiagnosticReports/IMTranscoderAgent-2025-05-10-142201.ips"},
		{"gzip_ips", gzPath, "Library/Logs/DiagnosticReports/IMTranscoderAgent-2025-05-10-142201.ips.gz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := p.ParseWithContext(tc.absPath, parsers.ParseContext{EvidencePath: tc.evPath})
			if err != nil {
				t.Fatalf("ParseWithContext failed: %v", err)
			}
			assertRawEvidenceInvariants(t, res)
			if len(res.Events) != 1 {
				t.Fatalf("got %d events, want 1", len(res.Events))
			}
			ev := res.Events[0]
			if !ev.Timestamp.Equal(wantTS) || ev.Timestamp.Location() != time.UTC {
				t.Errorf("Timestamp = %v (%v), want %v UTC", ev.Timestamp, ev.Timestamp.Location(), wantTS)
			}
			if res.Coverage.Undated != 0 || res.Coverage.Mapped != 1 || res.Coverage.RecordsRead != 1 {
				t.Errorf("unexpected coverage: %+v", res.Coverage)
			}
			if ev.FilePath != tc.evPath {
				t.Errorf("FilePath = %q, want %q", ev.FilePath, tc.evPath)
			}
			if ev.ProcessName != "IMTranscoderAgent" {
				t.Errorf("ProcessName = %q, want IMTranscoderAgent", ev.ProcessName)
			}
			if !strings.HasSuffix(ev.ProcessPath, "/IMTranscoderAgent") {
				t.Errorf("ProcessPath = %q", ev.ProcessPath)
			}
			if ev.PID != 2468 || ev.PPID != 1 {
				t.Errorf("PID/PPID = %d/%d, want 2468/1", ev.PID, ev.PPID)
			}
			checks := map[string]string{
				"record_kind":          "ips_crash",
				"app_name":             "IMTranscoderAgent",
				"proc_name":            "IMTranscoderAgent",
				"parent_proc":          "launchd",
				"pid":                  "2468",
				"bug_type":             "309",
				"os_version":           "macOS 15.4 (24E248)",
				"incident_id":          "A1B2C3D4-E5F6-7890-ABCD-EF1234567890",
				"exception_type":       "EXC_BAD_ACCESS",
				"exception_signal":     "SIGSEGV",
				"is_memory_corruption": "true",
				"is_high_risk_target":  "true",
			}
			for k, want := range checks {
				if got := ev.Extra[k]; got != want {
					t.Errorf("Extra[%q] = %q, want %q", k, got, want)
				}
			}
			frames := ev.Extra["faulting_frames"]
			if !strings.Contains(frames, "ImageIO!IIO_ReadPDFStream") ||
				!strings.Contains(frames, "CoreGraphics!CGImageSourceCreateImageAtIndex") ||
				!strings.Contains(frames, "libdispatch.dylib!_dispatch_client_callout") {
				t.Errorf("faulting_frames missing resolved top frames: %q", frames)
			}
			if strings.Contains(frames, "sixth_frame_must_be_excluded") {
				t.Errorf("faulting_frames should be capped at top 5 frames: %q", frames)
			}
			if ev.Extra["claim_note"] == "" {
				t.Errorf("claim_note is empty")
			}
		})
	}
}

func TestParseBenignIPS(t *testing.T) {
	p := New()
	dir := t.TempDir()
	ipsPath := filepath.Join(dir, "SampleCalc-2025-05-10.ips.synced")
	if err := os.WriteFile(ipsPath, []byte(syntheticBenignIPS()), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := p.Parse(ipsPath)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	assertRawEvidenceInvariants(t, res)
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["is_memory_corruption"] != "false" {
		t.Errorf("is_memory_corruption = %q, want false", ev.Extra["is_memory_corruption"])
	}
	if ev.Extra["is_high_risk_target"] != "false" {
		t.Errorf("is_high_risk_target = %q, want false", ev.Extra["is_high_risk_target"])
	}
	wantTS := time.Date(2025, 5, 10, 14, 22, 1, 0, time.UTC)
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if ev.Extra["termination_reason"] == "" {
		t.Errorf("expected non-empty termination_reason from namespace/indicator/byProc")
	}
}

func TestParseUndatedAndContentDetectedIPS(t *testing.T) {
	p := New()
	dir := t.TempDir()
	// Renamed file without .ips extension and missing timestamp -> content detection + Undated++
	content := `{"app_name":"Safari","bug_type":"309","os_version":"macOS 15.4"}` + "\n" +
		`{"procName":"Safari","procPath":"/Applications/Safari.app/Contents/MacOS/Safari","pid":333,"exception":{"type":"EXC_GUARD","signal":"SIGKILL"}}`
	renamedPath := filepath.Join(dir, "renamed_crash_blob.dat")
	if err := os.WriteFile(renamedPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	if !p.DetectContent([]byte(content)) {
		t.Fatalf("DetectContent should match renamed Apple .ips JSON")
	}
	res, err := p.Parse(renamedPath)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	assertRawEvidenceInvariants(t, res)
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	if !res.Events[0].Timestamp.IsZero() {
		t.Errorf("expected zero Timestamp for missing timestamp, got %v", res.Events[0].Timestamp)
	}
	if res.Coverage.Undated != 1 {
		t.Errorf("Coverage.Undated = %d, want 1", res.Coverage.Undated)
	}
	if res.Events[0].Extra["is_memory_corruption"] != "true" || res.Events[0].Extra["is_high_risk_target"] != "true" {
		t.Errorf("unexpected flags: mem=%q target=%q", res.Events[0].Extra["is_memory_corruption"], res.Events[0].Extra["is_high_risk_target"])
	}
}

func TestParseSysdiagnoseTarGz(t *testing.T) {
	p := New()
	dir := t.TempDir()

	psContent := strings.Join([]string{
		"USER               PID  %CPU %MEM      VSZ    RSS   TT  STAT STARTED      TIME COMMAND",
		"root                 1   0.0  0.1 40812345  12345   ??  Ss   10May25   0:12.34 /sbin/launchd",
		"alice             4321  12.3  1.5 41000000  54321 s001  R+   14:20PM   0:01.02 /tmp/.implant --api-key=SUPER_SECRET_KEY_999 --token=BearerSecretXYZ API_TOKEN=ENV_SECRET_888 https://c2.example.com/beacon",
	}, "\n")

	netstatContent := strings.Join([]string{
		"Active Internet connections (including servers)",
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat    pid   epid  state    options",
		"tcp4       0      0  192.0.2.10.51234       203.0.113.45.443       ESTABLISHED 131072 131072   4321      0 0x0102 0x00000004",
		"tcp6       0      0  2001:db8::1.54321      2001:db8::2.8443       ESTABLISHED 131072 131072   4321      0 0x0102 0x00000004",
		"tcp4       0      0  192.0.2.10:50000       198.51.100.22:8080     ESTABLISHED 131072 131072   5555      0 0x0102 0x00000004",
		"udp4       0      0  192.0.2.10.5353        *.*                                196724   9216    234      0 0x0000 0x00000000",
		"Active LOCAL (UNIX) domain sockets",
		"Address          Type   Recv-Q Send-Q            Inode             Conn             Refs          Nextref Addr",
		"1234567890abcdef stream      0      0                0 1234567890abcdef                0                0 /var/run/syslog",
	}, "\n")

	lsofContent := strings.Join([]string{
		"COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF                NODE NAME",
		"launchd       1   root  cwd    DIR               1,14      640                   2 /",
		"Finder      500  alice  txt    REG               1,14    90000              100001 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
		"implant    4321  alice  txt    REG               1,14    81920              987654 /tmp/.implant",
		"implant    4321  alice    3u  IPv4 0x1234567890abcdef      0t0                 TCP 192.0.2.10:51234->203.0.113.45:443 (ESTABLISHED)",
		"safari     2000  alice   14u  IPv6 0xabcdef1234567890      0t0                 TCP [2001:db8::1]:54321->[2001:db8::2]:8443 (ESTABLISHED)",
		"python3    5555  alice    5r   REG               1,14     1024              111222 /Users/Shared/stage2.py",
		"loader     6666  alice  txt    REG               1,14    40960              222333 /var/mobile/tmp/loader (deleted)",
	}, "\n")

	tarBytes := buildTarGz(t, []tarEntrySpec{
		{name: "../etc/passwd", body: []byte("root:x:0:0:root:/root:/bin/sh\n")},
		{name: "sysdiagnose_2025.05.10_14-22-00/evil_symlink", typeflag: tar.TypeSymlink, linkname: "/etc/shadow"},
		{name: "sysdiagnose_2025.05.10_14-22-00/._ps.txt", body: []byte("AppleDouble garbage")},
		{name: "sysdiagnose_2025.05.10_14-22-00/README.txt", body: []byte("unrelated readme")},
		{name: "sysdiagnose_2025.05.10_14-22-00/crashes/IMTranscoderAgent-2025-05-10.ips", body: []byte(syntheticHighRiskIPS())},
		{name: "sysdiagnose_2025.05.10_14-22-00/ps.txt", body: []byte(psContent)},
		{name: "sysdiagnose_2025.05.10_14-22-00/logs/networking/netstat.txt", body: []byte(netstatContent)},
		{name: "sysdiagnose_2025.05.10_14-22-00/lsof.txt", body: []byte(lsofContent)},
	})

	tarPath := filepath.Join(dir, "sysdiagnose_2025.05.10_14-22-00.tar.gz")
	if err := os.WriteFile(tarPath, tarBytes, 0600); err != nil {
		t.Fatal(err)
	}

	evPath := "triage/sysdiagnose_2025.05.10_14-22-00.tar.gz"
	res, err := p.ParseWithContext(tarPath, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext(tar.gz) failed: %v", err)
	}

	assertRawEvidenceInvariants(t, res, "SUPER_SECRET_KEY_999", "BearerSecretXYZ", "ENV_SECRET_888", "root:x:0:0")

	byKind := map[string][]model.Event{}
	for _, ev := range res.Events {
		byKind[ev.Extra["record_kind"]] = append(byKind[ev.Extra["record_kind"]], ev)
	}

	// 1. IPS crash inside tar
	if len(byKind["ips_crash"]) != 1 {
		t.Fatalf("ips_crash count = %d, want 1", len(byKind["ips_crash"]))
	}
	ipsEv := byKind["ips_crash"][0]
	if ipsEv.Extra["is_memory_corruption"] != "true" || ipsEv.Extra["is_high_risk_target"] != "true" {
		t.Errorf("tar ips_crash triage flags wrong: %+v", ipsEv.Extra)
	}

	// 2. ps.txt inside tar
	if len(byKind["sysdiagnose_ps"]) != 2 {
		t.Fatalf("sysdiagnose_ps count = %d, want 2", len(byKind["sysdiagnose_ps"]))
	}
	var sawLaunchd, sawImplant bool
	for _, ev := range byKind["sysdiagnose_ps"] {
		if !ev.Timestamp.IsZero() {
			t.Errorf("sysdiagnose_ps event should have zero Timestamp, got %v", ev.Timestamp)
		}
		switch ev.PID {
		case 1:
			sawLaunchd = true
			if ev.Extra["suspicious_path"] != "false" {
				t.Errorf("launchd suspicious_path = %q, want false", ev.Extra["suspicious_path"])
			}
		case 4321:
			sawImplant = true
			if ev.Extra["suspicious_path"] != "true" {
				t.Errorf("/tmp/.implant suspicious_path = %q, want true", ev.Extra["suspicious_path"])
			}
			if ev.Extra["process_path"] != "/tmp/.implant" {
				t.Errorf("process_path = %q, want /tmp/.implant", ev.Extra["process_path"])
			}
			if !strings.Contains(ev.Extra["command_line"], "<redacted>") {
				t.Errorf("expected redacted placeholder in command_line: %q", ev.Extra["command_line"])
			}
		}
	}
	if !sawLaunchd || !sawImplant {
		t.Errorf("missing expected ps records: launchd=%v implant=%v", sawLaunchd, sawImplant)
	}

	// 3. netstat.txt inside tar (macOS dot-port IPv4, dot-port IPv6, colon-port, UDP)
	if len(byKind["sysdiagnose_netstat"]) != 4 {
		t.Fatalf("sysdiagnose_netstat count = %d, want 4", len(byKind["sysdiagnose_netstat"]))
	}
	ns0 := byKind["sysdiagnose_netstat"][0]
	if ns0.NetworkSource != "192.0.2.10" || ns0.NetworkDest != "203.0.113.45" || ns0.NetworkDestPort != 443 {
		t.Errorf("netstat[0] endpoints = %s -> %s:%d, want 192.0.2.10 -> 203.0.113.45:443",
			ns0.NetworkSource, ns0.NetworkDest, ns0.NetworkDestPort)
	}
	if ns0.Extra["remote_ip"] != "203.0.113.45" || ns0.Extra["remote_port"] != "443" ||
		ns0.Extra["state"] != "ESTABLISHED" || ns0.Extra["pid"] != "4321" || ns0.Extra["protocol"] != "tcp4" {
		t.Errorf("netstat[0] extra mismatch: %+v", ns0.Extra)
	}
	ns1 := byKind["sysdiagnose_netstat"][1]
	if ns1.NetworkSource != "2001:db8::1" || ns1.NetworkDest != "2001:db8::2" || ns1.NetworkDestPort != 8443 {
		t.Errorf("netstat[1] IPv6 dot-port endpoints = %s -> %s:%d",
			ns1.NetworkSource, ns1.NetworkDest, ns1.NetworkDestPort)
	}
	ns2 := byKind["sysdiagnose_netstat"][2]
	if ns2.NetworkDest != "198.51.100.22" || ns2.NetworkDestPort != 8080 || ns2.Extra["pid"] != "5555" {
		t.Errorf("netstat[2] colon-port mismatch: dest=%s:%d extra=%+v", ns2.NetworkDest, ns2.NetworkDestPort, ns2.Extra)
	}
	ns3 := byKind["sysdiagnose_netstat"][3]
	if ns3.Extra["protocol"] != "udp4" || ns3.Extra["pid"] != "234" || ns3.NetworkDest != "" {
		t.Errorf("netstat[3] udp4 mismatch: dest=%q extra=%+v", ns3.NetworkDest, ns3.Extra)
	}

	// 4. lsof.txt inside tar (5 targeted rows; routine launchd / and Finder filtered)
	if len(byKind["sysdiagnose_lsof"]) != 5 {
		t.Fatalf("sysdiagnose_lsof count = %d, want 5", len(byKind["sysdiagnose_lsof"]))
	}
	for _, ev := range byKind["sysdiagnose_lsof"] {
		if strings.Contains(ev.Extra["target"], "Finder.app") {
			t.Errorf("routine Finder.app lsof row should have been filtered")
		}
	}

	// 5. Unsafe traversal/symlink skip note present in coverage
	foundUnsafeNote := false
	for _, note := range res.Coverage.Notes {
		if strings.Contains(note, "unsafe tar entries") {
			foundUnsafeNote = true
		}
	}
	if !foundUnsafeNote {
		t.Errorf("expected coverage note about skipped unsafe tar entries, got %v", res.Coverage.Notes)
	}

	// Undated count must equal ps (2) + netstat (4) + lsof (5) = 11 (IPS was dated)
	if res.Coverage.Undated != 11 {
		t.Errorf("Coverage.Undated = %d, want 11", res.Coverage.Undated)
	}
}

func TestOversizedTarMemberSkipped(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// Build a tar.gz containing a > 4 MiB ps.txt member and a valid small .ips member.
	hugePS := append([]byte("USER PID %CPU %MEM COMMAND\n"), bytes.Repeat([]byte("a"), maxTarMemberBytes+1024)...)
	tarBytes := buildTarGz(t, []tarEntrySpec{
		{name: "sysdiagnose_2025/ps.txt", body: hugePS},
		{name: "sysdiagnose_2025/crashes/SampleCalc.ips", body: []byte(syntheticBenignIPS())},
	})
	tarPath := filepath.Join(dir, "sysdiagnose_oversize.tar.gz")
	if err := os.WriteFile(tarPath, tarBytes, 0600); err != nil {
		t.Fatal(err)
	}

	res, err := p.Parse(tarPath)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	assertRawEvidenceInvariants(t, res)
	if len(res.Events) != 1 || res.Events[0].Extra["record_kind"] != "ips_crash" {
		t.Fatalf("expected only the 1 valid ips_crash event, got %d", len(res.Events))
	}
	foundOversizeNote := false
	for _, note := range res.Coverage.Notes {
		if strings.Contains(note, "exceeding 4 MiB") {
			foundOversizeNote = true
		}
	}
	if !foundOversizeNote {
		t.Errorf("expected oversized tar member note, got %v", res.Coverage.Notes)
	}
}

func TestStandaloneExtractedSysdiagnoseTextFiles(t *testing.T) {
	p := New()
	dir := t.TempDir()

	psPath := filepath.Join(dir, "ps.txt")
	if err := os.WriteFile(psPath, []byte("UID PID PPID C STIME TTY TIME CMD\n501 9001 1 0 14:22PM ?? 0:00.12 /Users/Shared/runner --password=SecretPass123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := p.ParseWithContext(psPath, parsers.ParseContext{EvidencePath: "sysdiagnose_2025.05.10/ps.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(ps.txt) failed: %v", err)
	}
	assertRawEvidenceInvariants(t, res, "SecretPass123")
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	if res.Events[0].Extra["ppid"] != "1" || res.Events[0].Extra["suspicious_path"] != "true" {
		t.Errorf("unexpected standalone ps extra: %+v", res.Events[0].Extra)
	}
}

func TestZeroCollisionDetectionAndConfirmation(t *testing.T) {
	p := New()

	// --- Detect(relPath) ---
	detectShouldMatch := []string{
		"Library/Logs/DiagnosticReports/IMTranscoderAgent-2025-05-10.ips",
		"private/var/mobile/Library/Logs/CrashReporter/BlastDoor.ips.synced",
		"crashes/WebContent.ips.gz",
		"triage/sysdiagnose_2025.05.10_14-22-00.tar.gz",
		"sysdiagnose_host.tgz",
		"sysdiagnose_2025.05.10/ps.txt",
		"evidence/sysdiagnose_macbook/logs/networking/netstat.txt",
		`evidence\sysdiagnose_ios\lsof.txt`,
	}
	for _, rel := range detectShouldMatch {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	detectShouldReject := []string{
		"",
		"Library/Logs/DiagnosticReports/._IMTranscoderAgent.ips",
		"triage/._sysdiagnose_2025.tar.gz",
		"sysdiagnose_2025/._ps.txt",
		// Linux UAC / live_response anti-collision
		"uac/live_response/process/ps.txt",
		"live_response/network/netstat.txt",
		"triage/process/ps.txt",
		"triage/network/netstat.txt",
		"triage/lsof.txt",
		"ps.txt",
		"netstat.txt",
		"lsof.txt",
		// Generic archives and unrelated JSON
		"backups/archive.tar.gz",
		"logs/cloudtrail_2025.json",
		"logs/cloudtrail_2025.json.gz",
	}
	for _, rel := range detectShouldReject {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	// Build headers for DetectContent / ConfirmContent tests.
	ipsBytes := []byte(syntheticHighRiskIPS())
	ipsGzBytes := gzipBytes(t, ipsBytes)
	tarGzBytes := buildTarGz(t, []tarEntrySpec{
		{name: "sysdiagnose_2025/ps.txt", body: []byte("USER PID %CPU %MEM COMMAND\nroot 1 0.0 0.1 /sbin/launchd\n")},
	})
	genericTarGzBytes := buildTarGz(t, []tarEntrySpec{
		{name: "etc/hosts", body: []byte("127.0.0.1 localhost\n")},
	})
	gzippedPlainText := gzipBytes(t, []byte("just some plain text inside gzip, neither ips nor tar"))
	cloudTrailJSON := []byte(`{"Records":[{"eventVersion":"1.08","awsRegion":"us-east-1","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity"}]}`)
	psHeader := []byte("USER               PID  %CPU %MEM      VSZ    RSS   TT  STAT STARTED      TIME COMMAND\nroot 1 0.0 0.1 100 100 ?? Ss 10May25 0:01 /sbin/launchd\n")
	netstatHeader := []byte("Active Internet connections (including servers)\nProto Recv-Q Send-Q Local Address Foreign Address (state)\ntcp4 0 0 192.0.2.10.443 203.0.113.45.55555 ESTABLISHED\n")
	lsofHeader := []byte("COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\nlaunchd 1 root cwd DIR 1,14 640 2 /\n")

	// Truncate sniffs to parsers.SniffLength (512 bytes) to mirror discovery.
	snip := func(b []byte) []byte {
		if len(b) > parsers.SniffLength {
			return b[:parsers.SniffLength]
		}
		return b
	}

	// --- DetectContent ---
	if !p.DetectContent(snip(ipsBytes)) {
		t.Errorf("DetectContent(ips) = false, want true")
	}
	if !p.DetectContent(snip(ipsGzBytes)) {
		t.Errorf("DetectContent(ips.gz) = false, want true")
	}
	// Must NOT claim generic tar.gz, sysdiagnose tar.gz, ps/netstat/lsof, or CloudTrail by content alone!
	for _, tc := range []struct {
		name string
		hdr  []byte
	}{
		{"cloudtrail_json", cloudTrailJSON},
		{"generic_tar_gz", snip(genericTarGzBytes)},
		{"sysdiagnose_tar_gz", snip(tarGzBytes)},
		{"gzipped_plain_text", gzippedPlainText},
		{"ps_txt", psHeader},
		{"netstat_txt", netstatHeader},
		{"lsof_txt", lsofHeader},
		{"empty", nil},
		{"binary_junk", []byte{0x00, 0x01, 0x02, 0x03, 0xff}},
	} {
		if p.DetectContent(tc.hdr) {
			t.Errorf("DetectContent(%s) = true, want false", tc.name)
		}
	}

	// --- ConfirmContent ---
	for _, tc := range []struct {
		name string
		hdr  []byte
		want bool
	}{
		{"ips_plain", snip(ipsBytes), true},
		{"ips_gz", snip(ipsGzBytes), true},
		{"sysdiagnose_tar_gz_512b_snip", snip(tarGzBytes), true},
		{"ps_header", psHeader, true},
		{"netstat_header", netstatHeader, true},
		{"lsof_header", lsofHeader, true},
		{"cloudtrail_json", cloudTrailJSON, false},
		{"gzipped_plain_text", gzippedPlainText, false},
		{"prose_text", []byte("This is an analyst note mentioning PID and network activity.\n"), false},
		{"xml_doc", []byte("<?xml version=\"1.0\"?><plist></plist>"), false},
		{"binary_junk", []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00}, false},
	} {
		if got := p.ConfirmContent(tc.hdr); got != tc.want {
			t.Errorf("ConfirmContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
