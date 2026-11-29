package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

var netBase = time.Date(2020, 9, 19, 2, 21, 47, 0, time.UTC)

func rdpConv(connections string) model.Event {
	return model.Event{ID: "c1", CaseID: "case", ArtifactType: model.ArtifactNetworkCapture, EventType: model.EventNetworkConnection,
		Timestamp: netBase, NetworkSource: "198.51.100.7", NetworkDest: "10.0.0.5", NetworkDestPort: 3389,
		Extra: map[string]string{"application": "rdp", "connections": connections, "rdp_cookie_user": "admin"}}
}

func rdpSession(id string) model.Event {
	return model.Event{ID: id, CaseID: "case", ArtifactType: model.ArtifactNetworkCapture, EventType: model.EventNetworkConnection,
		Timestamp: netBase.Add(time.Hour), NetworkSource: "198.51.100.7", NetworkDest: "10.0.0.5", NetworkDestPort: 3389,
		Extra: map[string]string{"application": "rdp", "session": "true", "client_port": "50123", "packets": "900"}}
}

func TestRDPBurst_ABurstAloneIsALowConfidenceLead(t *testing.T) {
	got := (rdpConnectionBurst{}).Evaluate([]model.Event{rdpConv("14000")})
	if len(got) != 1 || got[0].Severity != model.SeverityMedium || got[0].Confidence != model.ConfidenceLow {
		t.Fatalf("%+v", got)
	}
	for _, want := range []string{"14000", "password guessing", "scanner", `"admin"`, "not an authenticated identity", "No connection from this client went beyond a handshake"} {
		if !strings.Contains(got[0].Description, want) {
			t.Errorf("description lacks %q:\n%s", want, got[0].Description)
		}
	}
}

func TestRDPBurst_ASessionAfterTheBurstRaisesItAndPointsAtTheServerLogs(t *testing.T) {
	got := (rdpConnectionBurst{}).Evaluate([]model.Event{rdpConv("14000"), rdpSession("s1")})
	if len(got) != 1 || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceMedium || len(got[0].SupportingEvents) != 2 {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(got[0].Description, "client port 50123") || !strings.Contains(got[0].Description, "4624") {
		t.Errorf("%s", got[0].Description)
	}
}

func TestRDPBurst_OrdinaryReconnectionAndOtherTrafficAreNotReported(t *testing.T) {
	if got := (rdpConnectionBurst{}).Evaluate([]model.Event{rdpConv("49")}); len(got) != 0 {
		t.Errorf("49 connections is ordinary: %+v", got)
	}
	e := rdpConv("5000")
	e.Extra["application"] = "http"
	if got := (rdpConnectionBurst{}).Evaluate([]model.Event{e}); len(got) != 0 {
		t.Errorf("only Remote Desktop: %+v", got)
	}
	e = rdpConv("5000")
	e.ArtifactType = model.ArtifactMemoryAnalysis
	if got := (rdpConnectionBurst{}).Evaluate([]model.Event{e}); len(got) != 0 {
		t.Errorf("only a capture counts a connection burst: %+v", got)
	}
}

func fetch(id, host, status, sig, reassembly string) model.Event {
	return model.Event{ID: id, CaseID: "case", ArtifactType: model.ArtifactNetworkCapture, EventType: model.EventWebRequest,
		Timestamp: netBase, NetworkSource: "10.0.0.5", NetworkDest: "203.0.113.9", NetworkDestPort: 80,
		Extra: map[string]string{"http_host": host, "uri": "/tool.exe", "status": status, "file_signature": sig, "reassembly": reassembly,
			"filename": "tool.exe", "response_sha256": strings.Repeat("cd", 32), "response_size": "4096"}}
}

func TestExecutableFromBareAddress(t *testing.T) {
	got := (executableFromBareAddress{}).Evaluate([]model.Event{
		fetch("a", "203.0.113.9", "200", "Windows executable (MZ)", "complete"),
		fetch("b", "203.0.113.9", "200", "Windows executable (MZ)", "complete"), // the same object again
	})
	if len(got) != 1 || got[0].Severity != model.SeverityMedium || len(got[0].SupportingEvents) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, want := range []string{"2 time(s)", strings.Repeat("cd", 32), "does not show they were saved, run"} {
		if !strings.Contains(got[0].Description, want) {
			t.Errorf("lacks %q:\n%s", want, got[0].Description)
		}
	}
}

func TestExecutableFromBareAddress_NamedSitesAndNonProgramsAreNotReported(t *testing.T) {
	for name, e := range map[string]model.Event{
		"named site":   fetch("a", "dl.example", "200", "Windows executable (MZ)", "complete"),
		"image":        fetch("b", "203.0.113.9", "200", "PNG image", "complete"),
		"not found":    fetch("c", "203.0.113.9", "404", "Windows executable (MZ)", "complete"),
		"only a range": fetch("d", "203.0.113.9", "206", "Windows executable (MZ)", "complete"),
		"incomplete":   fetch("e", "203.0.113.9", "200", "Windows executable (MZ)", "incomplete"),
	} {
		if got := (executableFromBareAddress{}).Evaluate([]model.Event{e}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if !ipLiteral("203.0.113.9:8080") || !ipLiteral("[2001:db8::1]") || ipLiteral("dl.example:80") {
		t.Error("ipLiteral")
	}
}

func TestRDPBurst_ShortConnectionsAreNotASession(t *testing.T) {
	probe := rdpSession("s1")
	probe.Extra["packets"] = "22"
	got := (rdpConnectionBurst{}).Evaluate([]model.Event{rdpConv("14000"), probe})
	if len(got) != 1 || got[0].Severity != model.SeverityMedium || got[0].Confidence != model.ConfidenceLow {
		t.Fatalf("a 22-packet connection is negotiation, not a session: %+v", got)
	}
	if !strings.Contains(got[0].Description, "only 22 packets") {
		t.Errorf("%s", got[0].Description)
	}
}

func TestNetworkPortScan(t *testing.T) {
	makePorts := func(n int, est string, bytesToServer string) []model.Event {
		evs := make([]model.Event, 0, n)
		for i := 1; i <= n; i++ {
			evs = append(evs, model.Event{
				ID: fmt.Sprintf("p-%d", i), CaseID: "case", ArtifactType: model.ArtifactNetworkCapture,
				EventType: model.EventNetworkConnection, Timestamp: netBase.Add(time.Duration(i) * time.Second),
				NetworkSource: "198.51.100.12", NetworkDest: "10.0.0.5", NetworkDestPort: 1000 + i,
				Extra: map[string]string{
					"protocol": "tcp", "connections": "1", "established": est,
					"bytes_to_server": bytesToServer, "bytes_to_client": "0",
				},
			})
		}
		return evs
	}

	// 30 unestablished ports -> Medium, T1046.
	med := (networkPortScan{}).Evaluate(makePorts(30, "0", "0"))
	if len(med) != 1 || med[0].Severity != model.SeverityMedium || med[0].Techniques[0] != "T1046" {
		t.Fatalf("30-port scan: %+v", med)
	}

	// 210 unestablished ports -> High, T1046.
	high := (networkPortScan{}).Evaluate(makePorts(210, "0", "0"))
	if len(high) != 1 || high[0].Severity != model.SeverityHigh {
		t.Fatalf("210-port scan: %+v", high)
	}

	// Below threshold (24 ports) -> 0 findings.
	if got := (networkPortScan{}).Evaluate(makePorts(24, "0", "0")); len(got) != 0 {
		t.Errorf("24 ports must not fire: %+v", got)
	}

	// Anti-FP: 30 established ports transferring substantial payload (>256B each) -> 0 findings.
	if got := (networkPortScan{}).Evaluate(makePorts(30, "1", "4096")); len(got) != 0 {
		t.Errorf("routine multi-port established traffic must not fire: %+v", got)
	}
}

func TestSSHConnectionBurst(t *testing.T) {
	sshEv := func(conns, est string, port int) model.Event {
		return model.Event{
			ID: "ssh1", CaseID: "case", ArtifactType: model.ArtifactNetworkCapture,
			EventType: model.EventNetworkConnection, Timestamp: netBase,
			NetworkSource: "203.0.113.44", NetworkDest: "10.0.0.8", NetworkDestPort: port,
			Extra: map[string]string{
				"protocol": "tcp", "service_hint": "ssh", "connections": conns, "established": est,
			},
		}
	}
	med := (sshConnectionBurst{}).Evaluate([]model.Event{sshEv("25", "5", 22)})
	if len(med) != 1 || med[0].Severity != model.SeverityMedium || med[0].Confidence != model.ConfidenceLow {
		t.Fatalf("25 SSH conns: %+v", med)
	}
	high := (sshConnectionBurst{}).Evaluate([]model.Event{sshEv("60", "30", 22)})
	if len(high) != 1 || high[0].Severity != model.SeverityHigh || high[0].Confidence != model.ConfidenceMedium {
		t.Fatalf("60 SSH conns (30 est): %+v", high)
	}
	if got := (sshConnectionBurst{}).Evaluate([]model.Event{sshEv("24", "24", 22)}); len(got) != 0 {
		t.Errorf("24 SSH conns must not fire: %+v", got)
	}
	nonSSH := sshEv("100", "100", 443)
	nonSSH.Extra["service_hint"] = "https"
	if got := (sshConnectionBurst{}).Evaluate([]model.Event{nonSSH}); len(got) != 0 {
		t.Errorf("non-SSH port must not fire: %+v", got)
	}
}

func TestSMBLateralMovementCapture(t *testing.T) {
	smbEv := func(id, action, share, file string) model.Event {
		return model.Event{
			ID: id, CaseID: "case", ArtifactType: model.ArtifactNetworkCapture,
			EventType: model.EventNetworkConnection, Timestamp: netBase,
			NetworkSource: "10.0.0.10", NetworkDest: "10.0.0.133", NetworkDestPort: 445,
			FilePath: file,
			Extra: map[string]string{
				"protocol": "tcp", "application": "smb2", "smb_event": "true",
				"smb_action": action, "smb_share": share, "smb_file": file,
			},
		}
	}

	// Case A: ADMIN$ + PSEXESVC.exe -> High / High.
	gotA := (smbLateralMovementCapture{}).Evaluate([]model.Event{
		smbEv("s1", "tree_connect", `\\10.0.0.133\ADMIN$`, ""),
		smbEv("s2", "file_create", "", "PSEXESVC.exe"),
	})
	if len(gotA) != 1 || gotA[0].Severity != model.SeverityHigh || gotA[0].Confidence != model.ConfidenceHigh {
		t.Fatalf("PsExec over ADMIN$: %+v", gotA)
	}

	// Case B: Webshell upload over SMB share -> High / High, T1505.003.
	gotB := (smbLateralMovementCapture{}).Evaluate([]model.Event{
		smbEv("s3", "tree_connect", `\\10.0.0.133\wwwroot`, ""),
		smbEv("s4", "file_create", "", "cmd.aspx"),
	})
	if len(gotB) != 1 || gotB[0].Severity != model.SeverityHigh || gotB[0].Techniques[0] != "T1505.003" {
		t.Fatalf("webshell over SMB: %+v", gotB)
	}

	// Anti-FP: routine SMB traffic (IPC$ / Documents / C$ readme.txt).
	benign := []model.Event{
		smbEv("b1", "tree_connect", `\\10.0.0.133\IPC$`, ""),
		smbEv("b2", "file_create", "", "srvsvc"),
		smbEv("b3", "tree_connect", `\\10.0.0.133\Documents`, ""),
		smbEv("b4", "file_create", "", "report.docx"),
		smbEv("b5", "tree_connect", `\\10.0.0.133\C$`, ""),
		smbEv("b6", "file_create", "", "notes.txt"),
	}
	if got := (smbLateralMovementCapture{}).Evaluate(benign); len(got) != 0 {
		t.Errorf("benign SMB traffic must not fire: %+v", got)
	}
}

func TestOpenWireRCECapture(t *testing.T) {
	ev := model.Event{
		ID: "ow1", CaseID: "case", ArtifactType: model.ArtifactNetworkCapture,
		EventType: model.EventNetworkConnection, Timestamp: netBase,
		NetworkSource: "198.51.100.20", NetworkDest: "10.0.0.50", NetworkDestPort: 61616,
		Extra: map[string]string{
			"protocol":       "tcp",
			"application":    "openwire",
			"openwire_class": "org.springframework.context.support.ClassPathXmlApplicationContext",
			"openwire_url":   "http://198.51.100.20:8080/poc.xml",
		},
	}
	got := (openWireRCECapture{}).Evaluate([]model.Event{ev})
	if len(got) != 1 || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh || got[0].Techniques[0] != "T1190" {
		t.Fatalf("openwire RCE: %+v", got)
	}
	if !strings.Contains(got[0].Description, "CVE-2023-46604") || !strings.Contains(got[0].Description, "http://198.51.100.20:8080/poc.xml") {
		t.Errorf("unexpected description: %s", got[0].Description)
	}
	// Anti-FP: ordinary TCP conversation without openwire_class.
	plain := model.Event{
		ID: "ow2", CaseID: "case", ArtifactType: model.ArtifactNetworkCapture,
		EventType: model.EventNetworkConnection, Timestamp: netBase,
		NetworkSource: "10.0.0.5", NetworkDest: "10.0.0.50", NetworkDestPort: 61616,
		Extra: map[string]string{"protocol": "tcp"},
	}
	if got := (openWireRCECapture{}).Evaluate([]model.Event{plain}); len(got) != 0 {
		t.Errorf("plain TCP must not fire: %+v", got)
	}
}

func TestSuspiciousHTTPPayloadCapture(t *testing.T) {
	httpEv := func(id, host string, port int, fname, ctype, sig, size, disp, isText string) model.Event {
		return model.Event{
			ID: id, CaseID: "case", ArtifactType: model.ArtifactNetworkCapture,
			EventType: model.EventWebRequest, Timestamp: netBase,
			NetworkSource: "10.0.0.5", NetworkDest: "203.0.113.9", NetworkDestPort: port,
			Extra: map[string]string{
				"http_host": host, "uri": "/" + fname, "status": "200", "reassembly": "complete",
				"filename": fname, "content_type": ctype, "file_signature": sig,
				"response_size": size, "bytes": size, "response_sha256": strings.Repeat("ab", 32),
				"has_content_disposition": disp, "body_is_text": isText,
			},
		}
	}

	// Pattern 1: Script staged from bare IP (normal script -> Medium; offensive tool name -> High).
	p1Med := (suspiciousHTTPPayloadCapture{}).Evaluate([]model.Event{
		httpEv("p1a", "203.0.113.9", 80, "stage.ps1", "text/plain", "", "2048", "", "true"),
	})
	if len(p1Med) != 1 || p1Med[0].Severity != model.SeverityMedium {
		t.Fatalf("bare-IP script: %+v", p1Med)
	}
	p1High := (suspiciousHTTPPayloadCapture{}).Evaluate([]model.Event{
		httpEv("p1b", "203.0.113.9", 80, "Invoke-PowerDump.ps1", "text/plain", "", "4096", "", "true"),
	})
	if len(p1High) != 1 || p1High[0].Severity != model.SeverityHigh {
		t.Fatalf("bare-IP offensive script: %+v", p1High)
	}

	// Pattern 2: Masqueraded image payload (text body claiming image/jpeg from bare IP or non-std port).
	p2 := (suspiciousHTTPPayloadCapture{}).Evaluate([]model.Event{
		httpEv("p2", "assets.example:8888", 8888, "logo.jpg", "image/jpeg", "", "1024", "", "true"),
	})
	if len(p2) != 1 || p2[0].Severity != model.SeverityHigh || p2[0].Techniques[0] != "T1036" {
		t.Fatalf("masqueraded image: %+v", p2)
	}

	// Pattern 3: Dynamic DNS DLL download -> High; untrusted Content-Disposition script -> Medium.
	p3Dyn := (suspiciousHTTPPayloadCapture{}).Evaluate([]model.Event{
		httpEv("p3a", "staging.duckdns.org", 80, "loader.dll", "application/octet-stream", "Windows executable (MZ)", "8192", "", ""),
	})
	if len(p3Dyn) != 1 || p3Dyn[0].Severity != model.SeverityHigh {
		t.Fatalf("dynamic DNS DLL drop: %+v", p3Dyn)
	}
	p3Disp := (suspiciousHTTPPayloadCapture{}).Evaluate([]model.Event{
		httpEv("p3b", "docs.untrusted.example", 80, "invoice.js", "application/javascript", "", "1500", "true", "true"),
	})
	if len(p3Disp) != 1 || p3Disp[0].Severity != model.SeverityMedium {
		t.Fatalf("Content-Disposition JS attachment: %+v", p3Disp)
	}

	// Anti-FP cases.
	for name, ev := range map[string]model.Event{
		"real JPEG from bare IP":             httpEv("n1", "203.0.113.9", 80, "photo.jpg", "image/jpeg", "JPEG image", "8192", "", ""),
		"trusted microsoft.com binary":       httpEv("n2", "download.windowsupdate.com", 80, "kb.exe", "application/octet-stream", "Windows executable (MZ)", "8192", "true", ""),
		"trusted akamai CDN DLL":             httpEv("n3", "e123.akamaiedge.net", 80, "pkg.dll", "application/octet-stream", "Windows executable (MZ)", "8192", "true", ""),
		"ordinary site JS without disp":      httpEv("n4", "cdn.example.org", 80, "app.js", "application/javascript", "", "4096", "", "true"),
		"ordinary site EXE without disp/tld": httpEv("n5", "dl.example", 80, "update.exe", "application/octet-stream", "Windows executable (MZ)", "4096", "", ""),
		"bare-IP MZ does not duplicate":      httpEv("n6", "203.0.113.9", 80, "tool.exe", "application/octet-stream", "Windows executable (MZ)", "4096", "", ""),
		"small text image <512 bytes":        httpEv("n7", "203.0.113.9", 80, "pixel.gif", "image/gif", "", "128", "", "true"),
		"SVG XML image from bare IP":         httpEv("n8", "10.0.0.112:8080", 8080, "logo.svg", "image/svg+xml", "", "27235", "", "true"),
	} {
		if got := (suspiciousHTTPPayloadCapture{}).Evaluate([]model.Event{ev}); len(got) != 0 {
			t.Errorf("anti-FP %q must not fire: %+v", name, got)
		}
	}
}
