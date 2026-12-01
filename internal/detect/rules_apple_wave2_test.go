package detect

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func appleWave2BaseTime() time.Time {
	return time.Date(2026, 9, 14, 14, 0, 0, 0, time.UTC)
}

func mkAppleWave2Event(id, eventType string, at time.Time, extra map[string]string) model.Event {
	cp := make(map[string]string, len(extra))
	for k, v := range extra {
		cp[k] = v
	}
	return model.Event{
		ID:        id,
		CaseID:    "case-apple-w2-syn",
		Host:      "macbook-w2-01.example.com",
		User:      "alice",
		EventType: eventType,
		Timestamp: at,
		Extra:     cp,
	}
}

func TestMacOSGatekeeperOrXProtectAlert(t *testing.T) {
	base := appleWave2BaseTime()
	r := macosGatekeeperOrXProtectAlert{}

	events := []model.Event{
		// Positive 1 (critical): XProtect YARA malware detection.
		mkAppleWave2Event("gk-crit-1", eventMacOSUnifiedLogEntry, base, map[string]string{
			"log_format":      "ndjson",
			"security_domain": "gatekeeper_xprotect",
			"subsystem":       "com.apple.xprotect",
			"process_name":    "XProtect",
			"message":         "XProtect detected malware MACOS.SYN.TEST (YARA match) in /tmp/stage/dropper?token=SecretTok123",
		}),
		// Positive 2 (critical): MRT remediation without explicit security_domain (matched by process).
		mkAppleWave2Event("gk-crit-2", eventMacOSUnifiedLogEntry, base.Add(time.Minute), map[string]string{
			"log_format":   "ndjson",
			"subsystem":    "com.apple.MRT",
			"process_name": "MRTAgent",
			"message":      "MRT remediated malware artifact /Users/alice/Library/LaunchAgents/com.example.bad.plist",
		}),
		// Positive 3 (critical): Gatekeeper bypass / spctl master-disable.
		mkAppleWave2Event("gk-crit-3", eventMacOSUnifiedLogEntry, base.Add(2*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "gatekeeper_xprotect",
			"subsystem":       "com.apple.syspolicy",
			"process_name":    "syspolicyd",
			"message":         "Gatekeeper bypass: spctl --master-disable set assessment disabled",
		}),
		// Positive 4 (high): Gatekeeper assessment failed / rejected untrusted notarization revoked.
		mkAppleWave2Event("gk-high-1", eventMacOSUnifiedLogEntry, base.Add(3*time.Minute), map[string]string{
			"log_format":   "ndjson",
			"subsystem":    "com.apple.syspolicy.exec",
			"process_name": "syspolicyd",
			"message":      "Gatekeeper assessment failed: rejected untrusted binary /Users/alice/Downloads/app.dmg (notarization revoked)",
		}),
		// Positive 5 (high): Quarantine block.
		mkAppleWave2Event("gk-high-2", eventMacOSUnifiedLogEntry, base.Add(4*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "gatekeeper_xprotect",
			"subsystem":       "com.apple.syspolicy",
			"process_name":    "syspolicyd",
			"message":         "quarantine policy blocked execution of /tmp/loader.command",
		}),
		// Negative 1: tracev3_header must be skipped.
		mkAppleWave2Event("gk-neg-hdr", eventMacOSUnifiedLogEntry, base.Add(5*time.Minute), map[string]string{
			"log_format":      "tracev3_header",
			"security_domain": "gatekeeper_xprotect",
			"process_name":    "XProtect",
			"message":         "XProtect malware header metadata",
		}),
		// Negative 2: routine syspolicy assessment succeeded.
		mkAppleWave2Event("gk-neg-ok1", eventMacOSUnifiedLogEntry, base.Add(6*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "gatekeeper_xprotect",
			"subsystem":       "com.apple.syspolicy",
			"process_name":    "syspolicyd",
			"message":         "GK assessment succeeded for /Applications/Example.app (allowed, trusted)",
		}),
		// Negative 3: routine syspolicy notarization/quarantine check allowed.
		mkAppleWave2Event("gk-neg-ok2", eventMacOSUnifiedLogEntry, base.Add(7*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "gatekeeper_xprotect",
			"subsystem":       "com.apple.syspolicy",
			"process_name":    "syspolicyd",
			"message":         "notarization and quarantine check allowed for trusted app /Applications/Browser.app",
		}),
		// Negative 4: XProtectRemediator clean scan with no malware.
		mkAppleWave2Event("gk-neg-ok3", eventMacOSUnifiedLogEntry, base.Add(8*time.Minute), map[string]string{
			"log_format":   "ndjson",
			"subsystem":    "com.apple.xprotect",
			"process_name": "XProtectRemediator",
			"message":      "XProtectRemediator clean scan complete: no malware found",
		}),
		// Negative 5: unrelated unified log entry.
		mkAppleWave2Event("gk-neg-other", eventMacOSUnifiedLogEntry, base.Add(9*time.Minute), map[string]string{
			"log_format":   "ndjson",
			"subsystem":    "com.apple.finder",
			"process_name": "Finder",
			"message":      "blocked window layout refresh",
		}),
	}

	got := r.Evaluate(events)
	if len(got) != 5 {
		t.Fatalf("expected 5 findings, got %d: %+v", len(got), got)
	}

	sevByEvent := map[string]string{}
	for _, f := range got {
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high confidence on %s, got %s", f.SupportingEvents[0], f.Confidence)
		}
		if strings.Contains(f.Description, "SecretTok123") {
			t.Errorf("secret query token leaked into finding: %s", f.Description)
		}
		sevByEvent[f.SupportingEvents[0]] = f.Severity
	}
	for _, id := range []string{"gk-crit-1", "gk-crit-2", "gk-crit-3"} {
		if sevByEvent[id] != model.SeverityCritical {
			t.Errorf("expected critical for %s, got %q", id, sevByEvent[id])
		}
	}
	for _, id := range []string{"gk-high-1", "gk-high-2"} {
		if sevByEvent[id] != model.SeverityHigh {
			t.Errorf("expected high for %s, got %q", id, sevByEvent[id])
		}
	}
}

func TestMacOSSudoOrAuthAbuse(t *testing.T) {
	base := appleWave2BaseTime()
	r := macosSudoOrAuthAbuse{}

	events := []model.Event{
		// Positive 1 (critical): dscl append /Groups/admin.
		mkAppleWave2Event("auth-crit-dscl", eventMacOSUnifiedLogEntry, base, map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/dscl . -append /Groups/admin GroupMembership rogueuser",
		}),
		// Positive 2 (critical): security dump-keychain (with secret flag to verify redaction).
		mkAppleWave2Event("auth-crit-kc", eventMacOSUnifiedLogEntry, base.Add(time.Minute), map[string]string{
			"log_format":   "ndjson",
			"process_name": "security",
			"message":      "security dump-keychain -d login.keychain-db --password=SuperSecretPass99",
		}),
		// Positive 3 (critical): security find-generic-password.
		mkAppleWave2Event("auth-crit-fgp", eventMacOSUnifiedLogEntry, base.Add(2*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "COMMAND=/usr/bin/security find-generic-password -ga CorpVPN",
		}),
		// Positive 4 (critical): spctl --master-disable.
		mkAppleWave2Event("auth-crit-spctl", eventMacOSUnifiedLogEntry, base.Add(3*time.Minute), map[string]string{
			"log_format":   "ndjson",
			"process_name": "spctl",
			"message":      "spctl --master-disable invoked by uid 501",
		}),
		// Positive 5 (critical): csrutil disable.
		mkAppleWave2Event("auth-crit-csr", eventMacOSUnifiedLogEntry, base.Add(4*time.Minute), map[string]string{
			"log_format":   "ndjson",
			"process_name": "csrutil",
			"message":      "csrutil disable requested",
		}),
		// Positive 6 (high): Burst of 5 failed sudo/auth attempts for alice within 10 minutes.
		mkAppleWave2Event("auth-fail-1", eventMacOSUnifiedLogEntry, base.Add(10*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "alice : incorrect password attempt",
		}),
		mkAppleWave2Event("auth-fail-2", eventMacOSUnifiedLogEntry, base.Add(11*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "pam_authenticate failed for user alice",
		}),
		mkAppleWave2Event("auth-fail-3", eventMacOSUnifiedLogEntry, base.Add(12*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "alice : 3 incorrect password attempts",
		}),
		mkAppleWave2Event("auth-fail-4", eventMacOSUnifiedLogEntry, base.Add(13*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "alice : user NOT in sudoers ; COMMAND=/bin/sh",
		}),
		mkAppleWave2Event("auth-fail-5", eventMacOSUnifiedLogEntry, base.Add(14*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "authentication failure; uid=501 user=alice",
		}),
		// Negative 1: routine successful sudo command.
		mkAppleWave2Event("auth-neg-ok", eventMacOSUnifiedLogEntry, base.Add(15*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=/usr/bin/ls -la",
		}),
		// Negative 2: read-only dscl query.
		mkAppleWave2Event("auth-neg-dscl-read", eventMacOSUnifiedLogEntry, base.Add(16*time.Minute), map[string]string{
			"log_format":   "ndjson",
			"process_name": "dscl",
			"message":      "dscl . -read /Groups/admin GroupMembership",
		}),
		// Negative 3: tracev3_header skipped.
		mkAppleWave2Event("auth-neg-hdr", eventMacOSUnifiedLogEntry, base.Add(17*time.Minute), map[string]string{
			"log_format":      "tracev3_header",
			"security_domain": "auth_sudo",
			"process_name":    "security",
			"message":         "security dump-keychain",
		}),
	}

	// Negative 4: low-volume (<5) auth failures for user bob within 10 minutes.
	for i := 0; i < 4; i++ {
		e := mkAppleWave2Event("auth-bob-low-"+string(rune('1'+i)), eventMacOSUnifiedLogEntry, base.Add(time.Duration(20+i)*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "bob : incorrect password",
		})
		e.User = "bob"
		events = append(events, e)
	}

	// Negative 5: 5 failures for user carol spread 5 minutes apart (max 3 in any 10-minute window).
	for i := 0; i < 5; i++ {
		e := mkAppleWave2Event("auth-carol-slow-"+string(rune('1'+i)), eventMacOSUnifiedLogEntry, base.Add(time.Duration(40+i*5)*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "carol : incorrect password",
		})
		e.User = "carol"
		events = append(events, e)
	}

	// Negative 6: 6 undated failures for user dave (must not form sliding-window burst).
	for i := 0; i < 6; i++ {
		e := mkAppleWave2Event("auth-dave-undated-"+string(rune('1'+i)), eventMacOSUnifiedLogEntry, time.Time{}, map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "sudo",
			"message":         "dave : authentication failure",
		})
		e.User = "dave"
		events = append(events, e)
	}

	got := r.Evaluate(events)
	if len(got) != 6 {
		t.Fatalf("expected 6 findings (5 critical immediate + 1 high burst), got %d: %+v", len(got), got)
	}

	critCount, highCount := 0, 0
	for _, f := range got {
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high confidence, got %s", f.Confidence)
		}
		if strings.Contains(f.Description, "SuperSecretPass99") {
			t.Errorf("secret password leaked into finding description: %s", f.Description)
		}
		switch f.Severity {
		case model.SeverityCritical:
			critCount++
		case model.SeverityHigh:
			highCount++
			if len(f.SupportingEvents) != 5 {
				t.Errorf("expected 5 supporting events in burst, got %d", len(f.SupportingEvents))
			}
		default:
			t.Errorf("unexpected severity %q", f.Severity)
		}
	}
	if critCount != 5 || highCount != 1 {
		t.Fatalf("expected 5 critical and 1 high finding, got crit=%d high=%d", critCount, highCount)
	}
}

func TestMacOSRemoteAccessSSHVNC(t *testing.T) {
	base := appleWave2BaseTime()
	r := macosRemoteAccessSSHVNC{}

	sshRoot := mkAppleWave2Event("rem-high-root", eventMacOSUnifiedLogEntry, base.Add(time.Minute), map[string]string{
		"log_format":      "ndjson",
		"security_domain": "remote_access",
		"process_name":    "sshd",
		"source_ip":       "203.0.113.15",
		"message":         "Accepted publickey for root from 203.0.113.15 port 52104 ssh2",
	})
	sshRoot.User = "root"

	vncFallbackIP := mkAppleWave2Event("rem-high-vnc", eventMacOSUnifiedLogEntry, base.Add(2*time.Minute), map[string]string{
		"log_format":   "ndjson",
		"subsystem":    "com.apple.screensharing",
		"process_name": "screensharingd",
		"message":      "Screen Sharing VNC session authenticated and connected from 192.0.2.88",
	})
	vncFallbackIP.NetworkSource = "192.0.2.88"

	events := []model.Event{
		// Positive 1 (medium): SSH accepted for non-privileged user from RFC 5737 public IP.
		mkAppleWave2Event("rem-med-ssh", eventMacOSUnifiedLogEntry, base, map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "198.51.100.42",
			"message":         "Accepted keyboard-interactive/pam for alice from 198.51.100.42 port 49152 ssh2",
		}),
		// Positive 2 (high): SSH accepted for root from RFC 5737 public IP.
		sshRoot,
		// Positive 3 (high): Screen Sharing / VNC session from RFC 5737 public IP (via NetworkSource).
		vncFallbackIP,
		// Negative 1: RFC 1918 10.0.0.0/8.
		mkAppleWave2Event("rem-neg-10", eventMacOSUnifiedLogEntry, base.Add(3*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "10.10.20.30",
			"message":         "Accepted publickey for alice from 10.10.20.30",
		}),
		// Negative 2: RFC 1918 172.16.0.0/12.
		mkAppleWave2Event("rem-neg-172", eventMacOSUnifiedLogEntry, base.Add(4*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "172.16.4.12",
			"message":         "Accepted publickey for alice from 172.16.4.12",
		}),
		// Negative 3: RFC 1918 192.168.0.0/16.
		mkAppleWave2Event("rem-neg-192", eventMacOSUnifiedLogEntry, base.Add(5*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "screensharingd",
			"source_ip":       "192.168.1.44",
			"message":         "Screen Sharing authenticated from 192.168.1.44",
		}),
		// Negative 4: loopback IPv4 & IPv6.
		mkAppleWave2Event("rem-neg-lo4", eventMacOSUnifiedLogEntry, base.Add(6*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "127.0.0.1",
			"message":         "Accepted publickey for alice from 127.0.0.1",
		}),
		mkAppleWave2Event("rem-neg-lo6", eventMacOSUnifiedLogEntry, base.Add(7*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "::1",
			"message":         "Accepted publickey for alice from ::1",
		}),
		// Negative 5: link-local and CGNAT.
		mkAppleWave2Event("rem-neg-ll4", eventMacOSUnifiedLogEntry, base.Add(8*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "169.254.12.34",
			"message":         "Accepted publickey for alice from 169.254.12.34",
		}),
		mkAppleWave2Event("rem-neg-ll6", eventMacOSUnifiedLogEntry, base.Add(9*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "fe80::1",
			"message":         "Accepted publickey for alice from fe80::1",
		}),
		mkAppleWave2Event("rem-neg-cgnat", eventMacOSUnifiedLogEntry, base.Add(10*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "100.64.12.5",
			"message":         "Accepted publickey for alice from 100.64.12.5",
		}),
		// Negative 6: failed SSH and rejected VNC attempts from public RFC 5737 IP.
		mkAppleWave2Event("rem-neg-fail-ssh", eventMacOSUnifiedLogEntry, base.Add(11*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "203.0.113.99",
			"message":         "Failed password for invalid user admin from 203.0.113.99 port 51000 ssh2",
		}),
		mkAppleWave2Event("rem-neg-fail-vnc", eventMacOSUnifiedLogEntry, base.Add(12*time.Minute), map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "screensharingd",
			"source_ip":       "203.0.113.99",
			"message":         "Screen Sharing VNC authentication failed and rejected from 203.0.113.99",
		}),
		// Negative 7: tracev3_header skipped.
		mkAppleWave2Event("rem-neg-hdr", eventMacOSUnifiedLogEntry, base.Add(13*time.Minute), map[string]string{
			"log_format":      "tracev3_header",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "203.0.113.99",
			"message":         "Accepted publickey for root",
		}),
	}

	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}

	sevByEvent := map[string]string{}
	for _, f := range got {
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high confidence on %s, got %s", f.SupportingEvents[0], f.Confidence)
		}
		sevByEvent[f.SupportingEvents[0]] = f.Severity
	}
	if sevByEvent["rem-med-ssh"] != model.SeverityMedium {
		t.Errorf("expected medium for rem-med-ssh, got %q", sevByEvent["rem-med-ssh"])
	}
	if sevByEvent["rem-high-root"] != model.SeverityHigh {
		t.Errorf("expected high for rem-high-root, got %q", sevByEvent["rem-high-root"])
	}
	if sevByEvent["rem-high-vnc"] != model.SeverityHigh {
		t.Errorf("expected high for rem-high-vnc, got %q", sevByEvent["rem-high-vnc"])
	}
}

func TestMacOSFSEventsStagingAndDeletion(t *testing.T) {
	r := macosFSEventsStagingAndDeletion{}

	otherHostRemove := mkAppleWave2Event("fs-neg-split-rm", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
		"path":       "/tmp/cross_host.sh",
		"is_created": "false",
		"is_removed": "true",
		"flags":      "Removed",
		"event_id":   "202",
	})
	otherHostRemove.Host = "macbook-w2-02.example.com"

	events := []model.Event{
		// Positive 1: coalesced Created+Removed in a single undated FSEvents record.
		mkAppleWave2Event("fs-pos-coal", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/dropper.sh",
			"is_created": "true",
			"is_removed": "true",
			"flags":      "Created|Removed|IsFile",
			"event_id":   "101",
		}),
		// Positive 2: created then removed across two undated records in user LaunchAgents.
		mkAppleWave2Event("fs-pos-la-1", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/Users/alice/Library/LaunchAgents/com.example.stage.plist",
			"is_created": "true",
			"is_removed": "false",
			"flags":      "Created",
			"event_id":   "102",
		}),
		mkAppleWave2Event("fs-pos-la-2", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/Users/alice/Library/LaunchAgents/com.example.stage.plist",
			"is_created": "false",
			"is_removed": "true",
			"flags":      "Removed",
			"event_id":   "103",
		}),
		// Positive 3: hidden dotfile created and removed in /Users/Shared/.
		mkAppleWave2Event("fs-pos-dot", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/Users/Shared/.hidden_stage",
			"is_created": "true",
			"is_removed": "true",
			"flags":      "Created,Removed",
			"event_id":   "104",
		}),
		// Positive 4: relative path (no leading slash) in private/tmp/ using flags only.
		mkAppleWave2Event("fs-pos-rel-1", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":     "private/tmp/exfil.tar.gz",
			"flags":    "ItemCreated",
			"event_id": "105",
		}),
		mkAppleWave2Event("fs-pos-rel-2", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":     "/private/tmp/exfil.tar.gz",
			"flags":    "ItemRemoved",
			"event_id": "106",
		}),
		// Negative 1: created only without removal.
		mkAppleWave2Event("fs-neg-createonly", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/kept_script.py",
			"is_created": "true",
			"is_removed": "false",
			"flags":      "Created",
			"event_id":   "110",
		}),
		// Negative 2: benign .DS_Store, .lock, .tmp, .swp, .part, .log, com.apple.* files.
		mkAppleWave2Event("fs-neg-dsstore", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/.DS_Store",
			"is_created": "true",
			"is_removed": "true",
		}),
		mkAppleWave2Event("fs-neg-lock", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/.session.lock",
			"is_created": "true",
			"is_removed": "true",
		}),
		mkAppleWave2Event("fs-neg-swp", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/.edit.swp",
			"is_created": "true",
			"is_removed": "true",
		}),
		mkAppleWave2Event("fs-neg-tmp", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/var/tmp/cache.tmp",
			"is_created": "true",
			"is_removed": "true",
		}),
		mkAppleWave2Event("fs-neg-part", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/Users/Shared/download.part",
			"is_created": "true",
			"is_removed": "true",
		}),
		mkAppleWave2Event("fs-neg-log", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/build.log",
			"is_created": "true",
			"is_removed": "true",
		}),
		mkAppleWave2Event("fs-neg-apple", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/Library/LaunchAgents/com.apple.example.plist",
			"is_created": "true",
			"is_removed": "true",
		}),
		// Negative 3: non-staging/non-persistence directory.
		mkAppleWave2Event("fs-neg-docdir", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/Users/alice/Documents/test.py",
			"is_created": "true",
			"is_removed": "true",
		}),
		// Negative 4: split across two hosts must not combine.
		mkAppleWave2Event("fs-neg-split-cr", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/cross_host.sh",
			"is_created": "true",
			"is_removed": "false",
			"flags":      "Created",
			"event_id":   "201",
		}),
		otherHostRemove,
	}

	got := r.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high/high, got %s/%s on %s", f.Severity, f.Confidence, f.Title)
		}
		if strings.Contains(f.Title+" "+f.Description, "0001") {
			t.Errorf("undated FSEvents printed year 0001: %s | %s", f.Title, f.Description)
		}
	}
}

func TestMacOSALFFirewallDisabled(t *testing.T) {
	base := appleWave2BaseTime()
	r := macosALFFirewallDisabled{}

	events := []model.Event{
		// Positive 1 (medium): ALF globally disabled.
		mkAppleWave2Event("alf-med-off", eventMacOSInstallALFEntry, base, map[string]string{
			"record_kind":     "alf_state",
			"global_state":    "0",
			"stealth_enabled": "0",
		}),
		// Positive 2 (high): non-Apple inbound allow exception in /tmp/.
		mkAppleWave2Event("alf-high-tmp", eventMacOSInstallALFEntry, base.Add(time.Minute), map[string]string{
			"record_kind":     "alf_exception",
			"alf_state":       "0",
			"is_apple_vendor": "false",
			"bundle_id":       "com.example.implant",
			"app_path":        "/tmp/stage/implantd",
		}),
		// Positive 3 (high): non-Apple inbound allow exception in /Users/.
		mkAppleWave2Event("alf-high-user", eventMacOSInstallALFEntry, base.Add(2*time.Minute), map[string]string{
			"record_kind":     "alf_exception",
			"alf_state":       "0",
			"is_apple_vendor": "false",
			"app_path":        "/Users/alice/bin/reverse_proxy",
		}),
		// Negative 1: ALF enabled (global_state 1 and 2).
		mkAppleWave2Event("alf-neg-on1", eventMacOSInstallALFEntry, base.Add(3*time.Minute), map[string]string{
			"record_kind":  "alf_state",
			"global_state": "1",
		}),
		mkAppleWave2Event("alf-neg-on2", eventMacOSInstallALFEntry, base.Add(4*time.Minute), map[string]string{
			"record_kind":  "alf_state",
			"global_state": "2",
		}),
		// Negative 2: blocked exception (alf_state=1).
		mkAppleWave2Event("alf-neg-block", eventMacOSInstallALFEntry, base.Add(5*time.Minute), map[string]string{
			"record_kind":     "alf_exception",
			"alf_state":       "1",
			"is_apple_vendor": "false",
			"app_path":        "/tmp/blocked_listener",
		}),
		// Negative 3: Apple vendor exception.
		mkAppleWave2Event("alf-neg-apple", eventMacOSInstallALFEntry, base.Add(6*time.Minute), map[string]string{
			"record_kind":     "alf_exception",
			"alf_state":       "0",
			"is_apple_vendor": "true",
			"bundle_id":       "com.apple.sharingd",
			"app_path":        "/usr/libexec/sharingd",
		}),
		// Negative 4: normal /Applications/*.app exception.
		mkAppleWave2Event("alf-neg-apps", eventMacOSInstallALFEntry, base.Add(7*time.Minute), map[string]string{
			"record_kind":     "alf_exception",
			"alf_state":       "0",
			"is_apple_vendor": "false",
			"bundle_id":       "com.example.chat",
			"app_path":        "/Applications/ExampleChat.app/Contents/MacOS/ExampleChat",
		}),
		// Negative 5: install_log record ignored.
		mkAppleWave2Event("alf-neg-inst", eventMacOSInstallALFEntry, base.Add(8*time.Minute), map[string]string{
			"record_kind":    "install_log",
			"install_action": "install",
			"package_name":   "ExamplePkg.pkg",
			"package_path":   "/tmp/ExamplePkg.pkg",
		}),
	}

	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}

	sevByEvent := map[string]string{}
	for _, f := range got {
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high confidence on %s, got %s", f.SupportingEvents[0], f.Confidence)
		}
		sevByEvent[f.SupportingEvents[0]] = f.Severity
	}
	if sevByEvent["alf-med-off"] != model.SeverityMedium {
		t.Errorf("expected medium for alf-med-off, got %q", sevByEvent["alf-med-off"])
	}
	for _, id := range []string{"alf-high-tmp", "alf-high-user"} {
		if sevByEvent[id] != model.SeverityHigh {
			t.Errorf("expected high for %s, got %q", id, sevByEvent[id])
		}
	}
}

func TestAppleWave2Rules_ZeroTimestampInputsCatalogAndDeterminism(t *testing.T) {
	base := appleWave2BaseTime()

	events := []model.Event{
		{ID: "noise-w2-1", CaseID: "case-apple-w2-syn", EventType: model.EventProcessCreate, Timestamp: base, Host: "macbook-w2-01.example.com", ProcessName: "ls", CommandLine: "ls -la"},
		mkAppleWave2Event("u-gk", eventMacOSUnifiedLogEntry, time.Time{}, map[string]string{
			"log_format":      "ndjson",
			"security_domain": "gatekeeper_xprotect",
			"process_name":    "XProtect",
			"message":         "XProtect blocked malware MACOS.UNDATED.TEST",
		}),
		mkAppleWave2Event("u-auth", eventMacOSUnifiedLogEntry, time.Time{}, map[string]string{
			"log_format":      "ndjson",
			"security_domain": "auth_sudo",
			"process_name":    "security",
			"message":         "security dump-keychain -d login.keychain-db",
		}),
		mkAppleWave2Event("u-rem", eventMacOSUnifiedLogEntry, time.Time{}, map[string]string{
			"log_format":      "ndjson",
			"security_domain": "remote_access",
			"process_name":    "sshd",
			"source_ip":       "198.51.100.77",
			"message":         "Accepted publickey for alice from 198.51.100.77 port 50000 ssh2",
		}),
		mkAppleWave2Event("u-fs", eventMacOSFSEventsEntry, time.Time{}, map[string]string{
			"path":       "/tmp/undated_stage.sh",
			"is_created": "true",
			"is_removed": "true",
			"flags":      "Created|Removed",
			"event_id":   "900",
		}),
		mkAppleWave2Event("u-alf", eventMacOSInstallALFEntry, time.Time{}, map[string]string{
			"record_kind":  "alf_state",
			"global_state": "0",
		}),
	}

	reversed := make([]model.Event, len(events))
	for i := range events {
		reversed[len(events)-1-i] = events[i]
	}

	rank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	stripCreatedAt := func(in []model.Finding) []model.Finding {
		cp := make([]model.Finding, len(in))
		copy(cp, in)
		for i := range cp {
			cp[i].CreatedAt = time.Time{}
		}
		return cp
	}

	type inputDeclarer interface {
		Inputs() model.EventFilter
	}

	for _, r := range appleWave2Rules() {
		full := r.Evaluate(events)
		if len(full) == 0 {
			t.Fatalf("rule %s produced 0 findings on combined test set", r.ID())
		}
		decl, ok := r.(inputDeclarer)
		if !ok {
			t.Fatalf("rule %s does not implement Inputs()", r.ID())
		}
		filtered, err := model.SliceSource(events).Load(decl.Inputs())
		if err != nil {
			t.Fatalf("Load(%s.Inputs()): %v", r.ID(), err)
		}
		narrow := r.Evaluate(filtered)
		if !reflect.DeepEqual(stripCreatedAt(full), stripCreatedAt(narrow)) {
			t.Errorf("rule %s Inputs() mismatch: full=%d narrow=%d", r.ID(), len(full), len(narrow))
		}
		revGot := r.Evaluate(reversed)
		if !reflect.DeepEqual(stripCreatedAt(full), stripCreatedAt(revGot)) {
			t.Errorf("rule %s not deterministic on reversed input", r.ID())
		}

		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("rule %s missing from catalog", r.ID())
		}
		for _, f := range full {
			if strings.Contains(f.Title+" "+f.Description, "0001") {
				t.Errorf("rule %s emitted year 0001 on undated input: %s | %s", r.ID(), f.Title, f.Description)
			}
			if !f.FirstSeen.IsZero() && f.FirstSeen.Year() < 1900 {
				t.Errorf("rule %s FirstSeen year=%d", r.ID(), f.FirstSeen.Year())
			}
			if rank[f.Severity] < rank[doc.BaseSeverity] || rank[f.Severity] > rank[doc.MaxSeverity] {
				t.Errorf("rule %s severity %q outside catalog band %q..%q", r.ID(), f.Severity, doc.BaseSeverity, doc.MaxSeverity)
			}
			if confRank[f.Confidence] < confRank[doc.BaseConfidence] || confRank[f.Confidence] > confRank[doc.MaxConfidence] {
				t.Errorf("rule %s confidence %q outside catalog band %q..%q", r.ID(), f.Confidence, doc.BaseConfidence, doc.MaxConfidence)
			}
		}
	}
}
