package linuxaudit

import (
	"context"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestWave2_TTYDecodeAndPasswordScrubbing(t *testing.T) {
	// 1. Benign TTY session with CR, BS (0x7f & 0x08), and non-printable 0x01.
	benignInput := "id\rls\x7f\x08\x01-la\r"
	// 2. sudo prompt followed by password and subsequent command.
	sudoSecret := "SudoTopSecret99!"
	sudoInput := "sudo -i\r" + sudoSecret + "\rwhoami\r"
	// 3. passwd (root changing user password: new + confirm + next cmd).
	passwdSecret := "NewUserPass77!"
	passwdInput := "passwd alice\r" + passwdSecret + "\r" + passwdSecret + "\runame -a\r"
	// 4. passwd (self change: current + new + confirm + next cmd).
	oldSecret := "OldSelfPass11!"
	newSecret := "NewSelfPass22!"
	selfPasswdInput := "passwd\r" + oldSecret + "\r" + newSecret + "\r" + newSecret + "\rid\r"
	// 5. su, ssh, mysql -p prompts + inline mysql -p + chpasswd + echo|sudo -S.
	suSecret := "RootSuSecret33!"
	sshSecret := "SshHostPass44!"
	mysqlPromptSecret := "DbPromptPass55!"
	mysqlInlineSecret := "DbInlinePass66!"
	chpasswdSecret := "ChPassSecret77!"
	pipeSudoSecret := "PipeSudoSecret88!"
	multiPromptInput := strings.Join([]string{
		"su - root",
		suSecret,
		"ssh alice@198.51.100.10",
		sshSecret,
		"mysql -u root -p",
		mysqlPromptSecret,
		"mysql -u root -p" + mysqlInlineSecret + " -e 'SELECT 1;'",
		`echo "alice:` + chpasswdSecret + `" | chpasswd`,
		"echo " + pipeSudoSecret + " | sudo -S id",
		"cat /etc/hostname",
	}, "\r") + "\r"
	// 6. Standalone comm="passwd" record where kernel only logs password entry.
	commPasswdSecret := "StandalonePass00!"
	commPasswdInput := commPasswdSecret + "\r"

	logData := strings.Join([]string{
		`type=TTY msg=audit(1700001000.100:801): tty pid=4100 uid=1000 auid=1000 ses=5 major=136 minor=0 comm="bash" data=` + hexStr(benignInput),
		`type=TTY msg=audit(1700001001.200:802): tty pid=4100 uid=1000 auid=1000 ses=5 major=136 minor=0 comm="bash" data=` + hexStr(sudoInput),
		`type=TTY msg=audit(1700001002.300:803): tty pid=4101 uid=0 auid=1000 ses=5 major=136 minor=0 comm="bash" data=` + hexStr(passwdInput),
		`type=TTY msg=audit(1700001003.400:804): tty pid=4102 uid=1000 auid=1000 ses=5 major=136 minor=0 comm="bash" data=` + hexStr(selfPasswdInput),
		`type=TTY msg=audit(1700001004.500:805): tty pid=4103 uid=1000 auid=1000 ses=5 major=136 minor=0 comm="bash" data=` + hexStr(multiPromptInput),
		`type=TTY msg=audit(1700001005.600:806): tty pid=4104 uid=0 auid=1000 ses=5 major=136 minor=0 comm="passwd" data=` + hexStr(commPasswdInput),
	}, "\n") + "\n"

	path := writeTemp(t, "audit.log", logData)
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "var/log/audit/audit.log"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 6 || len(res.Raw) != 6 {
		t.Fatalf("got %d events / %d raw, want 6", len(res.Events), len(res.Raw))
	}

	// Verify benign decoding.
	e0 := res.Events[0]
	if e0.EventType != model.EventLinuxAuditTTY {
		t.Fatalf("e0 EventType = %q, want %q", e0.EventType, model.EventLinuxAuditTTY)
	}
	wantBenign := "id\nls<BS><BS>.-la\n"
	if e0.Extra["tty_input"] != wantBenign {
		t.Errorf("e0 tty_input = %q, want %q", e0.Extra["tty_input"], wantBenign)
	}
	if e0.Extra["auid"] != "1000" || e0.Extra["uid"] != "1000" || e0.Extra["ses"] != "5" ||
		e0.Extra["comm"] != "bash" || e0.Extra["audit_serial"] != "801" ||
		e0.Extra["raw_hex_len"] == "" || e0.Extra["claim_note"] == "" {
		t.Errorf("e0 missing required Extra fields: %+v", e0.Extra)
	}
	if e0.CommandLine != "id; ls<BS><BS>.-la" {
		t.Errorf("e0 CommandLine = %q", e0.CommandLine)
	}

	// Verify subsequent benign commands survived scrubbing.
	if !strings.Contains(res.Events[1].Extra["tty_input"], "whoami") {
		t.Errorf("e1 should retain whoami: %q", res.Events[1].Extra["tty_input"])
	}
	if !strings.Contains(res.Events[2].Extra["tty_input"], "uname -a") {
		t.Errorf("e2 should retain uname -a: %q", res.Events[2].Extra["tty_input"])
	}
	if !strings.Contains(res.Events[3].Extra["tty_input"], "id") {
		t.Errorf("e3 should retain id: %q", res.Events[3].Extra["tty_input"])
	}
	if !strings.Contains(res.Events[4].Extra["tty_input"], "cat /etc/hostname") {
		t.Errorf("e4 should retain cat /etc/hostname: %q", res.Events[4].Extra["tty_input"])
	}

	// Verify ZERO secret leakage (neither plaintext nor hex-encoded) across ALL
	// events, Extra maps, and RawEvidence!
	allSecrets := []string{
		sudoSecret, passwdSecret, oldSecret, newSecret,
		suSecret, sshSecret, mysqlPromptSecret, mysqlInlineSecret,
		chpasswdSecret, pipeSudoSecret, commPasswdSecret,
	}
	for i, ev := range res.Events {
		raw := res.Raw[i].Raw
		for _, sec := range allSecrets {
			secHex := hexStr(sec)
			if strings.Contains(ev.CommandLine, sec) || strings.Contains(ev.Extra["tty_input"], sec) {
				t.Errorf("event %d leaked plaintext secret %q in CommandLine/tty_input: cmd=%q tty=%q", i, sec, ev.CommandLine, ev.Extra["tty_input"])
			}
			if strings.Contains(raw, sec) || strings.Contains(strings.ToUpper(raw), secHex) {
				t.Errorf("event %d leaked secret %q (or hex) in RawEvidence: %q", i, sec, raw)
			}
		}
		if i >= 1 && !strings.Contains(raw, "data=<redacted>") {
			t.Errorf("event %d expected sanitized data=<redacted> in RawEvidence, got %q", i, raw)
		}
	}
}

func TestWave2_KernelAuditRecordsAndStreamCoverage(t *testing.T) {
	logData := strings.Join([]string{
		// BPF paired with SYSCALL (same audit ID: SYSCALL is bpf, NOT execve, so only 1 kernel event).
		`type=SYSCALL msg=audit(1700002000.111:901): arch=c000003e syscall=321 success=yes exit=4 ppid=1000 pid=4200 auid=1000 uid=0 comm="bpftool" exe="/usr/sbin/bpftool" ses=7`,
		`type=BPF msg=audit(1700002000.111:901): prog-id=42 op=LOAD`,
		// Standalone BPF UNLOAD.
		`type=BPF msg=audit(1700002001.222:902): prog-id=42 op=UNLOAD`,
		// NETFILTER_CFG.
		`type=NETFILTER_CFG msg=audit(1700002002.333:903): table=filter:2 family=2 entries=14 op=xt_replace pid=4201 comm="iptables"`,
		// SERVICE_STOP with nested msg='...'.
		`type=SERVICE_STOP msg=audit(1700002003.444:904): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=auditd comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=success'`,
		// CONFIG_CHANGE disabling auditd.
		`type=CONFIG_CHANGE msg=audit(1700002004.555:905): auid=1000 ses=7 op=set audit_enabled=0 old=1 res=1 key="audit_tamper"`,
	}, "\n") + "\n"

	path := writeTemp(t, "audit.log", logData)
	var events []model.Event
	var undated int
	cov, err := New().ParseStream(context.Background(), path, parsers.ParseContext{EvidencePath: "var/log/audit/audit.log"}, func(batch parsers.ParseResult) error {
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch len mismatch: %d events vs %d raw", len(batch.Events), len(batch.Raw))
		}
		for _, ev := range batch.Events {
			if ev.Timestamp.IsZero() {
				undated++
			}
			events = append(events, ev)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if len(events) != 5 {
		t.Fatalf("got %d events, want 5: %+v", len(events), events)
	}

	// Verify strict streaming coverage invariants.
	if cov.Mapped+cov.Unmapped != cov.RecordsRead {
		t.Errorf("coverage invariant failed: mapped(%d)+unmapped(%d) != read(%d)", cov.Mapped, cov.Unmapped, cov.RecordsRead)
	}
	if len(events) != cov.Mapped || cov.Undated != undated {
		t.Errorf("emitted/undated mismatch: emitted=%d mapped=%d undated=%d cov.Undated=%d", len(events), cov.Mapped, undated, cov.Undated)
	}

	// Event 0: BPF LOAD enriched with paired SYSCALL auid/uid/comm.
	e0 := events[0]
	if e0.EventType != model.EventLinuxAuditKernel || e0.Extra["audit_type"] != "BPF" ||
		e0.Extra["prog_id"] != "42" || e0.Extra["op"] != "LOAD" ||
		e0.Extra["auid"] != "1000" || e0.Extra["uid"] != "0" || e0.Extra["comm"] != "bpftool" ||
		e0.Extra["claim_note"] == "" {
		t.Errorf("e0 BPF LOAD mismatch: %+v", e0)
	}
	if !e0.Timestamp.Equal(time.Unix(1700002000, 111*int64(time.Millisecond)).UTC()) {
		t.Errorf("e0 timestamp = %v", e0.Timestamp)
	}

	// Event 1: BPF UNLOAD.
	e1 := events[1]
	if e1.EventType != model.EventLinuxAuditKernel || e1.Extra["op"] != "UNLOAD" || e1.Extra["prog_id"] != "42" {
		t.Errorf("e1 BPF UNLOAD mismatch: %+v", e1)
	}

	// Event 2: NETFILTER_CFG.
	e2 := events[2]
	if e2.EventType != model.EventLinuxAuditKernel || e2.Extra["audit_type"] != "NETFILTER_CFG" ||
		e2.Extra["table"] != "filter:2" || e2.Extra["family"] != "2" ||
		e2.Extra["entries"] != "14" || e2.Extra["op"] != "xt_replace" || e2.Extra["comm"] != "iptables" {
		t.Errorf("e2 NETFILTER_CFG mismatch: %+v", e2)
	}

	// Event 3: SERVICE_STOP.
	e3 := events[3]
	if e3.EventType != model.EventLinuxAuditKernel || e3.Extra["audit_type"] != "SERVICE_STOP" ||
		e3.Extra["unit"] != "auditd" || e3.Extra["res"] != "success" || e3.Extra["comm"] != "systemd" {
		t.Errorf("e3 SERVICE_STOP mismatch: %+v", e3)
	}

	// Event 4: CONFIG_CHANGE.
	e4 := events[4]
	if e4.EventType != model.EventLinuxAuditKernel || e4.Extra["audit_type"] != "CONFIG_CHANGE" ||
		e4.Extra["audit_enabled"] != "0" || e4.Extra["op"] != "set" || e4.Extra["key"] != "audit_tamper" {
		t.Errorf("e4 CONFIG_CHANGE mismatch: %+v", e4)
	}
}

func TestWave2_AccountChangeRecords(t *testing.T) {
	logData := strings.Join([]string{
		`type=ADD_USER msg=audit(1700003000.000:951): pid=5001 uid=0 auid=1000 ses=8 msg='op=add-user acct="svc_demo" exe="/usr/sbin/useradd" terminal=pts/0 res=success'`,
		`type=ADD_GROUP msg=audit(1700003001.000:952): pid=5002 uid=0 auid=1000 ses=8 msg='op=add-group acct="opsgrp" exe="/usr/sbin/groupadd" terminal=pts/0 res=success'`,
		`type=DEL_USER msg=audit(1700003002.000:953): pid=5003 uid=0 auid=1000 ses=8 msg='op=delete-user acct="tempuser" exe="/usr/sbin/userdel" terminal=pts/0 res=success'`,
		`type=DEL_GROUP msg=audit(1700003003.000:954): pid=5004 uid=0 auid=1000 ses=8 msg='op=delete-group grp="opsgrp" exe="/usr/sbin/groupdel" terminal=pts/0 res=success'`,
		`type=USER_ROLE_CHANGE msg=audit(1700003004.000:955): pid=5005 uid=0 auid=1000 ses=8 msg='pam: default-context=unconfined_u selected-context=sysadm_u acct="alice" exe="/usr/sbin/sshd" terminal=pts/0 res=success'`,
		`type=USER_CHAUTHTOK msg=audit(1700003005.000:956): pid=5006 uid=0 auid=1000 ses=8 msg='op=PAM:chauthtok grantors=pam_unix acct="bob" exe="/usr/bin/passwd" terminal=pts/0 res=success'`,
	}, "\n") + "\n"

	path := writeTemp(t, "audit.log", logData)
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "var/log/audit/audit.log"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 6 {
		t.Fatalf("got %d events, want 6", len(res.Events))
	}

	checks := []struct {
		evType   string
		auditTyp string
		action   string
		objType  string
		objName  string
		resVal   string
	}{
		{model.EventAccountCreated, "ADD_USER", "created", "user", "svc_demo", "success"},
		{model.EventAccountChange, "ADD_GROUP", "created", "group", "opsgrp", "success"},
		{model.EventAccountChange, "DEL_USER", "deleted", "user", "tempuser", "success"},
		{model.EventAccountChange, "DEL_GROUP", "deleted", "group", "opsgrp", "success"},
		{model.EventAccountChange, "USER_ROLE_CHANGE", "role_changed", "user", "alice", "success"},
		{model.EventAccountChange, "USER_CHAUTHTOK", "password_changed", "user", "bob", "success"},
	}
	for i, tc := range checks {
		ev := res.Events[i]
		if ev.EventType != tc.evType {
			t.Errorf("ev[%d] EventType = %q, want %q", i, ev.EventType, tc.evType)
		}
		if ev.Extra["audit_type"] != tc.auditTyp ||
			ev.Extra["action"] != tc.action ||
			ev.Extra["object_type"] != tc.objType ||
			ev.Extra["object_name"] != tc.objName ||
			ev.Extra["res"] != tc.resVal {
			t.Errorf("ev[%d] Extra = %+v, want %+v", i, ev.Extra, tc)
		}
	}
	if res.Coverage.Mapped != 6 || res.Coverage.Unmapped != 0 || res.Coverage.RecordsRead != 6 {
		t.Errorf("Coverage = %+v, want read=6 mapped=6 unmapped=0", res.Coverage)
	}
}
