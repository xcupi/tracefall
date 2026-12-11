package syslog

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeLog(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetect(t *testing.T) {
	p := New()
	for _, ok := range []string{
		"syslog", "var/log/syslog", `[root]\var\log\syslog`, "SYSLOG", "syslog.1",
		"kern.log", "var/log/kern.log", "var/log/kern.log.0", "var/log/kern.log.1",
		"messages", "var/log/messages", "var/log/messages.1", "var/log/messages-20260321",
	} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false, want true", ok)
		}
	}
	for _, no := range []string{
		"syslog.2.gz", "syslog.1.gz", "syslogd", "auth.log",
		"kern.log.1.gz", "kern.log.gz", "messages.1.gz", "messages.bz2",
	} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true; compressed or unrelated files must not be claimed", no)
		}
	}
	if p.DetectContent([]byte("Mar 21 16:25:01 h CRON[1]: (root) CMD (x)")) {
		t.Error("DetectContent claimed a text file; syslog has no unique content-only signature")
	}
}

func TestParse_CronJobsBecomeEventsWithCommandAndAccount(t *testing.T) {
	body := "" +
		"Mar 21 16:25:01 host01 CRON[1705]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)\n" +
		"Mar 21 16:30:01 host01 CRON[1800]: (alice) CMD (/home/alice/backup.sh --full)\n" +
		"Mar 21 17:17:01 host01 CRON[1900]: (root) CMD (  [ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi)\n"
	res, err := New().ParseWithContext(writeLog(t, "syslog", body), parsers.ParseContext{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("events = %d, want 3", len(res.Events))
	}
	first := res.Events[0]
	if first.EventType != model.EventScheduledJobRun || first.User != "root" || first.Host != "HOST01" {
		t.Errorf("first = %q user %q host %q", first.EventType, first.User, first.Host)
	}
	if first.CommandLine != "command -v debian-sa1 > /dev/null && debian-sa1 1 1" {
		t.Errorf("command = %q; parentheses inside the command must not truncate it", first.CommandLine)
	}
	if first.PID != 1705 {
		t.Errorf("pid = %d, want 1705", first.PID)
	}
	if res.Events[1].User != "alice" {
		t.Errorf("non-root job user = %q, want alice", res.Events[1].User)
	}
	// The outer parentheses are cron's wrapper and are removed; the inner
	// ones belong to the command and must survive.
	if !strings.HasSuffix(res.Events[2].CommandLine, "sessionclean; fi") || !strings.Contains(res.Events[2].CommandLine, "[ ! -d /run/systemd/system ]") {
		t.Errorf("command = %q; wrapper parens must go, inner parens must stay", res.Events[2].CommandLine)
	}
	for i, ev := range res.Events {
		if !ev.Timestamp.IsZero() || ev.Extra["timestamp_known"] != "false" {
			t.Errorf("event %d has a full timestamp; syslog carries no year", i)
		}
	}
	if got := first.Extra["timestamp_partial"]; got != "Mar 21 16:25:01" {
		t.Errorf("partial = %q", got)
	}
	if !strings.Contains(first.Extra["records_execution"], "false") {
		t.Error("the event must say cron does not record the job's result")
	}
}

func TestParse_NoiseAndUnattributedLinesProduceNothing(t *testing.T) {
	body := "" +
		"Mar 22 04:59:43 host01 [1240]: gsd-media-keys: Fatal IO error 11\n" +
		"Mar 21 16:18:27 host01 anacron[501]: Job `cron.daily' terminated\n" +
		"Mar 21 16:25:01 host01 CRON[1705]: pam_unix(cron:session): session opened for user root by (uid=0)\n" +
		"Mar 21 16:25:01 host01 kernel: usb 1-1: new high-speed USB device number 2\n"
	res, err := New().Parse(writeLog(t, "syslog", body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 0 {
		t.Errorf("noise produced %d events; only CRON CMD lines are emitted", len(res.Events))
	}
}

func TestParse_SingleDigitDayIsKeptAsWritten(t *testing.T) {
	res, err := New().Parse(writeLog(t, "syslog", "Mar  5 08:00:00 h CRON[1]: (root) CMD (true)\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Events[0].Extra["timestamp_partial"]; got != "Mar  5 08:00:00" {
		t.Errorf("partial = %q, want %q", got, "Mar  5 08:00:00")
	}
}

// Real-sample test: a Linux /var/log/syslog, read from TRACEFALL_REAL_SYSLOG.
// Skipped unless TRACEFALL_REAL_SYSLOG points at an extracted copy. The
// SHA-256 pins the exact bytes. The count of 105 was computed by an
// independent pass counting "CRON[...]: ... CMD (" lines in the raw file.
func TestReal_SyslogSample(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_SYSLOG")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_SYSLOG to an extracted /var/log/syslog to run")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	const wantSHA = "1f0a69d21d88b2eef89802a4853636bdaf6a2807ec0be319a754b5fa5dfa3172"
	if got := hex.EncodeToString(sum[:]); got != wantSHA {
		t.Fatalf("sample sha256 = %s, want %s", got, wantSHA)
	}
	res, err := New().Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 105 {
		t.Fatalf("events = %d, want 105 (one per CRON CMD line)", len(res.Events))
	}
	// Grouped by what the command is, from the raw file: 71 debian-sa1 runs
	// (70 of "1 1" and 1 of "60 2"), 23 sessionclean (starts with "[ -x"),
	// and 11 run-parts for cron.hourly (starts with "cd /").
	groups := map[string]int{}
	for _, ev := range res.Events {
		if ev.User != "root" {
			t.Errorf("job %s ran as %q, want root", ev.SourceReference, ev.User)
		}
		if !ev.Timestamp.IsZero() {
			t.Fatalf("line %s got a full timestamp", ev.SourceReference)
		}
		c := ev.CommandLine
		switch {
		case strings.HasPrefix(c, "command -v debian-sa1"):
			groups["debian-sa1"]++
		case strings.HasPrefix(c, "[ -x /usr/lib/php/sessionclean"):
			groups["sessionclean"]++
		case strings.HasPrefix(c, "cd / && run-parts"):
			groups["run-parts"]++
		default:
			groups["other"]++
		}
	}
	want := map[string]int{"debian-sa1": 71, "sessionclean": 23, "run-parts": 11}
	for k, v := range want {
		if groups[k] != v {
			t.Errorf("%s = %d, want %d (groups %v)", k, groups[k], v, groups)
		}
	}
	if groups["other"] != 0 {
		t.Errorf("%d jobs matched no known group; the sample changed or the parser mangled a command", groups["other"])
	}
}

func parseText(t *testing.T, name, body string) parsers.ParseResult {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestDetect_DaemonKernAndMessagesWithContentConfirmation(t *testing.T) {
	p := New()
	for _, ok := range []string{
		"daemon.log", "var/log/daemon.log", "DAEMON.LOG", "daemon.log.1",
		"kern.log", "var/log/kern.log", "kern.log.0", "kern.log.1",
		"messages", "var/log/messages", "messages.1",
	} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false, want true", ok)
		}
	}
	for _, no := range []string{"daemon.log.gz", "daemon.logger", "kern.log.2.gz", "messages.gz", "messages.txt"} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true, want false", no)
		}
	}

	// ConfirmContent accepts BSD and ISO-8601 syslog headers, rejects non-syslog / binary.
	for _, good := range [][]byte{
		[]byte("Mar 21 16:25:01 host01 kernel: [ 0.000000] Linux version 6.1.0\n"),
		[]byte("Mar  5 08:00:00 host01 CRON[100]: (root) CMD (/usr/bin/true)\n"),
		[]byte("2026-03-21T16:25:01.123456+00:00 host01 kernel: [ 0.000000] Booting Linux\n"),
		[]byte("2026-03-21T16:25:01Z host01 mysqld[7275]: ready for connections.\n"),
	} {
		if !p.ConfirmContent(good) {
			t.Errorf("ConfirmContent(%q) = false, want true", string(good))
		}
	}
	for _, bad := range [][]byte{
		{},
		[]byte("just some plain text messages file\n"),
		[]byte(`{"messages": [{"id": 1}]}` + "\n"),
		{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00},
		{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00},
	} {
		if p.ConfirmContent(bad) {
			t.Errorf("ConfirmContent(%q) = true, want false", string(bad))
		}
	}
}

func TestParse_KernLogAndMessagesIncludingISO8601(t *testing.T) {
	kernBody := "Mar 21 16:25:01 srv01 kernel: [ 0.000000] Linux version 6.1.0\n"
	kernRes := parseText(t, "kern.log", kernBody)
	if len(kernRes.Events) != 0 {
		t.Fatalf("ordinary kernel boot chatter should parse cleanly with 0 events, got %d", len(kernRes.Events))
	}

	msgBody := "" +
		"2026-03-21T16:25:01.500000+00:00 srv01 CRON[2100]: (root) CMD (/usr/local/bin/backup.sh)\n" +
		"Mar 21 16:30:00 srv01 mysqld[7275]: 260321 16:30:00 [Note] /usr/sbin/mysqld: ready for connections.\n"
	msgRes := parseText(t, "messages", msgBody)
	if len(msgRes.Events) != 2 {
		t.Fatalf("got %d events from messages, want 2", len(msgRes.Events))
	}
	if msgRes.Events[0].EventType != model.EventScheduledJobRun || msgRes.Events[0].Timestamp.IsZero() || msgRes.Events[0].Extra["timestamp_known"] != "true" {
		t.Errorf("ISO-8601 messages event = %+v", msgRes.Events[0])
	}
	if msgRes.Events[1].EventType != model.EventServiceMessage || !msgRes.Events[1].Timestamp.IsZero() || msgRes.Events[1].Extra["timestamp_partial"] != "Mar 21 16:30:00" {
		t.Errorf("BSD messages event = %+v", msgRes.Events[1])
	}
}

func TestParse_DatabaseServiceMessages(t *testing.T) {
	body := "" +
		"Mar 18 10:18:30 host01 mysqld_safe[7136]: 100318 10:18:30 [ERROR] Aborting\n" +
		"Mar 18 10:18:33 host01 mysqld[7355]: 100318 10:18:33  InnoDB: Database was not shut down normally!\n" +
		"Mar 18 10:18:42 host01 /etc/mysql/debian-start[7526]: mysql.user                                         OK\n" +
		"Mar 18 10:18:42 host01 /etc/mysql/debian-start[7566]: WARNING: mysql.user contains 2 root accounts without password!\n" +
		"Apr 14 14:44:36 host01 /etc/mysql/debian-start[5624]: WARNING: mysqlcheck has found corrupt tables\n" +
		"Mar 18 10:18:31 host01 mysqld[7275]: 100318 10:18:31 [Note] /usr/sbin/mysqld: ready for connections.\n" +
		"Mar 18 10:18:31 host01 dhclient: can't create /var/lib/dhcp3/dhclient.eth0.leases: Permission denied\n" +
		"Mar 18 10:18:31 host01 ntpd[1]: failed to initialize interface for address ::1\n"
	res := parseText(t, "daemon.log", body)
	var cats []string
	for _, e := range res.Events {
		if e.EventType != model.EventServiceMessage {
			t.Fatalf("unexpected type %q", e.EventType)
		}
		cats = append(cats, e.Extra["category"])
		if !e.Timestamp.IsZero() {
			t.Error("no year in the log; Timestamp must stay zero")
		}
		if e.Extra["meaning"] == "" || e.Extra["message"] == "" {
			t.Errorf("an event must say what the line does and does not show: %v", e.Extra)
		}
	}
	want := []string{"database_error", "database_integrity", "database_insecure_account", "database_integrity", "database_lifecycle"}
	if strings.Join(cats, ",") != strings.Join(want, ",") {
		t.Fatalf("categories %v, want %v (other daemons and the 'OK' check line are not on the allow-list)", cats, want)
	}
	if got := res.Events[0].Extra["embedded_stamp"]; got != "100318 10:18:30" {
		t.Errorf("embedded stamp %q must be kept verbatim", got)
	}
	if res.Events[2].ProcessName != "debian-start" || res.Events[2].Extra["program"] != "debian-start" {
		t.Errorf("program should be the base name: %q", res.Events[2].ProcessName)
	}
	if res.Events[2].SourceReference != "line:4" {
		t.Errorf("source reference %q", res.Events[2].SourceReference)
	}
}

func TestParse_AMessageFromAnotherProgramIsNotClaimed(t *testing.T) {
	// The same words from a program that is not a MySQL component are not
	// evidence about MySQL.
	res := parseText(t, "syslog", "Mar 18 10:18:42 host01 someapp[1]: WARNING: mysql.user contains 2 root accounts without password!\n")
	if len(res.Events) != 0 {
		t.Fatalf("got %d events from the wrong program", len(res.Events))
	}
}

func TestConfirmContent_BusyBoxFacilityLevel(t *testing.T) {
	p := New()
	for _, good := range [][]byte{
		[]byte("Nov  6 11:27:05 host-01 auth.info sshd-session[4852]: Failed password for svcuser from 192.0.2.10 port 61351 ssh2\n"),
		[]byte("Nov  6 11:27:05 host-01 daemon.info mysqld[7275]: ready for connections.\n"),
		[]byte("2025-12-29T05:10:00+00:00 host-01 kern.warn kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.5 DST=10.0.0.2 PROTO=TCP DPT=22\n"),
		[]byte("Nov  6 11:27:05 host-01 syslog.info syslogd started: BusyBox v1.36.1\n"),
	} {
		if !p.ConfirmContent(good) {
			t.Errorf("ConfirmContent(%q) = false, want true", string(good))
		}
	}
}

func TestParse_MessagesEmbeddedAuthAndAccountEvents(t *testing.T) {
	body := "" +
		"Nov  6 11:27:05 host-01 auth.info sshd-session[4852]: Failed password for svcuser from 192.0.2.10 port 61351 ssh2\n" +
		"Nov  6 11:27:06 host-01 auth.info sshd-session[4853]: Failed password for invalid user admin from 192.0.2.10 port 61352 ssh2\n" +
		"Nov  6 11:27:10 host-01 auth.info sshd-session[4854]: Accepted password for svcuser from 192.0.2.10 port 61353 ssh2\n" +
		"Nov  6 11:28:00 host-01 auth.notice passwd[4900]: password for 'svcuser' changed by 'root'\n" +
		"Nov  6 11:28:15 host-01 auth.notice sudo:  svcuser : TTY=pts/0 ; PWD=/var/tmp ; USER=root ; COMMAND=/bin/sh\n" +
		"Nov  6 11:28:20 host-01 auth.info su[4910]: Successful su for root by svcuser\n" +
		"Nov  6 11:28:25 host-01 auth.warn su[4911]: FAILED su for root by www-data\n"
	res := parseText(t, "messages", body)
	if len(res.Events) != 7 {
		t.Fatalf("got %d events, want 7", len(res.Events))
	}

	if e := res.Events[0]; e.EventType != model.EventLogonFailure || e.User != "svcuser" || e.NetworkSource != "192.0.2.10" || e.ProcessName != "sshd-session" || e.Extra["outcome"] != "failure" || e.Extra["invalid_user"] != "false" || e.Extra["source_port"] != "61351" {
		t.Errorf("event 0 = %+v", e)
	}
	if e := res.Events[1]; e.EventType != model.EventLogonFailure || e.User != "admin" || e.Extra["invalid_user"] != "true" {
		t.Errorf("event 1 = %+v", e)
	}
	if e := res.Events[2]; e.EventType != model.EventLogonSuccess || e.User != "svcuser" || e.NetworkSource != "192.0.2.10" || e.ProcessName != "sshd-session" || e.Extra["outcome"] != "success" || e.Extra["auth_method"] != "password" {
		t.Errorf("event 2 = %+v", e)
	}
	if e := res.Events[3]; e.EventType != model.EventAccountChange || e.User != "root" || e.ProcessName != "passwd" || e.Extra["action"] != "password_changed" || e.Extra["object_type"] != "user" || e.Extra["object_name"] != "svcuser" {
		t.Errorf("event 3 = %+v", e)
	}
	if e := res.Events[4]; e.EventType != model.EventSudoCommand || e.User != "svcuser" || e.ProcessName != "sudo" || e.CommandLine != "/bin/sh" || e.Extra["target_user"] != "root" {
		t.Errorf("event 4 = %+v", e)
	}
	if e := res.Events[5]; e.EventType != model.EventPrivilegeSwitch || e.User != "svcuser" || e.Extra["target_user"] != "root" || e.Extra["outcome"] != "success" {
		t.Errorf("event 5 = %+v", e)
	}
	if e := res.Events[6]; e.EventType != model.EventPrivilegeSwitch || e.User != "www-data" || e.Extra["target_user"] != "root" || e.Extra["outcome"] != "failed" {
		t.Errorf("event 6 = %+v", e)
	}
}

func TestParse_KernelSecurityAllowListPreservesChatterExclusion(t *testing.T) {
	body := "" +
		"2025-12-29T05:10:00+00:00 host-01 kernel: [ 12.345] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.20 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=55555 DPT=27017 WINDOW=64240 SYN\n" +
		"Nov  6 11:30:00 host-01 kern.warn kernel: iptables DROP IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 PROTO=UDP SPT=40000 DPT=53\n" +
		"Nov  6 11:30:05 host-01 kern.info kernel: device eth0 entered promiscuous mode\n" +
		"Nov  6 11:30:10 host-01 kern.warn kernel: rkmod: loading out-of-tree module taints kernel.\n" +
		"Nov  6 11:30:15 host-01 kern.err kernel: Out of memory: Killed process 4242 (java) total-vm:2048000kB\n" +
		"Nov  6 11:30:20 host-01 kern.info kernel: usb 1-1: new high-speed USB device number 2\n" +
		"Nov  6 11:30:21 host-01 kern.info kernel: [ 0.000000] Linux version 6.6.0\n"
	res := parseText(t, "kern.log", body)
	if len(res.Events) != 5 {
		t.Fatalf("got %d events, want 5 (USB and boot chatter must remain excluded)", len(res.Events))
	}

	e0 := res.Events[0]
	if e0.EventType != model.EventServiceMessage || e0.Extra["category"] != "kernel_firewall_block" || e0.NetworkSource != "198.51.100.20" || e0.NetworkDest != "10.0.0.5" || e0.NetworkDestPort != 27017 || e0.Extra["protocol"] != "TCP" || e0.Timestamp.IsZero() {
		t.Errorf("UFW block event = %+v", e0)
	}
	e1 := res.Events[1]
	if e1.Extra["category"] != "kernel_firewall_block" || e1.NetworkSource != "203.0.113.9" || e1.NetworkDest != "10.0.0.5" || e1.NetworkDestPort != 53 || e1.Extra["protocol"] != "UDP" {
		t.Errorf("iptables drop event = %+v", e1)
	}
	if res.Events[2].Extra["category"] != "kernel_promiscuous_mode" {
		t.Errorf("promiscuous event = %+v", res.Events[2])
	}
	if res.Events[3].Extra["category"] != "kernel_module_taint" {
		t.Errorf("module taint event = %+v", res.Events[3])
	}
	if res.Events[4].Extra["category"] != "kernel_oom_kill" {
		t.Errorf("oom kill event = %+v", res.Events[4])
	}
}

func TestMacOSSystemLog(t *testing.T) {
	p := New()
	if !p.Detect("private/var/log/system.log") || !p.Detect("system.log.0") {
		t.Fatal("Detect did not match macOS system.log or system.log.0")
	}

	body := "" +
		"Mar  7 04:23:56 localhost bootlog[0]: BOOT_TIME 1741350236 0\n" +
		"Mar  7 04:24:36 workmac loginwindow[96]: USER_PROCESS: 96 console\n" +
		"Mar  8 09:54:48 workmac sshd: alice [priv][643]: USER_PROCESS: 646 ttys000\n" +
		"Mar  8 09:58:53 workmac sshd: alice [priv][643]: DEAD_PROCESS: 646 ttys000\n" +
		"Mar  8 10:02:27 workmac sessionlogoutd[983]: DEAD_PROCESS: 96 console\n" +
		"Mar  8 10:02:27 workmac shutdown[984]: SHUTDOWN_TIME: 1741420947 467762\n"

	if !p.ConfirmContent([]byte(body)) {
		t.Fatal("ConfirmContent rejected valid macOS system.log")
	}
	res := parseText(t, "system.log", body)
	if len(res.Events) != 6 {
		t.Fatalf("got %d events, want 6", len(res.Events))
	}

	if res.Events[0].EventType != model.EventSystemBoot || res.Events[0].Timestamp.Unix() != 1741350236 {
		t.Errorf("bootlog event = %+v", res.Events[0])
	}
	if res.Events[1].EventType != model.EventLogonSuccess || res.Events[1].ProcessName != "loginwindow" || res.Events[1].Extra["tty"] != "console" {
		t.Errorf("loginwindow event = %+v", res.Events[1])
	}
	if res.Events[2].EventType != model.EventLogonSuccess || res.Events[2].User != "alice" || res.Events[2].Extra["tty"] != "ttys000" {
		t.Errorf("sshd USER_PROCESS event = %+v", res.Events[2])
	}
	if res.Events[3].EventType != model.EventLogoff || res.Events[3].User != "alice" {
		t.Errorf("sshd DEAD_PROCESS event = %+v", res.Events[3])
	}
	if res.Events[4].EventType != model.EventLogoff || res.Events[4].ProcessName != "sessionlogoutd" {
		t.Errorf("sessionlogoutd event = %+v", res.Events[4])
	}
	if res.Events[5].EventType != model.EventServiceMessage || res.Events[5].Extra["category"] != "system_shutdown" || res.Events[5].Timestamp.Unix() != 1741420947 {
		t.Errorf("shutdown event = %+v", res.Events[5])
	}
}
