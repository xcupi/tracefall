package ingest_test

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"tracefall/internal/model"
)

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(u)*2)
	out[0], out[1] = 0xFF, 0xFE
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[2+i*2:], v)
	}
	return out
}

func TestDiscover_WinServerAndLinuxArtifactsNoCollisions(t *testing.T) {
	transcript := "**********************\r\nWindows PowerShell transcript start\r\nStart time: 20260315142310\r\nUsername: CORP\\admin\r\n**********************\r\n"
	firewall := "#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path\n"
	iis := "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status\n"
	auditd := "type=SYSCALL msg=audit(1700000000.123:456): arch=c000003e syscall=59 success=yes exit=0 pid=100 ppid=1 comm=\"sh\" exe=\"/bin/sh\"\n"
	syslog := "Mar 21 16:25:01 srv01 CRON[1705]: (root) CMD (/usr/local/bin/check)\n"
	authlog := "Mar 21 16:25:01 srv01 sshd[1705]: Accepted publickey for ops from 10.0.0.5 port 50000 ssh2\n"

	cases := []struct {
		rel      string
		body     []byte
		wantType string
		wantSup  bool
	}{
		// PowerShell transcripts vs ConsoleHost_history vs plain text.
		{"Transcripts/PowerShell_transcript.SRV01.abc.20260315.txt", []byte(transcript), model.ArtifactPowerShellTranscript, true},
		{"Transcripts/PowerShell_transcript.SRV01.utf16.txt", utf16LE(transcript), model.ArtifactPowerShellTranscript, true},
		{"Exports/renamed_session.log", []byte(transcript), model.ArtifactPowerShellTranscript, true},
		{"Users/admin/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", []byte("whoami\nGet-Process\n"), model.ArtifactPowerShellHistory, true},
		{"Transcripts/PowerShell_transcript.fake.txt", []byte("just a plain note\n"), "", false},

		// Windows Firewall vs IIS W3C vs bogus pfirewall.log.
		{"Windows/System32/LogFiles/Firewall/pfirewall.log", []byte(firewall), model.ArtifactWindowsFirewallLog, true},
		{"Windows/System32/LogFiles/Firewall/pfirewall.log.old", []byte(firewall), model.ArtifactWindowsFirewallLog, true},
		{"Logs/renamed_fw.txt", []byte(firewall), model.ArtifactWindowsFirewallLog, true},
		{"inetpub/logs/LogFiles/W3SVC1/u_ex260315.log", []byte(iis), model.ArtifactIISLog, true},
		{"Windows/System32/LogFiles/Firewall/pfirewall.log", []byte("not a firewall log\n"), "", false},

		// Linux auditd vs syslog (including kern.log & messages) vs auth.log.
		{"var/log/audit/audit.log", []byte(auditd), model.ArtifactLinuxAuditLog, true},
		{"var/log/audit/audit.log.1", []byte(auditd), model.ArtifactLinuxAuditLog, true},
		{"tmp/copied_audit.txt", []byte(auditd), model.ArtifactLinuxAuditLog, true},
		{"var/log/syslog", []byte(syslog), model.ArtifactSyslog, true},
		{"var/log/kern.log", []byte("Mar 21 16:25:01 srv01 kernel: [ 0.000000] Linux version 6.1\n"), model.ArtifactSyslog, true},
		{"var/log/kern.log.1", []byte("2026-03-21T16:25:01+00:00 srv01 kernel: [ 0.000000] Linux version 6.1\n"), model.ArtifactSyslog, true},
		{"var/log/messages", []byte(syslog), model.ArtifactSyslog, true},
		{"var/log/messages.1", []byte(syslog), model.ArtifactSyslog, true},
		{"var/log/kern.log.1.gz", []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00}, "", false},
		{"var/log/messages", []byte("plain notes, not a syslog file\n"), "", false},
		{"var/log/auth.log", []byte(authlog), model.ArtifactAuthLog, true},
		{"var/log/audit/audit.log", []byte("not an auditd log\n"), "", false},

		// MongoDB JSON logs vs non-JSON / compressed files.
		{"var/log/mongodb/mongod.log", []byte(`{"t":{"$date":"2025-12-29T05:10:00.000+00:00"},"s":"I","c":"CONTROL","id":23403,"msg":"Build Info"}` + "\n"), model.ArtifactMongoDBLog, true},
		{"var/log/mongodb/mongodb.log.1", []byte(`{"t":{"$date":"2025-12-29T05:10:00.000+00:00"},"s":"I","c":"NETWORK","id":22943,"msg":"Connection accepted"}` + "\n"), model.ArtifactMongoDBLog, true},
		{"var/log/mongodb/mongod.log-20251229", []byte(`{"t":{"$date":"2025-12-29T05:10:00.000+00:00"},"s":"I","c":"CONTROL","id":20722,"msg":"MongoDB starting"}` + "\n"), model.ArtifactMongoDBLog, true},
		{"var/log/mongodb/mongod.log", []byte("not a mongodb json log\n"), "", false},
		{"var/log/mongodb/mongod.log.1.gz", []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00}, "", false},

		// POSIX shell and DB CLI history variants (dotted & dotless, with content confirmation).
		{"root/.ash_history", []byte("id\nwhoami\n"), model.ArtifactBashHistory, true},
		{"root/.zsh_history", []byte(": 1735450800:0;id\n"), model.ArtifactBashHistory, true},
		{"root/.sh_history", []byte("uname -a\n"), model.ArtifactBashHistory, true},
		{"var/lib/postgresql/.psql_history", []byte("SELECT version();\n"), model.ArtifactBashHistory, true},
		{"root/.mysql_history", []byte("SHOW DATABASES;\n"), model.ArtifactBashHistory, true},
		{"Ubuntu/bash_history", []byte("ls -la\nwhoami\n"), model.ArtifactBashHistory, true},
		{"home/ops/zsh_history", []byte(": 1735450800:0;uname -a\n"), model.ArtifactBashHistory, true},
		{"Ubuntu/bash_history", []byte(`{"FlowId":"F.1","Command":"ls"}`), "", false},
		{"Ubuntu/bash_history", []byte("\x7fELF\x02\x01\x01\x00"), "", false},

		// Exim4 mail logs vs compressed / non-Exim files.
		{"var/log/exim4/mainlog", []byte("2019-06-15 10:22:01 1hc3ab-000123-45 <= <> H=client.example [203.0.113.45] P=esmtp S=612\n"), model.ArtifactEximLog, true},
		{"var/log/exim4/rejectlog.1", []byte("2019-06-15 10:22:02 H=(probe) [198.51.100.9] F=<a@example.com> rejected RCPT <b@localhost>: Unrouteable\n"), model.ArtifactEximLog, true},
		{"var/log/exim4/mainlog", []byte("plain notes, not exim\n"), "", false},
		{"var/log/exim4/mainlog.1.gz", []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00}, "", false},

		// Velociraptor NDJSON results vs generic JSON / 0-byte JSON.
		{"results/All Linux.Sys.Pslist.json", []byte(`{"ClientId":"C.1","FlowId":"F.1","Fqdn":"web01","Pid":12,"CommandLine":"/bin/sh"}` + "\n"), model.ArtifactVelociraptor, true},
		{"results/All Linux.Network.Netstat.json", []byte(`{"ClientId":"C.1","Fqdn":"web01","LocalAddr":"10.0.0.1:22","RemoteAddr":"198.51.100.2:50000"}` + "\n"), model.ArtifactVelociraptor, true},
		{"results/All Linux.Sys.Empty.json", nil, "", false},
		{"results/random.json", []byte(`{"hello":"world"}` + "\n"), "", false},

		// Linux makedumpfile flattened / standard kdump files.
		{"crash/linux.kdump", append([]byte("makedumpfile\x00\x00\x00\x00"), make([]byte, 32)...), model.ArtifactLinuxKdump, true},
		{"crash/vmcore", append([]byte("KDUMP   "), make([]byte, 32)...), model.ArtifactLinuxKdump, true},
		{"crash/fake.kdump", []byte("not a kdump file\n"), "", false},

		// PostgreSQL server logs vs compressed / non-PostgreSQL files.
		{"var/log/postgresql/postgresql-12-main.log", []byte("2024-10-24 06:49:37.710 UTC [69316] postgres@postgres STATEMENT:  SELECT 1;\n"), model.ArtifactPostgreSQLLog, true},
		{"var/log/postgresql/postgresql.log.1", []byte("2024-10-24 06:49:30.001 UTC [1001] LOG:  database system is ready to accept connections\n"), model.ArtifactPostgreSQLLog, true},
		{"var/log/postgresql/postgresql-12-main.log", []byte("not a postgres log\n"), "", false},
		{"var/log/postgresql/postgresql-12-main.log.1.gz", []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00}, "", false},

		// Rotated Grafana v8 log & Tomcat/Atlassian access log.
		{"var/log/grafana/grafana.log.2022-11-22.001", []byte(`t=2022-11-22T04:15:30+0000 lvl=info msg="Request Completed" logger=context method=GET path=/ status=200 remote_addr=198.51.100.5` + "\n"), model.ArtifactGrafanaLog, true},
		{"opt/atlassian/logs/conf_access_log.2024-01-25.log", []byte("[25/Jan/2024:11:41:26 +0000] - http-nio-8090-exec-8 198.51.100.42 POST /template/aui/text-inline.vm HTTP/1.1 200 260ms 6909 - python-requests/2.28.2\n"), model.ArtifactWebAccessLog, true},

		// Linux persistence vs generic .ini / .service / binary files.
		{"etc/crontab", []byte("* * * * * root /bin/true\n"), model.ArtifactLinuxPersistence, true},
		{"etc/cron.d/backup", []byte("0 3 * * * root /usr/local/bin/backup.sh\n"), model.ArtifactLinuxPersistence, true},
		{"var/spool/cron/crontabs/www-data", []byte("*/5 * * * * /usr/bin/php /var/www/cron.php\n"), model.ArtifactLinuxPersistence, true},
		{"etc/systemd/system/app.service", []byte("[Unit]\nDescription=App\n[Service]\nExecStart=/usr/bin/app\n"), model.ArtifactLinuxPersistence, true},
		{"etc/systemd/system/app.timer", []byte("[Unit]\nDescription=Timer\n[Timer]\nOnCalendar=daily\n"), model.ArtifactLinuxPersistence, true},
		{"root/.ssh/authorized_keys", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey ops@host\n"), model.ArtifactLinuxPersistence, true},
		{"etc/rc.local", []byte("#!/bin/sh -e\n/tmp/dropper &\nexit 0\n"), model.ArtifactLinuxPersistence, true},
		{"etc/rc.d/rc.local", []byte("#!/bin/sh\ntouch /var/lock/subsys/local\n"), model.ArtifactLinuxPersistence, true},
		{"tmp/rc.local", []byte("#!/bin/sh\necho hi\n"), "", false},
		{"etc/app/config.ini", []byte("[Unit]\nDescription=NotSystemd\n"), "", false},
		{"opt/app/helper.service", []byte("[Unit]\nDescription=OutsideSystemdDir\n"), "", false},
		{"etc/cron.d/binary_drop", []byte{0x7f, 'E', 'L', 'F', 0x00, 0x01, 0x02}, "", false},
	}

	for _, tc := range cases {
		at, sup := classify(t, tc.rel, tc.body)
		if at != tc.wantType || sup != tc.wantSup {
			t.Errorf("%s: got artifact=%q supported=%v, want artifact=%q supported=%v",
				tc.rel, at, sup, tc.wantType, tc.wantSup)
		}
	}
}
