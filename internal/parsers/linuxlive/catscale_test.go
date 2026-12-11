package linuxlive_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/linuxlive"
)

func TestLinuxLive_CatScalePrefixAndFormats(t *testing.T) {
	p := linuxlive.New()

	cases := []struct {
		path    string
		content string
		want    bool
	}{
		{
			"catscale_out/Process_and_Network/app01-20260215-0830-processes-axwwSo.txt",
			"USER         PID    PPID    VSZ   RSS TTY      STAT STIME     TIME COMMAND\nroot           1       0 171532 12476 ?        Ss   Feb14 00:00:39 /sbin/init\n",
			true,
		},
		{
			"catscale_out/Process_and_Network/app01-20260215-0830-ss-anepo.txt",
			"Netid   State    Recv-Q   Send-Q   Local Address:Port   Peer Address:Port   Process\ntcp     LISTEN   0        128      0.0.0.0:22           0.0.0.0:*           users:((\"sshd\",pid=912,fd=3))\n",
			true,
		},
		{
			"catscale_out/System_Info/app01-20260215-0830-lsmod.txt",
			"Module                  Size  Used by\niptable_filter         16384  0\n",
			true,
		},
		{
			"catscale_out/System_Info/app01-20260215-0830-mount.txt",
			"sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\n",
			true,
		},
		{
			"catscale_out/Logs/app01-20260215-0830-last-wtmp.txt",
			"opsadmin pts/0        Thu Oct 24 06:42:52 2024 - Thu Oct 24 07:02:48 2024  (00:19)     198.51.100.42\n\nwtmp begins Wed Oct  9 17:21:03 2024\n",
			true,
		},
		{
			"catscale_out/Logs/app01-20260215-0830-lastlog.txt",
			"Username         Port     From             Latest\nroot                                       **Never logged in**\nopsadmin         pts/0    198.51.100.42    Thu Oct 24 06:42:52 +0000 2024\n",
			true,
		},
		{
			"catscale_out/Misc/app01-20260215-0830-Setuid-Setguid-tools.txt",
			"/usr/bin/sudo\n/tmp/rootshell\n",
			true,
		},
		{
			"catscale_out/System_Info/app01-20260215-0830-cpuinfo.txt",
			"processor : 0\nvendor_id : GenuineIntel\n",
			false,
		},
	}

	for _, tc := range cases {
		det := p.Detect(tc.path)
		conf := p.ConfirmContent([]byte(tc.content))
		got := det && conf
		if got != tc.want {
			t.Errorf("%s: Detect=%v ConfirmContent=%v, want %v", tc.path, det, conf, tc.want)
		}
	}
}

func TestLinuxLive_ParseLastLastlogAndSUID(t *testing.T) {
	p := linuxlive.New()
	dir := t.TempDir()

	// 1. last-wtmp.txt with CatScale prefix -> EventLogonSuccess with exact UTC time, host, IP.
	lastPath := filepath.Join(dir, "db01-20260215-0830-last-wtmp.txt")
	lastBody := "" +
		"opsadmin pts/0        Thu Oct 24 06:42:52 2024 - Thu Oct 24 07:02:48 2024  (00:19)     198.51.100.42\n" +
		"svcuser  tty1         Wed Oct  9 17:22:32 2024   still logged in                       0.0.0.0\n" +
		"reboot   system boot  Wed Oct  9 17:21:03 2024   still running                         0.0.0.0\n" +
		"\nwtmp begins Wed Oct  9 17:21:03 2024\n"
	if err := os.WriteFile(lastPath, []byte(lastBody), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.ParseWithContext(lastPath, parsers.ParseContext{EvidencePath: "catscale_out/Logs/db01-20260215-0830-last-wtmp.txt"})
	if err != nil {
		t.Fatalf("Parse last-wtmp: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d last events, want 2 (reboot skipped)", len(res.Events))
	}
	ev0 := res.Events[0]
	wantTS := time.Date(2024, 10, 24, 6, 42, 52, 0, time.UTC)
	if ev0.EventType != model.EventLogonSuccess || ev0.Host != "db01" || ev0.User != "opsadmin" ||
		ev0.NetworkSource != "198.51.100.42" || !ev0.Timestamp.Equal(wantTS) ||
		ev0.Extra["session_duration"] != "00:19" {
		t.Errorf("unexpected last event[0]: %+v", ev0)
	}

	// 2. lastlog.txt -> EventLinuxLastLog (Never logged in skipped).
	llPath := filepath.Join(dir, "db01-20260215-0830-lastlog.txt")
	llBody := "" +
		"Username         Port     From             Latest\n" +
		"root                                       **Never logged in**\n" +
		"opsadmin         pts/0    198.51.100.42    Thu Oct 24 06:42:52 +0000 2024\n"
	if err := os.WriteFile(llPath, []byte(llBody), 0o600); err != nil {
		t.Fatal(err)
	}
	llRes, err := p.ParseWithContext(llPath, parsers.ParseContext{EvidencePath: "catscale_out/Logs/db01-20260215-0830-lastlog.txt"})
	if err != nil {
		t.Fatalf("Parse lastlog: %v", err)
	}
	if len(llRes.Events) != 1 {
		t.Fatalf("got %d lastlog events, want 1", len(llRes.Events))
	}
	if llRes.Events[0].EventType != model.EventLinuxLastLog || llRes.Events[0].User != "opsadmin" ||
		llRes.Events[0].NetworkSource != "198.51.100.42" || !llRes.Events[0].Timestamp.Equal(wantTS) {
		t.Errorf("unexpected lastlog event: %+v", llRes.Events[0])
	}

	// 3. Setuid-Setguid-tools.txt -> stock SUID skipped, anomalous/GTFOBin SUID emitted.
	suidPath := filepath.Join(dir, "db01-20260215-0830-Setuid-Setguid-tools.txt")
	suidBody := "/usr/bin/sudo\n/usr/bin/passwd\n/usr/sbin/unix_chkpwd\n/tmp/hidden_suid\n/usr/bin/python3\n"
	if err := os.WriteFile(suidPath, []byte(suidBody), 0o600); err != nil {
		t.Fatal(err)
	}
	suidRes, err := p.ParseWithContext(suidPath, parsers.ParseContext{EvidencePath: "catscale_out/Misc/db01-20260215-0830-Setuid-Setguid-tools.txt"})
	if err != nil {
		t.Fatalf("Parse SUID list: %v", err)
	}
	if len(suidRes.Events) != 2 {
		t.Fatalf("got %d anomalous SUID events, want 2 (/tmp/hidden_suid & /usr/bin/python3)", len(suidRes.Events))
	}
	if suidRes.Events[0].Extra["suid_anomaly"] != "writable_or_unusual_path" ||
		suidRes.Events[1].Extra["suid_anomaly"] != "shell_or_gtfobin_suid" {
		t.Errorf("unexpected SUID anomalies: %+v / %+v", suidRes.Events[0].Extra, suidRes.Events[1].Extra)
	}
}
