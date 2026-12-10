package linuxlive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetect(t *testing.T) {
	p := New()
	wantTrue := []string{
		"uac.log",
		"uac-host-linux/uac.log",
		"live_response/process/ps_aux.txt",
		"live_response/process/ps_auxwww.txt",
		"process/ps_ef.txt",
		"triage/ps.txt",
		"ps_aux.txt",
		"ps_ef.txt",
		"live_response/network/ss_tulnp.txt",
		"live_response/network/ss_-anp.txt",
		"network/ss.txt",
		"network/netstat.txt",
		"netstat_antup.txt",
		"ss_anp.txt",
		"live_response/system/lsmod.txt",
		"lsmod.txt",
		"live_response/storage/mount.txt",
		"mount.txt",
	}
	for _, path := range wantTrue {
		if !p.Detect(path) {
			t.Errorf("Detect(%q) = false, want true", path)
		}
	}

	wantFalse := []string{
		"readme.txt",
		"notes.txt",
		"var/log/messages",
		"random/ps.txt",
		"random/ss.txt",
		"random/netstat.txt",
		"ps_aux.txt.gz",
		"uac.log.zip",
	}
	for _, path := range wantFalse {
		if p.Detect(path) {
			t.Errorf("Detect(%q) = true, want false", path)
		}
	}
}

func TestConfirmContent(t *testing.T) {
	p := New()

	valid := map[string]string{
		"uac_log": "2026-04-01 10:00:00 UTC [INFO] UAC (Unix-like Artifacts Collector) 2.9.0\n",
		"ps_aux":  "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1 169348 13000 ?        Ss   Apr01   0:04 /sbin/init\n",
		"ps_ef":   "UID        PID  PPID  C STIME TTY          TIME CMD\nroot         1     0  0 10:00 ?        00:00:02 /sbin/init\n",
		"ss":      "Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process\ntcp    LISTEN  0       128     0.0.0.0:22           0.0.0.0:*          users:((\"sshd\",pid=912,fd=3))\n",
		"netstat": "Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n",
		"lsmod":   "Module                  Size  Used by\noverlay               151552  2\n",
		"mount":   "/dev/sda1 on / type ext4 (rw,relatime,errors=remount-ro)\n",
	}
	for name, hdr := range valid {
		if !p.ConfirmContent([]byte(hdr)) {
			t.Errorf("ConfirmContent(%s) = false, want true", name)
		}
	}

	invalid := map[string]string{
		"empty":        "",
		"plain_txt":    "Just a plain notes file saved as ps_aux.txt\nNothing to see here.\n",
		"generic_info": "2026-04-01 10:00:00 UTC [INFO] Application server started successfully\n",
		"json":         `{"hostname":"web-01","processes":[]}`,
		"xml":          `<uac><host>web-01</host></uac>`,
		"binary_nul":   "USER PID %CPU COMMAND\x00binary",
	}
	for name, hdr := range invalid {
		if p.ConfirmContent([]byte(hdr)) {
			t.Errorf("ConfirmContent(%s) = true, want false", name)
		}
	}
}

func TestParseUACLog(t *testing.T) {
	content := strings.Join([]string{
		"2026-04-01 10:00:00 UTC [INFO] UAC (Unix-like Artifacts Collector) 2.9.0",
		"2026-04-01 10:00:00 UTC [INFO] Command line: ./uac -p ir_triage --sftp-password=SecretUploadPass /tmp/out",
		"2026-04-01 10:00:00 UTC [INFO] Hostname: app-srv-01.example.com",
		"2026-04-01 10:00:00 UTC [INFO] Operating system: linux",
		"2026-04-01 10:00:00 UTC [INFO] System architecture: x86_64",
		"2026-04-01 10:00:00 UTC [INFO] Kernel version: 5.15.0-101-generic",
		"2026-04-01 10:00:01 UTC [INFO] Acquisition start date: 2026-04-01 10:00:01 UTC",
		"2026-04-01 10:02:15 UTC [INFO] Acquisition end date: 2026-04-01 10:02:15 UTC",
	}, "\n") + "\n"

	dir := t.TempDir()
	fp := writeTempFile(t, dir, "uac.log", content)

	res, err := New().ParseWithContext(fp, parsers.ParseContext{EvidencePath: "uac.log"})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventLinuxLiveMetadata || ev.ArtifactType != model.ArtifactLinuxLiveResponse || ev.Parser != "linuxlive@1" {
		t.Errorf("unexpected header fields: %+v", ev)
	}
	if ev.Host != "app-srv-01.example.com" || ev.Extra["collector"] != "uac" ||
		ev.Extra["uac_version"] != "2.9.0" || ev.Extra["os_info"] != "linux" ||
		ev.Extra["kernel"] != "5.15.0-101-generic" || ev.Extra["evidence_kind"] != "live_response" {
		t.Errorf("unexpected extra: %+v", ev.Extra)
	}
	wantTS := time.Date(2026, 4, 1, 10, 0, 1, 0, time.UTC)
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if strings.Contains(ev.CommandLine, "SecretUploadPass") || strings.Contains(res.Raw[0].Raw, "SecretUploadPass") {
		t.Errorf("uac.log leaked password in cmdline or raw")
	}
}

func TestParsePSAndRedaction(t *testing.T) {
	psAux := strings.Join([]string{
		"USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND",
		"root         1  0.0  0.1 169348 13000 ?        Ss   Apr01   0:04 /sbin/init",
		"www-data  4120  2.5  0.8  42100  8192 ?        S    10:15   0:01 /usr/bin/sshpass -p HiddenSshPass99 ssh root@192.0.2.55",
		"app       4121  0.1  0.2  15000  2048 pts/0    S+   10:16   0:00 mysql -u admin -pDbSecretPass123 appdb",
	}, "\n") + "\n"

	dir := t.TempDir()
	fp := writeTempFile(t, dir, "live_response/process/ps_aux.txt", psAux)

	res, err := New().ParseWithContext(fp, parsers.ParseContext{EvidencePath: "live_response/process/ps_aux.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(ps_aux) failed: %v", err)
	}
	if len(res.Events) != 3 || res.Coverage.Undated != 3 {
		t.Fatalf("got %d events (undated=%d), want 3", len(res.Events), res.Coverage.Undated)
	}
	ev1 := res.Events[1]
	if ev1.EventType != model.EventProcessCreate || ev1.User != "www-data" || ev1.PID != 4120 || ev1.ProcessName != "sshpass" {
		t.Errorf("ev1 unexpected: %+v", ev1)
	}
	if ev1.Extra["evidence_kind"] != "live_response" || ev1.Extra["os"] != "linux" || ev1.Extra["live_source"] != "ps" {
		t.Errorf("ev1 unexpected extra: %+v", ev1.Extra)
	}
	if !ev1.Timestamp.IsZero() {
		t.Errorf("expected zero timestamp on ps snapshot, got %v", ev1.Timestamp)
	}
	if strings.Contains(ev1.CommandLine, "HiddenSshPass99") || strings.Contains(res.Raw[1].Raw, "HiddenSshPass99") {
		t.Errorf("ps_aux leaked sshpass password: cmd=%q raw=%q", ev1.CommandLine, res.Raw[1].Raw)
	}
	ev2 := res.Events[2]
	if strings.Contains(ev2.CommandLine, "DbSecretPass123") || strings.Contains(res.Raw[2].Raw, "DbSecretPass123") {
		t.Errorf("ps_aux leaked mysql password: cmd=%q raw=%q", ev2.CommandLine, res.Raw[2].Raw)
	}

	// Also test ps -ef (with PPID).
	psEF := strings.Join([]string{
		"UID        PID  PPID  C STIME TTY          TIME CMD",
		"root      2000     1  0 10:00 ?        00:00:00 /usr/sbin/sshd -D",
		"ops       2105  2000  0 10:05 pts/0    00:00:00 -bash",
	}, "\n") + "\n"
	fpEF := writeTempFile(t, dir, "live_response/process/ps_ef.txt", psEF)
	resEF, err := New().ParseWithContext(fpEF, parsers.ParseContext{EvidencePath: "live_response/process/ps_ef.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(ps_ef) failed: %v", err)
	}
	if len(resEF.Events) != 2 {
		t.Fatalf("got %d ps_ef events, want 2", len(resEF.Events))
	}
	if resEF.Events[1].PID != 2105 || resEF.Events[1].PPID != 2000 || resEF.Events[1].ProcessName != "bash" {
		t.Errorf("ps_ef ev[1] = pid:%d ppid:%d proc:%q, want 2105/2000/bash",
			resEF.Events[1].PID, resEF.Events[1].PPID, resEF.Events[1].ProcessName)
	}
}

func TestParseSSAndNetstat(t *testing.T) {
	dir := t.TempDir()

	ssData := strings.Join([]string{
		"Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process",
		`tcp    LISTEN  0       128     0.0.0.0:22           0.0.0.0:*          users:(("sshd",pid=912,fd=3))`,
		`tcp    ESTAB   0       0       192.0.2.10:44322     198.51.100.44:4444 users:(("python3",pid=4120,fd=3))`,
		`u_str  LISTEN  0       128     /run/systemd/private 12345              * 0`,
	}, "\n") + "\n"
	fpSS := writeTempFile(t, dir, "live_response/network/ss_anp.txt", ssData)
	resSS, err := New().ParseWithContext(fpSS, parsers.ParseContext{EvidencePath: "live_response/network/ss_anp.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(ss) failed: %v", err)
	}
	if len(resSS.Events) != 2 || resSS.Coverage.Unmapped != 1 {
		t.Fatalf("ss got %d events (unmapped=%d), want 2 events / 1 unmapped", len(resSS.Events), resSS.Coverage.Unmapped)
	}
	if resSS.Events[0].EventType != model.EventNetworkListener || resSS.Events[0].NetworkSource != "0.0.0.0:22" ||
		resSS.Events[0].NetworkDest != "" || resSS.Events[0].NetworkDestPort != 0 ||
		resSS.Events[0].PID != 912 || resSS.Events[0].ProcessName != "sshd" ||
		resSS.Events[0].Extra["live_source"] != "ss" || resSS.Events[0].Extra["protocol"] != "tcp" ||
		resSS.Events[0].Extra["state"] != "LISTEN" || resSS.Events[0].Extra["socket_state"] != "LISTEN" {
		t.Errorf("ss listener unexpected: %+v", resSS.Events[0])
	}
	if resSS.Events[1].EventType != model.EventNetworkConnection || resSS.Events[1].NetworkSource != "192.0.2.10:44322" ||
		resSS.Events[1].NetworkDest != "198.51.100.44" || resSS.Events[1].NetworkDestPort != 4444 ||
		resSS.Events[1].PID != 4120 || resSS.Events[1].ProcessName != "python3" ||
		resSS.Events[1].Extra["socket_state"] != "ESTAB" {
		t.Errorf("ss established unexpected: %+v", resSS.Events[1])
	}

	// Test ss -tanp (no Netid column) with IPv4, bracketed IPv6, and IPv4-mapped IPv6 endpoints.
	ssTanpData := strings.Join([]string{
		"State   Recv-Q  Send-Q  Local Address:Port      Peer Address:Port               Process",
		`ESTAB   0       0       10.0.0.5:50120          198.51.100.42:1200              users:(("beacon",pid=2244,fd=4))`,
		`ESTAB   0       0       [2001:db8::10]:48210    [2001:db8::99]:8443             users:(("curl",pid=2245,fd=5))`,
		`ESTAB   0       0       [::ffff:10.0.0.5]:49900 [::ffff:198.51.100.42]:1200     users:(("agent",pid=2246,fd=6))`,
		`LISTEN  0       128     [::]:443                [::]:*                          users:(("nginx",pid=1001,fd=7))`,
	}, "\n") + "\n"
	fpTanp := writeTempFile(t, dir, "live_response/network/ss_-tanp.txt", ssTanpData)
	resTanp, err := New().ParseWithContext(fpTanp, parsers.ParseContext{EvidencePath: "live_response/network/ss_-tanp.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(ss_-tanp) failed: %v", err)
	}
	if len(resTanp.Events) != 4 {
		t.Fatalf("ss_-tanp got %d events, want 4", len(resTanp.Events))
	}
	if resTanp.Events[0].NetworkDest != "198.51.100.42" || resTanp.Events[0].NetworkDestPort != 1200 ||
		resTanp.Events[0].ProcessName != "beacon" || resTanp.Events[0].PID != 2244 ||
		resTanp.Events[0].Extra["socket_state"] != "ESTAB" {
		t.Errorf("ss_-tanp IPv4 unexpected: %+v", resTanp.Events[0])
	}
	if resTanp.Events[1].NetworkDest != "2001:db8::99" || resTanp.Events[1].NetworkDestPort != 8443 ||
		resTanp.Events[1].ProcessName != "curl" || resTanp.Events[1].PID != 2245 ||
		resTanp.Events[1].Extra["socket_state"] != "ESTAB" {
		t.Errorf("ss_-tanp IPv6 unexpected: %+v", resTanp.Events[1])
	}
	if resTanp.Events[2].NetworkDest != "198.51.100.42" || resTanp.Events[2].NetworkDestPort != 1200 ||
		resTanp.Events[2].ProcessName != "agent" || resTanp.Events[2].PID != 2246 ||
		resTanp.Events[2].Extra["socket_state"] != "ESTAB" {
		t.Errorf("ss_-tanp IPv4-mapped IPv6 unexpected: %+v", resTanp.Events[2])
	}
	if resTanp.Events[3].EventType != model.EventNetworkListener || resTanp.Events[3].NetworkDest != "" ||
		resTanp.Events[3].NetworkDestPort != 0 || resTanp.Events[3].Extra["socket_state"] != "LISTEN" ||
		resTanp.Events[3].Extra["local_port"] != "443" {
		t.Errorf("ss_-tanp IPv6 listener unexpected: %+v", resTanp.Events[3])
	}

	netstatData := strings.Join([]string{
		"Active Internet connections (servers and established)",
		"Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
		"tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1044/nginx",
		"tcp        0      0 192.0.2.10:51234        203.0.113.99:443        ESTABLISHED 4125/curl",
		"tcp6       0      0 2001:db8::10:51235      2001:db8::42:8443       ESTABLISHED 4126/python3",
		"udp        0      0 0.0.0.0:5353            0.0.0.0:*                           612/avahi-daemon",
		"Active UNIX domain sockets (servers and established)",
		"unix  2      [ ACC ]     STREAM     LISTENING     12345    1/init              /run/systemd/private",
	}, "\n") + "\n"
	fpNS := writeTempFile(t, dir, "live_response/network/netstat_antup.txt", netstatData)
	resNS, err := New().ParseWithContext(fpNS, parsers.ParseContext{EvidencePath: "live_response/network/netstat_antup.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(netstat) failed: %v", err)
	}
	if len(resNS.Events) != 4 {
		t.Fatalf("netstat got %d events, want 4", len(resNS.Events))
	}
	if resNS.Events[0].EventType != model.EventNetworkListener || resNS.Events[0].Extra["live_source"] != "netstat" ||
		resNS.Events[0].Extra["socket_state"] != "LISTEN" {
		t.Errorf("netstat ev[0] unexpected: %+v", resNS.Events[0])
	}
	if resNS.Events[1].EventType != model.EventNetworkConnection || resNS.Events[1].NetworkDest != "203.0.113.99" ||
		resNS.Events[1].NetworkDestPort != 443 || resNS.Events[1].PID != 4125 || resNS.Events[1].ProcessName != "curl" ||
		resNS.Events[1].Extra["socket_state"] != "ESTABLISHED" {
		t.Errorf("netstat ev[1] unexpected: %+v", resNS.Events[1])
	}
	if resNS.Events[2].EventType != model.EventNetworkConnection || resNS.Events[2].NetworkDest != "2001:db8::42" ||
		resNS.Events[2].NetworkDestPort != 8443 || resNS.Events[2].PID != 4126 || resNS.Events[2].ProcessName != "python3" ||
		resNS.Events[2].Extra["socket_state"] != "ESTABLISHED" {
		t.Errorf("netstat ev[2] IPv6 unexpected: %+v", resNS.Events[2])
	}
	if resNS.Events[3].EventType != model.EventNetworkListener || resNS.Events[3].Extra["protocol"] != "udp" ||
		resNS.Events[3].PID != 612 || resNS.Events[3].Extra["socket_state"] != "UNCONN" {
		t.Errorf("netstat ev[3] unexpected: %+v", resNS.Events[3])
	}
}

func TestParseLsmodAndAnomalousMount(t *testing.T) {
	dir := t.TempDir()

	lsmodData := strings.Join([]string{
		"Module                  Size  Used by",
		"overlay               151552  2",
		"synthetic_rk           16384  0",
		"nf_nat                 49152  3 nft_chain_nat,xt_MASQUERADE,xt_nat",
	}, "\n") + "\n"
	fpMod := writeTempFile(t, dir, "live_response/system/lsmod.txt", lsmodData)
	resMod, err := New().ParseWithContext(fpMod, parsers.ParseContext{EvidencePath: "live_response/system/lsmod.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(lsmod) failed: %v", err)
	}
	if len(resMod.Events) != 3 {
		t.Fatalf("lsmod got %d events, want 3", len(resMod.Events))
	}
	if resMod.Events[1].EventType != model.EventLinuxLiveMetadata ||
		resMod.Events[1].Extra["live_kind"] != "kernel_module" ||
		resMod.Events[1].Extra["module_name"] != "synthetic_rk" ||
		resMod.Events[1].Extra["size"] != "16384" ||
		resMod.Events[1].Extra["used_by"] != "0" {
		t.Errorf("lsmod ev[1] unexpected: %+v", resMod.Events[1])
	}

	mountData := strings.Join([]string{
		"/dev/sda1 on / type ext4 (rw,relatime,errors=remount-ro)",
		"proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)",
		"sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)",
		"tmpfs on /proc/4120 type tmpfs (rw,relatime)",
		"/var/run/docker.sock on /hostroot/var/run/docker.sock type none (rw,bind,password=MountPass77)",
	}, "\n") + "\n"
	fpMnt := writeTempFile(t, dir, "live_response/storage/mount.txt", mountData)
	resMnt, err := New().ParseWithContext(fpMnt, parsers.ParseContext{EvidencePath: "live_response/storage/mount.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext(mount) failed: %v", err)
	}
	// Stock mounts (/, /proc, /sys) must be skipped; only the 2 anomalous mounts emitted.
	if len(resMnt.Events) != 2 {
		t.Fatalf("mount got %d events, want 2 anomalous mounts", len(resMnt.Events))
	}
	if resMnt.Coverage.RecordsRead != 5 || resMnt.Coverage.Mapped != 2 || resMnt.Coverage.Unmapped != 3 || resMnt.Coverage.Undated != 2 {
		t.Errorf("mount coverage unexpected: %+v", resMnt.Coverage)
	}
	evProc := resMnt.Events[0]
	if evProc.EventType != model.EventMemoryLinuxMount || evProc.Extra["mount_anomaly"] != "proc_pid_bind_mount" ||
		evProc.Extra["mount_point"] != "/proc/4120" || evProc.Extra["evidence_kind"] != "live_response" {
		t.Errorf("mount ev[0] unexpected: %+v", evProc)
	}
	evEsc := resMnt.Events[1]
	if evEsc.EventType != model.EventMemoryLinuxMount || evEsc.Extra["mount_anomaly"] != "container_escape_mount" {
		t.Errorf("mount ev[1] unexpected: %+v", evEsc)
	}
	if strings.Contains(evEsc.Extra["mount_options"], "MountPass77") || strings.Contains(resMnt.Raw[1].Raw, "MountPass77") {
		t.Errorf("mount leaked password in options or raw")
	}
}
