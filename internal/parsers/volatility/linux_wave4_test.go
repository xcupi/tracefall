package volatility

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

func writeAnalysisJSON(t *testing.T, a memory.Analysis) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, analysisFileName)
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal analysis: %v", err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatalf("write analysis: %v", err)
	}
	return p
}

func TestParseLinuxWave4AllMappersAndNoiseFilters(t *testing.T) {
	a := memory.Analysis{
		Schema:      memory.AnalysisSchema,
		Volatility:  "2.28.2",
		Isolation:   "bubblewrap",
		ImageName:   "synthetic-linux-wave4.mem",
		ImageSize:   4 * 1024 * 1024,
		CollectedAt: time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC),
		Info: map[string]string{
			"OS":          "linux",
			"LinuxBanner": "Linux version 6.8.0-synthetic #1 SMP",
			"BootTime":    "2026-03-15T09:00:00+00:00",
		},
		Plugins: []memory.PluginResult{
			{
				Logical: "linux_pslist",
				Plugin:  "linux.pslist.PsList",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"PID": float64(1), "PPID": float64(0), "COMM": "systemd", "UID": float64(0), "CREATION TIME": "2026-03-15T09:00:05+00:00"},
					{"PID": float64(4100), "PPID": float64(1), "COMM": "worker_sim", "UID": float64(1000), "CREATION TIME": "2026-03-15T09:30:00+00:00"},
					{"PID": float64(4200), "PPID": float64(1), "COMM": "tracer_sim", "UID": float64(0), "CREATION TIME": "2026-03-15T09:31:00+00:00"},
				},
			},
			{
				Logical: "linux_ebpf",
				Plugin:  "linux.ebpf.EBPF",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"ID": float64(77), "Name": "xdp_stealth_flt", "Tag": "aabbccddeeff0011", "Type": "BPF_PROG_TYPE_XDP", "Attach Type": "BPF_XDP"},
					{"Prog ID": float64(78), "Name": "kp_hide_proc", "Tag": "1122334455667788", "Type": "BPF_PROG_TYPE_KPROBE", "Attach Type": "kprobe"},
				},
			},
			{
				Logical: "linux_netfilter",
				Plugin:  "linux.netfilter.Netfilter",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					// Benign standard modules — MUST be filtered out.
					{"NetNS": float64(4026531992), "Proto": "IPV4", "Priority": float64(-200), "Hook": "PRE_ROUTING", "Handler": float64(0xffffffffc0010000), "Module": "nf_conntrack", "Hooked": "False"},
					{"NetNS": float64(4026531992), "Proto": "IPV4", "Priority": float64(0), "Hook": "LOCAL_IN", "Handler": float64(0xffffffffc0010100), "Module": "ip_tables", "Hooked": "False"},
					{"NetNS": float64(4026531992), "Proto": "IPV6", "Priority": float64(0), "Hook": "FORWARD", "Handler": float64(0xffffffffc0010200), "Module": "ip6_tables", "Hooked": "False"},
					{"NetNS": float64(4026531992), "Proto": "IPV4", "Priority": float64(10), "Hook": "POST_ROUTING", "Handler": float64(0xffffffffc0010300), "Module": "xt_nat", "Hooked": "False"},
					{"NetNS": float64(4026531992), "Proto": "BRIDGE", "Priority": float64(0), "Hook": "PRE_ROUTING", "Handler": float64(0xffffffffc0010400), "Module": "br_netfilter", "Hooked": "False"},
					{"NetNS": float64(4026531992), "Proto": "IPV4", "Priority": float64(0), "Hook": "LOCAL_OUT", "Handler": float64(0xffffffff81010000), "Module": "vmlinux", "Hooked": "False"},
					// Anomalous — MUST be emitted.
					{"NetNS": float64(4026531992), "Proto": "IPV4", "Priority": float64(-300), "Hook": "PRE_ROUTING", "Handler": float64(0xffffffffc0990000), "Module": "ghost_nf", "Hooked": "False"},
					{"NetNS": float64(4026531992), "Proto": "IPV4", "Priority": float64(-250), "Hook": "LOCAL_IN", "Handler": float64(0xffffffffc0990500), "Module": "UNKNOWN", "Hooked": "False"},
					{"NetNS": float64(4026531992), "Proto": "IPV4", "Priority": float64(-100), "Hook": "LOCAL_IN", "Handler": float64(0xffffffffc0990800), "Module": "nf_tables", "Hooked": "True"},
				},
			},
			{
				Logical: "linux_malfind",
				Plugin:  "linux.malware.malfind.Malfind",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{
						"PID":        float64(4100),
						"Process":    "worker_sim",
						"Start VPN":  float64(0x7f1000000000),
						"End VPN":    float64(0x7f1000004000),
						"Protection": "rwxp",
						"Hexdump":    "7f 45 4c 46 02 01 01 00",
						"Disasm":     "xor rax, rax; syscall",
					},
				},
			},
			{
				Logical: "linux_maps",
				Plugin:  "linux.proc.Maps",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					// Benign mappings — filtered out.
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x555555554000), "End": float64(0x555555558000), "Flags": "r-xp", "File Path": "/usr/bin/python3.12"},
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f0000001000), "End": float64(0x7f0000005000), "Flags": "rw-p", "File Path": "/var/log/app.log (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f0000006000), "End": float64(0x7f000000a000), "Flags": "rw-s", "File Path": "/dev/zero (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f000000b000), "End": float64(0x7f000000f000), "Flags": "rw-p", "File Path": "/tmp/cache.sqlite (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f0000010000), "End": float64(0x7f0000014000), "Flags": "rw-p", "File Path": "/tmp/notes.txt"},
					// Anomalous — emitted.
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f2000000000), "End": float64(0x7f2000010000), "Flags": "r-xp", "File Path": "/memfd:stage2 (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f2000020000), "End": float64(0x7f2000030000), "Flags": "r-xp", "File Path": "/usr/local/bin/ghostbin (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f2000040000), "End": float64(0x7f2000050000), "Flags": "r-xp", "File Path": "/dev/shm/libinject.so"},
				},
			},
			{
				Logical: "linux_lsof",
				Plugin:  "linux.lsof.Lsof",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					// Benign — filtered out.
					{"PID": float64(4100), "Process": "worker_sim", "FD": float64(3), "Path": "/var/log/syslog (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "FD": float64(4), "Path": "/tmp/.X11-unix/X0 (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "FD": float64(5), "Path": "anon_inode:[eventpoll] (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "FD": float64(6), "Path": "/var/lib/app/state.db (deleted)"},
					{"PID": float64(4100), "Process": "worker_sim", "FD": float64(7), "Path": "/etc/passwd"},
					// Anomalous — emitted.
					{"PID": float64(4100), "Process": "worker_sim", "FD": float64(8), "Path": "/tmp/dropper_bin (deleted)"},
				},
			},
			{
				Logical: "linux_elfs",
				Plugin:  "linux.elfs.Elfs",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					// Benign — filtered out.
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x400000), "End": float64(0x410000), "File Path": "/usr/lib/x86_64-linux-gnu/libc.so.6"},
					// Anomalous — emitted.
					{"PID": float64(4100), "Process": "worker_sim", "Start": float64(0x7f3000000000), "End": float64(0x7f3000008000), "File Path": "/var/tmp/payload_elf"},
				},
			},
			{
				Logical: "linux_capabilities",
				Plugin:  "linux.capabilities.Capabilities",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					// Standard root daemon — filtered out.
					{"PID": float64(1), "Process": "systemd", "UID": float64(0), "Effective": "cap_sys_admin,cap_sys_module,cap_dac_override", "Permitted": "cap_sys_admin,cap_sys_module"},
					{"PID": float64(900), "Process": "dockerd", "UID": float64(0), "Effective": "full", "Permitted": "full"},
					// Non-dangerous cap — filtered out.
					{"PID": float64(2100), "Process": "webserver_sim", "UID": float64(33), "Effective": "cap_net_bind_service", "Permitted": "cap_net_bind_service"},
					// Non-standard process with dangerous cap (root) — emitted.
					{"PID": float64(4200), "Process": "tracer_sim", "UID": float64(0), "Effective": "cap_bpf,cap_sys_ptrace", "Permitted": "cap_bpf,cap_sys_ptrace"},
					// Non-root process with dangerous cap (even standard daemon name) — emitted.
					{"PID": float64(4300), "Process": "cron", "UID": float64(1000), "Effective": "cap_sys_admin", "Permitted": "cap_sys_admin"},
				},
			},
			{
				Logical: "linux_ptrace",
				Plugin:  "linux.ptrace.Ptrace",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"Tracer PID": float64(4200), "Tracer Comm": "tracer_sim", "Tracee PID": float64(4100), "Tracee Comm": "worker_sim"},
				},
			},
			{
				Logical: "linux_mountinfo",
				Plugin:  "linux.mountinfo.MountInfo",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					// Benign mounts — filtered out.
					{"MOUNT ID": float64(1), "MOUNT POINT": "/", "ROOT": "/", "FS TYPE": "ext4", "MOUNT SRC": "/dev/sda1", "MOUNT OPTIONS": "rw,relatime"},
					{"MOUNT ID": float64(2), "MOUNT POINT": "/proc", "ROOT": "/", "FS TYPE": "proc", "MOUNT SRC": "proc", "MOUNT OPTIONS": "rw,nosuid"},
					{"MOUNT ID": float64(3), "MOUNT POINT": "/sys/fs/cgroup", "ROOT": "/", "FS TYPE": "cgroup2", "MOUNT SRC": "cgroup2", "MOUNT OPTIONS": "rw"},
					// Anomalous: /proc/<pid> bind mount hiding a process.
					{"MOUNT ID": float64(90), "MOUNT POINT": "/proc/4100", "ROOT": "/empty", "FS TYPE": "tmpfs", "MOUNT SRC": "tmpfs", "MOUNT OPTIONS": "rw,password=SuperSecretMountPass123"},
					// Anomalous: container escape mount.
					{"MOUNT ID": float64(91), "MOUNT POINT": "/mnt/host/etc", "ROOT": "/etc", "FS TYPE": "ext4", "MOUNT SRC": "/dev/sda1", "MOUNT OPTIONS": "rw"},
					{"MOUNT ID": float64(92), "MOUNT POINT": "/var/run/docker.sock", "ROOT": "/run/docker.sock", "FS TYPE": "tmpfs", "MOUNT SRC": "tmpfs", "MOUNT OPTIONS": "rw"},
				},
			},
			{
				Logical: "linux_check_idt",
				Plugin:  "linux.malware.check_idt.Check_idt",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					// Benign core kernel vectors — filtered out.
					{"Index": float64(0), "Address": float64(0xffffffff81001000), "Module": "kernel", "Symbol": "asm_exc_divide_error"},
					{"Index": float64(14), "Address": float64(0xffffffff81002000), "Module": "vmlinux", "Symbol": "asm_exc_page_fault"},
					// Anomalous — emitted.
					{"Index": float64(128), "Address": float64(0xffffffffc0aa0000), "Module": "ghost_rk", "Symbol": "rk_syscall_gate"},
					{"Index": float64(129), "Address": float64(0xffffffffc0aa1000), "Module": "UNKNOWN", "Symbol": "UNKNOWN"},
					{"Index": float64(130), "Address": float64(0xffffffff81003000), "Module": "kernel", "Symbol": "HOOKED_handler"},
				},
			},
		},
	}

	res, err := New().Parse(writeAnalysisJSON(t, a))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	byType := map[string][]model.Event{}
	for _, ev := range res.Events {
		byType[ev.EventType] = append(byType[ev.EventType], ev)
		if ev.Extra["memory_os"] != "linux" {
			t.Errorf("event %s missing memory_os=linux, got %q", ev.EventType, ev.Extra["memory_os"])
		}
	}

	if got := len(byType[model.EventMemoryLinuxEBPF]); got != 2 {
		t.Errorf("linux_ebpf: want 2 events, got %d", got)
	}
	if got := len(byType[model.EventMemoryLinuxNetfilterHook]); got != 3 {
		t.Errorf("linux_netfilter: want 3 anomalous events, got %d", got)
	}
	if got := len(byType[model.EventMemoryLinuxMalfind]); got != 1 {
		t.Errorf("linux_malfind: want 1 event, got %d", got)
	}
	if got := len(byType[model.EventMemoryLinuxProcMap]); got != 5 {
		t.Errorf("linux_maps/lsof/elfs: want 5 anomalous proc_map events (3 maps + 1 lsof + 1 elfs), got %d", got)
	} else {
		anoms := map[string]int{}
		for _, ev := range byType[model.EventMemoryLinuxProcMap] {
			anoms[ev.Extra["anomaly"]]++
		}
		if anoms["memfd_fileless"] != 1 || anoms["deleted_executable"] != 2 || anoms["temp_shared_object"] != 2 {
			t.Errorf("unexpected proc_map anomaly breakdown: %+v", anoms)
		}
	}
	if got := len(byType[model.EventMemoryLinuxCapability]); got != 2 {
		t.Errorf("linux_capabilities: want 2 events (non-standard root + non-root uid), got %d", got)
	} else {
		if byType[model.EventMemoryLinuxCapability][0].Extra["dangerous_caps"] != "cap_bpf,cap_sys_ptrace" {
			t.Errorf("unexpected dangerous_caps: %q", byType[model.EventMemoryLinuxCapability][0].Extra["dangerous_caps"])
		}
	}
	if got := len(byType[model.EventMemoryLinuxPtrace]); got != 1 {
		t.Errorf("linux_ptrace: want 1 event, got %d", got)
	} else {
		ev := byType[model.EventMemoryLinuxPtrace][0]
		if ev.Extra["tracer_pid"] != "4200" || ev.Extra["tracee_pid"] != "4100" {
			t.Errorf("unexpected ptrace extra: %+v", ev.Extra)
		}
	}
	if got := len(byType[model.EventMemoryLinuxMount]); got != 3 {
		t.Errorf("linux_mountinfo: want 3 anomalous mounts, got %d", got)
	} else {
		mountAnoms := map[string]int{}
		for _, ev := range byType[model.EventMemoryLinuxMount] {
			mountAnoms[ev.Extra["mount_anomaly"]]++
			if strings.Contains(ev.Extra["mount_options"], "SuperSecretMountPass123") {
				t.Errorf("secret leaked into Event.Extra mount_options: %q", ev.Extra["mount_options"])
			}
		}
		if mountAnoms["proc_pid_bind_mount"] != 1 || mountAnoms["container_escape_mount"] != 2 {
			t.Errorf("unexpected mount anomalies: %+v", mountAnoms)
		}
	}
	if got := len(byType[model.EventMemoryLinuxIDTHook]); got != 3 {
		t.Errorf("linux_check_idt: want 3 anomalous IDT hooks, got %d", got)
	}

	// Verify mount password never leaked into ANY RawEvidence record.
	for _, raw := range res.Raw {
		if strings.Contains(raw.Raw, "SuperSecretMountPass123") {
			t.Errorf("secret leaked into RawEvidence (%s): %s", raw.SourceReference, raw.Raw)
		}
	}
}

func TestParseLinuxWave4ProcMapCap500(t *testing.T) {
	rows := make([]map[string]any, 0, 620)
	for i := 0; i < 620; i++ {
		rows = append(rows, map[string]any{
			"PID":       float64(5000 + i),
			"Process":   "cap_test",
			"Start":     float64(0x7f0000000000 + i*0x1000),
			"End":       float64(0x7f0000001000 + i*0x1000),
			"Flags":     "r-xp",
			"File Path": fmt.Sprintf("/memfd:stage_%d (deleted)", i),
		})
	}
	a := memory.Analysis{
		Schema:      memory.AnalysisSchema,
		Volatility:  "2.28.2",
		ImageName:   "synthetic-cap.mem",
		CollectedAt: time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC),
		Info: map[string]string{
			"OS":       "linux",
			"BootTime": "2026-03-15T09:00:00+00:00",
		},
		Plugins: []memory.PluginResult{
			{
				Logical: "linux_maps",
				Plugin:  "linux.proc.Maps",
				Status:  memory.StatusOK,
				Rows:    rows,
			},
		},
	}

	res, err := New().Parse(writeAnalysisJSON(t, a))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	got := 0
	for _, ev := range res.Events {
		if ev.EventType == model.EventMemoryLinuxProcMap {
			got++
		}
	}
	if got != maxLinuxProcMapEventsPerPlugin {
		t.Errorf("expected linux_maps cap %d, got %d", maxLinuxProcMapEventsPerPlugin, got)
	}
}
