package detect

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestLinuxMemoryEBPFRootkitSignal(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	rule := linuxMemoryEBPFRootkitSignal{}

	events := []model.Event{
		// Positive 1 (HIGH base): non-allowlisted KPROBE with normal non-syscall name
		{
			ID: "ebpf1", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{
				"prog_id": "41", "prog_name": "custom_net_tap", "prog_tag": "a1b2c3d4e5f60708",
				"prog_type": "KPROBE", "attach_type": "kprobe",
			},
		},
		// Positive 2 (CRITICAL escalated): empty/hidden prog_name
		{
			ID: "ebpf2", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base.Add(time.Second),
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{
				"prog_id": "42", "prog_name": "", "prog_tag": "deadbeef12345678",
				"prog_type": "TRACEPOINT", "attach_type": "tracepoint",
			},
		},
		// Positive 3 (CRITICAL escalated): syscall/getdents hook
		{
			ID: "ebpf3", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base.Add(2 * time.Second),
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{
				"prog_id": "43", "prog_name": "hide_getdents64", "prog_tag": "0011223344556677",
				"prog_type": "BPF_PROG_TYPE_KPROBE", "attach_type": "sys_enter_getdents64",
			},
		},
		// Positive 4 (CRITICAL escalated): LSM program type
		{
			ID: "ebpf4", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base.Add(3 * time.Second),
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{
				"prog_id": "44", "prog_name": "audit_suppress", "prog_tag": "8899aabbccddeeff",
				"prog_type": "LSM", "attach_type": "lsm/bprm_check_security",
			},
		},
		// Negatives: allowlisted telemetry/CNI agents and non-high-risk prog_type
		{
			ID: "ebpf-neg1", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{"prog_id": "100", "prog_name": "cilium_xdp_entry", "prog_type": "XDP"},
		},
		{
			ID: "ebpf-neg2", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{"prog_id": "101", "prog_name": "falco_sys_enter", "prog_type": "RAW_TRACEPOINT"},
		},
		{
			ID: "ebpf-neg3", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{"prog_id": "102", "prog_name": "crowdstrike_lsm_hook", "prog_type": "LSM"},
		},
		{
			ID: "ebpf-neg4", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{"prog_id": "103", "prog_name": "tetragon_execve", "prog_type": "KPROBE"},
		},
		{
			ID: "ebpf-neg5", CaseID: "case-w4", CollectionID: "col-1", Host: "lin-01.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{"prog_id": "104", "prog_name": "ordinary_pkt_filter", "prog_type": "SOCKET_FILTER"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 4 {
		t.Fatalf("got %d findings, want 4: %+v", len(fs), fs)
	}
	highCount, critCount := 0, 0
	for _, f := range fs {
		switch f.Severity {
		case model.SeverityHigh:
			highCount++
		case model.SeverityCritical:
			critCount++
		default:
			t.Errorf("unexpected severity %q on %s", f.Severity, f.Title)
		}
	}
	if highCount != 1 || critCount != 3 {
		t.Errorf("got high=%d critical=%d, want high=1 critical=3", highCount, critCount)
	}
}

func TestLinuxMemoryNetfilterHook(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 5, 0, 0, time.UTC)
	rule := linuxMemoryNetfilterHook{}

	events := []model.Event{
		// Positive 1: UNKNOWN module
		{
			ID: "nf1", CaseID: "case-w4", Host: "lin-02.example.com", Timestamp: base,
			EventType: eventMemoryLinuxNetfilterHook,
			Extra: map[string]string{
				"netns": "4026531992", "protocol": "IPV4", "priority": "-2147483648",
				"hook_name": "PRE_ROUTING", "handler_addr": "0xffffffffc0a01234", "module": "UNKNOWN", "hooked": "true",
			},
		},
		// Positive 2: non-standard out-of-tree module
		{
			ID: "nf2", CaseID: "case-w4", Host: "lin-02.example.com", Timestamp: base,
			EventType: eventMemoryLinuxNetfilterHook,
			Extra: map[string]string{
				"netns": "4026531992", "protocol": "IPV4", "priority": "0",
				"hook_name": "LOCAL_IN", "handler_addr": "0xffffffffc0b04400", "module": "ghost_pkt_mod", "hooked": "false",
			},
		},
		// Positive 3: standard module explicitly marked hooked=true
		{
			ID: "nf3", CaseID: "case-w4", Host: "lin-02.example.com", Timestamp: base,
			EventType: eventMemoryLinuxNetfilterHook,
			Extra: map[string]string{
				"netns": "4026531992", "protocol": "IPV4", "priority": "0",
				"hook_name": "LOCAL_OUT", "handler_addr": "0xffffffffc0b05500", "module": "nf_conntrack", "hooked": "true",
			},
		},
		// Negatives: standard kernel netfilter modules with hooked=false
		{
			ID: "nf-neg1", CaseID: "case-w4", Host: "lin-02.example.com", Timestamp: base,
			EventType: eventMemoryLinuxNetfilterHook,
			Extra:     map[string]string{"protocol": "IPV4", "hook_name": "PRE_ROUTING", "module": "nf_conntrack", "hooked": "false"},
		},
		{
			ID: "nf-neg2", CaseID: "case-w4", Host: "lin-02.example.com", Timestamp: base,
			EventType: eventMemoryLinuxNetfilterHook,
			Extra:     map[string]string{"protocol": "IPV4", "hook_name": "LOCAL_IN", "module": "ip_tables", "hooked": "false"},
		},
		{
			ID: "nf-neg3", CaseID: "case-w4", Host: "lin-02.example.com", Timestamp: base,
			EventType: eventMemoryLinuxNetfilterHook,
			Extra:     map[string]string{"protocol": "BRIDGE", "hook_name": "FORWARD", "module": "br_netfilter", "hooked": ""},
		},
		{
			ID: "nf-neg4", CaseID: "case-w4", Host: "lin-02.example.com", Timestamp: base,
			EventType: eventMemoryLinuxNetfilterHook,
			Extra:     map[string]string{"protocol": "IPV6", "hook_name": "POST_ROUTING", "module": "nft_chain_nat", "hooked": "false"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
			t.Errorf("got %s/%s, want critical/high", f.Severity, f.Confidence)
		}
	}
}

func TestLinuxMemoryFilelessMemfd(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 10, 0, 0, time.UTC)
	rule := linuxMemoryFilelessMemfd{}

	events := []model.Event{
		// Two memfd_fileless mappings for same host+pid -> grouped into 1 finding
		{
			ID: "pm1", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base, PID: 2044, ProcessName: "kworker_fake",
			EventType: eventMemoryLinuxProcMap,
			Extra: map[string]string{
				"pid": "2044", "process": "kworker_fake", "map_source": "maps",
				"path": "/memfd:stage2 (deleted)", "flags": "r-xp", "anomaly": "memfd_fileless",
			},
		},
		{
			ID: "pm2", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base.Add(time.Second), PID: 2044, ProcessName: "kworker_fake",
			EventType: eventMemoryLinuxProcMap,
			Extra: map[string]string{
				"pid": "2044", "process": "kworker_fake", "map_source": "maps",
				"path": "/memfd:stage2 (deleted)", "flags": "rw-p", "anomaly": "memfd_fileless",
			},
		},
		// Deleted executable for another PID
		{
			ID: "pm3", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base, PID: 3010, ProcessName: "dropper",
			EventType: eventMemoryLinuxProcMap,
			Extra: map[string]string{
				"pid": "3010", "process": "dropper", "path": "/dev/shm/runner (deleted)", "flags": "r-xp", "anomaly": "deleted_executable",
			},
		},
		// Temp shared object
		{
			ID: "pm4", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base, PID: 3011, ProcessName: "sshd",
			EventType: eventMemoryLinuxProcMap,
			Extra: map[string]string{
				"pid": "3011", "process": "sshd", "path": "/tmp/libhook.so", "flags": "r-xp", "anomaly": "temp_shared_object",
			},
		},
		// Negatives: benign desktop/browser memfd + ordinary mapping
		{
			ID: "pm-neg1", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base, PID: 1200, ProcessName: "pulseaudio",
			EventType: eventMemoryLinuxProcMap,
			Extra:     map[string]string{"path": "/memfd:pulseaudio (deleted)", "anomaly": "memfd_fileless"},
		},
		{
			ID: "pm-neg2", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base, PID: 1201, ProcessName: "firefox",
			EventType: eventMemoryLinuxProcMap,
			Extra:     map[string]string{"path": "/memfd:mozilla-ipc (deleted)", "anomaly": "memfd_fileless"},
		},
		{
			ID: "pm-neg3", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base, PID: 1202, ProcessName: "gnome-shell",
			EventType: eventMemoryLinuxProcMap,
			Extra:     map[string]string{"path": "/memfd:wayland-cursor", "anomaly": "memfd_fileless"},
		},
		{
			ID: "pm-neg4", CaseID: "case-w4", Host: "lin-03.example.com", Timestamp: base, PID: 1203, ProcessName: "sshd",
			EventType: eventMemoryLinuxProcMap,
			Extra:     map[string]string{"path": "/usr/lib/x86_64-linux-gnu/libc.so.6", "anomaly": ""},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("severity = %q, want critical", f.Severity)
		}
		if strings.Contains(f.Title, "PID 2044") && len(f.SupportingEvents) != 2 {
			t.Errorf("PID 2044 supporting events = %d, want 2", len(f.SupportingEvents))
		}
	}
}

func TestLinuxMemoryRWXInjection(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 15, 0, 0, time.UTC)
	rule := linuxMemoryRWXInjection{}

	events := []model.Event{
		// Positive: non-JIT native daemon with RWX anonymous VMA + secret in disasm to verify redaction
		{
			ID: "mf1", CaseID: "case-w4", Host: "lin-04.example.com", Timestamp: base, PID: 4412, ProcessName: "nginx",
			EventType: eventMemoryLinuxMalfind,
			Extra: map[string]string{
				"pid": "4412", "process": "nginx", "start_vpn": "0x7f1000000000", "end_vpn": "0x7f1000010000",
				"protection": "rwxp", "disasm": "mov eax, 0x3b; password=SyntheticSecretTok999",
			},
		},
		// Negatives: allowlisted JIT/browser processes + non-RWX protection
		{
			ID: "mf-neg1", CaseID: "case-w4", Host: "lin-04.example.com", Timestamp: base, PID: 5001, ProcessName: "java",
			EventType: eventMemoryLinuxMalfind,
			Extra:     map[string]string{"protection": "rwxp", "start_vpn": "0x7f2000000000"},
		},
		{
			ID: "mf-neg2", CaseID: "case-w4", Host: "lin-04.example.com", Timestamp: base, PID: 5002, ProcessName: "python3.11",
			EventType: eventMemoryLinuxMalfind,
			Extra:     map[string]string{"protection": "rwxp", "start_vpn": "0x7f3000000000"},
		},
		{
			ID: "mf-neg3", CaseID: "case-w4", Host: "lin-04.example.com", Timestamp: base, PID: 5003, ProcessName: "nginx",
			EventType: eventMemoryLinuxMalfind,
			Extra:     map[string]string{"protection": "r-xp", "start_vpn": "0x7f4000000000"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	if fs[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %q, want high", fs[0].Severity)
	}
	if strings.Contains(fs[0].Description, "SyntheticSecretTok999") || !strings.Contains(fs[0].Description, "<redacted>") {
		t.Errorf("expected secret token to be redacted in description: %s", fs[0].Description)
	}
}

func TestLinuxMemoryProcBindMountHiding(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 20, 0, 0, time.UTC)
	rule := linuxMemoryProcBindMountHiding{}

	events := []model.Event{
		// Positive 1: explicit proc_pid_bind_mount
		{
			ID: "mnt1", CaseID: "case-w4", Host: "lin-05.example.com", Timestamp: base,
			EventType: eventMemoryLinuxMount,
			Extra: map[string]string{
				"mount_id": "205", "mount_point": "/proc/1337", "fs_type": "tmpfs",
				"mount_source": "tmpfs", "mount_options": "rw,relatime", "mount_anomaly": "proc_pid_bind_mount",
			},
		},
		// Positive 2: raw /proc/<digits> mount_point even without pre-tagged mount_anomaly
		{
			ID: "mnt2", CaseID: "case-w4", Host: "lin-05.example.com", Timestamp: base,
			EventType: eventMemoryLinuxMount,
			Extra: map[string]string{
				"mount_id": "206", "mount_point": "/proc/2468", "fs_type": "ext4",
				"mount_source": "/dev/sda1", "mount_options": "ro,bind",
			},
		},
		// Positive 3: container_escape_mount
		{
			ID: "mnt3", CaseID: "case-w4", Host: "lin-05.example.com", Timestamp: base,
			EventType: eventMemoryLinuxMount,
			Extra: map[string]string{
				"mount_id": "207", "mount_point": "/tmp/cgrp_escape", "fs_type": "cgroup",
				"mount_source": "cgroup", "mount_options": "rw,rdma", "mount_anomaly": "container_escape_mount",
			},
		},
		// Negative: standard /proc and / mounts
		{
			ID: "mnt-neg1", CaseID: "case-w4", Host: "lin-05.example.com", Timestamp: base,
			EventType: eventMemoryLinuxMount,
			Extra:     map[string]string{"mount_point": "/proc", "fs_type": "proc", "mount_source": "proc"},
		},
		{
			ID: "mnt-neg2", CaseID: "case-w4", Host: "lin-05.example.com", Timestamp: base,
			EventType: eventMemoryLinuxMount,
			Extra:     map[string]string{"mount_point": "/", "fs_type": "ext4", "mount_source": "/dev/sda1"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("severity = %q, want critical", f.Severity)
		}
	}
}

func TestLinuxMemoryPtraceInjection(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 25, 0, 0, time.UTC)
	rule := linuxMemoryPtraceInjection{}

	events := []model.Event{
		// Positive: rogue injector tracing sshd
		{
			ID: "pt1", CaseID: "case-w4", Host: "lin-06.example.com", Timestamp: base,
			EventType: eventMemoryLinuxPtrace,
			Extra: map[string]string{
				"tracer_pid": "6621", "tracer_comm": "kthread_helper", "tracee_pid": "912", "tracee_comm": "sshd",
			},
		},
		// Negatives: standard debuggers/profilers and tracer_pid=0
		{
			ID: "pt-neg1", CaseID: "case-w4", Host: "lin-06.example.com", Timestamp: base,
			EventType: eventMemoryLinuxPtrace,
			Extra:     map[string]string{"tracer_pid": "7001", "tracer_comm": "gdb", "tracee_pid": "7002", "tracee_comm": "app"},
		},
		{
			ID: "pt-neg2", CaseID: "case-w4", Host: "lin-06.example.com", Timestamp: base,
			EventType: eventMemoryLinuxPtrace,
			Extra:     map[string]string{"tracer_pid": "7003", "tracer_comm": "strace", "tracee_pid": "7004", "tracee_comm": "curl"},
		},
		{
			ID: "pt-neg3", CaseID: "case-w4", Host: "lin-06.example.com", Timestamp: base,
			EventType: eventMemoryLinuxPtrace,
			Extra:     map[string]string{"tracer_pid": "7005", "tracer_comm": "systemd-coredump", "tracee_pid": "7006", "tracee_comm": "worker"},
		},
		{
			ID: "pt-neg4", CaseID: "case-w4", Host: "lin-06.example.com", Timestamp: base,
			EventType: eventMemoryLinuxPtrace,
			Extra:     map[string]string{"tracer_pid": "0", "tracer_comm": "", "tracee_pid": "912", "tracee_comm": "sshd"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	if fs[0].Severity != model.SeverityHigh || fs[0].Techniques[0] != "T1055.008" {
		t.Errorf("got sev=%q techs=%v", fs[0].Severity, fs[0].Techniques)
	}
}

func TestLinuxMemoryDangerousCapabilities(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 30, 0, 0, time.UTC)
	rule := linuxMemoryDangerousCapabilities{}

	events := []model.Event{
		// Positive 1: non-root process holding CAP_SYS_ADMIN and CAP_BPF
		{
			ID: "cap1", CaseID: "case-w4", Host: "lin-07.example.com", Timestamp: base, PID: 8101, ProcessName: "webworker",
			EventType: eventMemoryLinuxCapability,
			Extra: map[string]string{
				"pid": "8101", "process": "webworker", "uid": "1000",
				"effective_caps": "CAP_SYS_ADMIN,CAP_BPF", "dangerous_caps": "CAP_SYS_ADMIN,CAP_BPF",
			},
		},
		// Positive 2: root non-allowlisted binary holding CAP_SYS_MODULE
		{
			ID: "cap2", CaseID: "case-w4", Host: "lin-07.example.com", Timestamp: base, PID: 8102, ProcessName: "loader_bin",
			EventType: eventMemoryLinuxCapability,
			Extra: map[string]string{
				"pid": "8102", "process": "loader_bin", "uid": "0",
				"permitted_caps": "CAP_SYS_MODULE",
			},
		},
		// Positive 3: non-root process masquerading as sshd holding CAP_SYS_PTRACE (must NOT be allowlisted when uid != 0)
		{
			ID: "cap3", CaseID: "case-w4", Host: "lin-07.example.com", Timestamp: base, PID: 8103, ProcessName: "sshd",
			EventType: eventMemoryLinuxCapability,
			Extra: map[string]string{
				"pid": "8103", "process": "sshd", "uid": "1001",
				"effective_caps": "CAP_SYS_PTRACE",
			},
		},
		// Negatives: root allowlisted system daemons + non-dangerous caps
		{
			ID: "cap-neg1", CaseID: "case-w4", Host: "lin-07.example.com", Timestamp: base, PID: 1, ProcessName: "systemd",
			EventType: eventMemoryLinuxCapability,
			Extra:     map[string]string{"pid": "1", "process": "systemd", "uid": "0", "effective_caps": "CAP_SYS_ADMIN,CAP_SYS_MODULE"},
		},
		{
			ID: "cap-neg2", CaseID: "case-w4", Host: "lin-07.example.com", Timestamp: base, PID: 420, ProcessName: "dockerd",
			EventType: eventMemoryLinuxCapability,
			Extra:     map[string]string{"pid": "420", "process": "dockerd", "uid": "0", "effective_caps": "CAP_SYS_ADMIN,CAP_SYS_PTRACE"},
		},
		{
			ID: "cap-neg3", CaseID: "case-w4", Host: "lin-07.example.com", Timestamp: base, PID: 550, ProcessName: "NetworkManager",
			EventType: eventMemoryLinuxCapability,
			Extra:     map[string]string{"pid": "550", "process": "NetworkManager", "uid": "0", "effective_caps": "CAP_SYS_ADMIN"},
		},
		{
			ID: "cap-neg4", CaseID: "case-w4", Host: "lin-07.example.com", Timestamp: base, PID: 9001, ProcessName: "ping",
			EventType: eventMemoryLinuxCapability,
			Extra:     map[string]string{"pid": "9001", "process": "ping", "uid": "1000", "effective_caps": "CAP_NET_RAW"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
}

func TestLinuxMemoryIDTHook(t *testing.T) {
	base := time.Date(2026, 7, 1, 10, 35, 0, 0, time.UTC)
	rule := linuxMemoryIDTHook{}

	events := []model.Event{
		// Positive 1: UNKNOWN module
		{
			ID: "idt1", CaseID: "case-w4", Host: "lin-08.example.com", Timestamp: base,
			EventType: eventMemoryLinuxIDTHook,
			Extra:     map[string]string{"index": "0x80", "address": "0xffffffffc0dd0100", "module": "UNKNOWN", "symbol": "UNKNOWN"},
		},
		// Positive 2: third-party module
		{
			ID: "idt2", CaseID: "case-w4", Host: "lin-08.example.com", Timestamp: base,
			EventType: eventMemoryLinuxIDTHook,
			Extra:     map[string]string{"index": "0x03", "address": "0xffffffffc0ee0200", "module": "shadow_idt", "symbol": "hook_int3"},
		},
		// Negatives: standard kernel/vmlinux
		{
			ID: "idt-neg1", CaseID: "case-w4", Host: "lin-08.example.com", Timestamp: base,
			EventType: eventMemoryLinuxIDTHook,
			Extra:     map[string]string{"index": "0x0e", "address": "0xffffffff81c01234", "module": "vmlinux", "symbol": "asm_exc_page_fault"},
		},
		{
			ID: "idt-neg2", CaseID: "case-w4", Host: "lin-08.example.com", Timestamp: base,
			EventType: eventMemoryLinuxIDTHook,
			Extra:     map[string]string{"index": "0x00", "address": "0xffffffff81c00010", "module": "kernel", "symbol": "asm_exc_divide_error"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("severity = %q, want critical", f.Severity)
		}
	}
}

func TestMacMemorySyscallOrTrapHook(t *testing.T) {
	base := time.Date(2026, 7, 1, 11, 0, 0, 0, time.UTC)
	rule := macMemorySyscallOrTrapHook{}

	events := []model.Event{
		// Positive 1: hooked syscall pointing to UNKNOWN
		{
			ID: "mk1", CaseID: "case-w4", Host: "mac-01.example.com", Timestamp: base,
			EventType: eventMemoryMacKernelHook,
			Extra: map[string]string{
				"hook_kind": "syscall", "table_name": "sysent", "index": "59",
				"handler_addr": "0xffffff7fa0101000", "module": "UNKNOWN", "symbol": "UNKNOWN",
			},
		},
		// Positive 2: hooked trap_table pointing to third-party kext
		{
			ID: "mk2", CaseID: "case-w4", Host: "mac-01.example.com", Timestamp: base,
			EventType: eventMemoryMacKernelHook,
			Extra: map[string]string{
				"hook_kind": "trap_table", "table_name": "mach_trap_table", "index": "45",
				"handler_addr": "0xffffff7fa0202000", "module": "com.rogue.machkit", "symbol": "_hook_task_for_pid",
			},
		},
		// Positive 3: sysctl outside __kernel__
		{
			ID: "mk3", CaseID: "case-w4", Host: "mac-01.example.com", Timestamp: base,
			EventType: eventMemoryMacKernelHook,
			Extra: map[string]string{
				"hook_kind": "sysctl", "table_name": "kern.proc", "index": "14",
				"handler_addr": "0xffffff7fa0303000", "module": "", "symbol": "UNKNOWN",
			},
		},
		// Negatives: __kernel__ / mach_kernel
		{
			ID: "mk-neg1", CaseID: "case-w4", Host: "mac-01.example.com", Timestamp: base,
			EventType: eventMemoryMacKernelHook,
			Extra: map[string]string{
				"hook_kind": "syscall", "table_name": "sysent", "index": "3",
				"handler_addr": "0xffffff8000501000", "module": "__kernel__", "symbol": "_read",
			},
		},
		{
			ID: "mk-neg2", CaseID: "case-w4", Host: "mac-01.example.com", Timestamp: base,
			EventType: eventMemoryMacKernelHook,
			Extra: map[string]string{
				"hook_kind": "trap_table", "table_name": "mach_trap_table", "index": "26",
				"handler_addr": "0xffffff8000502000", "module": "mach_kernel", "symbol": "_mach_reply_port",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("severity = %q, want critical", f.Severity)
		}
	}
}

func TestMacMemoryKauthOrSocketFilterHook(t *testing.T) {
	base := time.Date(2026, 7, 1, 11, 5, 0, 0, time.UTC)
	rule := macMemoryKauthOrSocketFilterHook{}

	events := []model.Event{
		// Positive 1: rogue kauth_listener
		{
			ID: "mfk1", CaseID: "case-w4", Host: "mac-02.example.com", Timestamp: base,
			EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{
				"filter_kind": "kauth_listener", "name": "stealth_vnode", "scope": "com.apple.kauth.vnode",
				"address": "0xffffff7fb0100000", "module": "com.stealth.rootkit", "symbol": "_hide_cb",
			},
		},
		// Positive 2: unbacked socket_filter
		{
			ID: "mfk2", CaseID: "case-w4", Host: "mac-02.example.com", Timestamp: base,
			EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{
				"filter_kind": "socket_filter", "name": "tap0", "scope": "PF_INET",
				"address": "0xffffff7fb0200000", "module": "UNKNOWN", "symbol": "UNKNOWN",
			},
		},
		// Positive 3: kernel_timer with allowlisted prefix but explicit UNKNOWN symbol
		{
			ID: "mfk3", CaseID: "case-w4", Host: "mac-02.example.com", Timestamp: base,
			EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{
				"filter_kind": "kernel_timer", "name": "timer_4", "scope": "kernel",
				"address": "0xffffff7fb0300000", "module": "com.apple.driver.Fake", "symbol": "UNKNOWN",
			},
		},
		// Negatives: Apple + enterprise EDR allowlisted kexts with resolved symbols
		{
			ID: "mfk-neg1", CaseID: "case-w4", Host: "mac-02.example.com", Timestamp: base,
			EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{
				"filter_kind": "kauth_listener", "name": "quarantine", "module": "com.apple.security.quarantine", "symbol": "_qtn_cb",
			},
		},
		{
			ID: "mfk-neg2", CaseID: "case-w4", Host: "mac-02.example.com", Timestamp: base,
			EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{
				"filter_kind": "socket_filter", "name": "falcon_net", "module": "com.crowdstrike.falcon.App", "symbol": "_cs_flt",
			},
		},
		{
			ID: "mfk-neg3", CaseID: "case-w4", Host: "mac-02.example.com", Timestamp: base,
			EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{
				"filter_kind": "kauth_listener", "name": "wdav_mon", "module": "com.microsoft.wdav.epsext", "symbol": "_wdav_cb",
			},
		},
		{
			ID: "mfk-neg4", CaseID: "case-w4", Host: "mac-02.example.com", Timestamp: base,
			EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{
				"filter_kind": "kernel_timer", "name": "mach_tick", "module": "__kernel__", "symbol": "_timer_cb",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
}

func TestMacMemoryRWXInjection(t *testing.T) {
	base := time.Date(2026, 7, 1, 11, 10, 0, 0, time.UTC)
	rule := macMemoryRWXInjection{}

	events := []model.Event{
		// Positive: native daemon with RWX mapping
		{
			ID: "mmf1", CaseID: "case-w4", Host: "mac-03.example.com", Timestamp: base, PID: 711, ProcessName: "cfprefsd",
			EventType: eventMemoryMacMalfind,
			Extra: map[string]string{
				"pid": "711", "process": "cfprefsd", "start_vpn": "0x104000000", "end_vpn": "0x104010000",
				"protection": "rwx", "hexdump": "cf fa ed fe 07 00 00 01",
			},
		},
		// Negatives: macOS allowlisted browsers/JIT/helpers
		{
			ID: "mmf-neg1", CaseID: "case-w4", Host: "mac-03.example.com", Timestamp: base, PID: 801, ProcessName: "Safari",
			EventType: eventMemoryMacMalfind,
			Extra:     map[string]string{"protection": "rwx"},
		},
		{
			ID: "mmf-neg2", CaseID: "case-w4", Host: "mac-03.example.com", Timestamp: base, PID: 802, ProcessName: "com.apple.WebKit.WebContent",
			EventType: eventMemoryMacMalfind,
			Extra:     map[string]string{"protection": "rwx"},
		},
		{
			ID: "mmf-neg3", CaseID: "case-w4", Host: "mac-03.example.com", Timestamp: base, PID: 803, ProcessName: "Google Chrome Helper (Renderer)",
			EventType: eventMemoryMacMalfind,
			Extra:     map[string]string{"protection": "rwx"},
		},
		{
			ID: "mmf-neg4", CaseID: "case-w4", Host: "mac-03.example.com", Timestamp: base, PID: 804, ProcessName: "Code Helper (Renderer)",
			EventType: eventMemoryMacMalfind,
			Extra:     map[string]string{"protection": "rwx"},
		},
		{
			ID: "mmf-neg5", CaseID: "case-w4", Host: "mac-03.example.com", Timestamp: base, PID: 805, ProcessName: "lldb",
			EventType: eventMemoryMacMalfind,
			Extra:     map[string]string{"protection": "rwx"},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	if fs[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %q, want high", fs[0].Severity)
	}
}

func TestMacMemoryHiddenOrDeletedBinary(t *testing.T) {
	base := time.Date(2026, 7, 1, 11, 15, 0, 0, time.UTC)
	rule := macMemoryHiddenOrDeletedBinary{}

	events := []model.Event{
		{
			ID: "mfh1", CaseID: "case-w4", Host: "mac-04.example.com", Timestamp: base, PID: 910, ProcessName: "agent",
			EventType: eventMemoryMacFileHandle,
			Extra:     map[string]string{"pid": "910", "process": "agent", "fd": "3", "path": "/private/tmp/agent (deleted)", "anomaly": "deleted_binary"},
		},
		{
			ID: "mfh2", CaseID: "case-w4", Host: "mac-04.example.com", Timestamp: base, PID: 911, ProcessName: "updater",
			EventType: eventMemoryMacFileHandle,
			Extra:     map[string]string{"pid": "911", "process": "updater", "fd": "4", "path": "/Users/alice/.hidden/payload", "anomaly": "hidden_path"},
		},
		{
			ID: "mfh3", CaseID: "case-w4", Host: "mac-04.example.com", Timestamp: base, PID: 912, ProcessName: "runner",
			EventType: eventMemoryMacFileHandle,
			Extra:     map[string]string{"pid": "912", "process": "runner", "fd": "5", "path": "/tmp/stage1", "anomaly": "temp_executable"},
		},
		// Negative: normal handle without anomaly
		{
			ID: "mfh-neg1", CaseID: "case-w4", Host: "mac-04.example.com", Timestamp: base, PID: 913, ProcessName: "Finder",
			EventType: eventMemoryMacFileHandle,
			Extra:     map[string]string{"pid": "913", "process": "Finder", "fd": "6", "path": "/System/Library/CoreServices/Finder.app", "anomaly": ""},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
}

func TestMacMemorySuspiciousEnv(t *testing.T) {
	base := time.Date(2026, 7, 1, 11, 20, 0, 0, time.UTC)
	rule := macMemorySuspiciousEnv{}

	events := []model.Event{
		// Positive 1: DYLD_INSERT_LIBRARIES with embedded credential to verify cmdsem.Redact
		{
			ID: "me1", CaseID: "case-w4", Host: "mac-05.example.com", Timestamp: base, PID: 1201, ProcessName: "osascript",
			EventType: eventMemoryMacEnvar,
			Extra: map[string]string{
				"pid": "1201", "process": "osascript",
				"env_key": "DYLD_INSERT_LIBRARIES", "env_value": "/tmp/libinject.dylib --password=SyntheticSecretVal42",
			},
		},
		// Positive 2: NODE_OPTIONS with --require
		{
			ID: "me2", CaseID: "case-w4", Host: "mac-05.example.com", Timestamp: base, PID: 1202, ProcessName: "node",
			EventType: eventMemoryMacEnvar,
			Extra: map[string]string{
				"pid": "1202", "process": "node",
				"env_key": "NODE_OPTIONS", "env_value": "--require /tmp/preload.js",
			},
		},
		// Positive 3: PYTHONSTARTUP
		{
			ID: "me3", CaseID: "case-w4", Host: "mac-05.example.com", Timestamp: base, PID: 1203, ProcessName: "python3",
			EventType: eventMemoryMacEnvar,
			Extra: map[string]string{
				"pid": "1203", "process": "python3",
				"env_key": "PYTHONSTARTUP", "env_value": "/Users/alice/.startup.py",
			},
		},
		// Negatives: routine env vars, benign NODE_OPTIONS, DYLD_FORCE_FLAT_NAMESPACE=0, empty value
		{
			ID: "me-neg1", CaseID: "case-w4", Host: "mac-05.example.com", Timestamp: base, PID: 1204, ProcessName: "zsh",
			EventType: eventMemoryMacEnvar,
			Extra:     map[string]string{"env_key": "PATH", "env_value": "/usr/bin:/bin"},
		},
		{
			ID: "me-neg2", CaseID: "case-w4", Host: "mac-05.example.com", Timestamp: base, PID: 1205, ProcessName: "node",
			EventType: eventMemoryMacEnvar,
			Extra:     map[string]string{"env_key": "NODE_OPTIONS", "env_value": "--max-old-space-size=4096"},
		},
		{
			ID: "me-neg3", CaseID: "case-w4", Host: "mac-05.example.com", Timestamp: base, PID: 1206, ProcessName: "app",
			EventType: eventMemoryMacEnvar,
			Extra:     map[string]string{"env_key": "DYLD_FORCE_FLAT_NAMESPACE", "env_value": "0"},
		},
		{
			ID: "me-neg4", CaseID: "case-w4", Host: "mac-05.example.com", Timestamp: base, PID: 1207, ProcessName: "app",
			EventType: eventMemoryMacEnvar,
			Extra:     map[string]string{"env_key": "DYLD_INSERT_LIBRARIES", "env_value": ""},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	sawRedacted := false
	for _, f := range fs {
		if strings.Contains(f.Description, "SyntheticSecretVal42") {
			t.Errorf("expected secret value to be redacted in description: %s", f.Description)
		}
		if strings.Contains(f.Description, "<redacted>") {
			sawRedacted = true
		}
	}
	if !sawRedacted {
		t.Errorf("expected <redacted> marker in DYLD_INSERT_LIBRARIES description")
	}
}

func TestMacMemoryCoreProcessBaseline(t *testing.T) {
	base := time.Date(2026, 7, 1, 11, 30, 0, 0, time.UTC)
	rule := macMemoryCoreProcessBaseline{}

	// 1. Clean baseline across TWO separate macOS snapshots + multi-plugin dedup + non-macos event -> 0 findings!
	clean := []model.Event{
		{
			ID: "c1", CaseID: "case-w4", CollectionID: "col-a", SourceFileID: "sf-a", Host: "mac-clean-1.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "kernel_task", PID: 0, PPID: 0,
			Extra: map[string]string{"memory_os": "macos", "memory_source": "mac.pslist"},
		},
		{
			ID: "c2", CaseID: "case-w4", CollectionID: "col-a", SourceFileID: "sf-a", Host: "mac-clean-1.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "launchd", ProcessPath: "/sbin/launchd", PID: 1, PPID: 0,
			Extra: map[string]string{"memory_os": "macos", "memory_source": "mac.pslist"},
		},
		// Same launchd reported by a second Volatility plugin in same snapshot -> must NOT trigger duplicate!
		{
			ID: "c2b", CaseID: "case-w4", CollectionID: "col-a", SourceFileID: "sf-a", Host: "mac-clean-1.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "launchd", ProcessPath: "/sbin/launchd", PID: 1, PPID: 0,
			Extra: map[string]string{"memory_os": "macos", "memory_source": "mac.psaux"},
		},
		// Second distinct macOS host snapshot with its own kernel_task + launchd -> must NOT cross-contaminate!
		{
			ID: "c3", CaseID: "case-w4", CollectionID: "col-b", SourceFileID: "sf-b", Host: "mac-clean-2.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "kernel_task", PID: 0, PPID: 0,
			Extra: map[string]string{"memory_os": "macos"},
		},
		{
			ID: "c4", CaseID: "case-w4", CollectionID: "col-b", SourceFileID: "sf-b", Host: "mac-clean-2.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "launchd", ProcessPath: "/sbin/launchd", PID: 1, PPID: 0,
			Extra: map[string]string{"memory_os": "macos"},
		},
		// Non-macOS process event claiming PID 1 -> ignored by macOS rule
		{
			ID: "c5", CaseID: "case-w4", CollectionID: "col-c", SourceFileID: "sf-c", Host: "lin-01.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "systemd", ProcessPath: "/sbin/init", PID: 1, PPID: 0,
			Extra: map[string]string{"memory_os": "linux"},
		},
	}
	if got := rule.Evaluate(clean); len(got) != 0 {
		t.Fatalf("clean baseline produced %d unexpected findings: %+v", len(got), got)
	}

	// 2. Masquerading anomalies in one snapshot:
	// - kernel_task at PID 0 (real) AND kernel_task at PID 412 (masquerading + duplicate)
	// - launchd at PID 512 with PPID 100 and path /tmp/launchd
	// - rogue_init claiming PID 1
	bad := []model.Event{
		{
			ID: "b1", CaseID: "case-w4", CollectionID: "col-bad", SourceFileID: "sf-bad", Host: "mac-bad.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "kernel_task", PID: 0, PPID: 0,
			Extra: map[string]string{"memory_os": "macos"},
		},
		{
			ID: "b2", CaseID: "case-w4", CollectionID: "col-bad", SourceFileID: "sf-bad", Host: "mac-bad.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "kernel_task", ProcessPath: "/tmp/kernel_task", PID: 412, PPID: 1,
			Extra: map[string]string{"memory_os": "macos"},
		},
		{
			ID: "b3", CaseID: "case-w4", CollectionID: "col-bad", SourceFileID: "sf-bad", Host: "mac-bad.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "launchd", ProcessPath: "/tmp/launchd", PID: 512, PPID: 100,
			Extra: map[string]string{"memory_os": "macos"},
		},
		{
			ID: "b4", CaseID: "case-w4", CollectionID: "col-bad", SourceFileID: "sf-bad", Host: "mac-bad.example.com", Timestamp: base,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "rogue_init", ProcessPath: "/usr/local/bin/rogue_init", PID: 1, PPID: 0,
			Extra: map[string]string{"memory_os": "macos"},
		},
	}

	fs := rule.Evaluate(bad)
	// Expect 4 findings:
	// 1) duplicate kernel_task singleton violation
	// 2) kernel_task at PID 412
	// 3) launchd at PID 512 / PPID 100 / wrong path
	// 4) rogue_init claiming PID 1
	if len(fs) != 4 {
		t.Fatalf("got %d findings on bad macOS snapshot, want 4: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("got %s/%s on %q, want high/high", f.Severity, f.Confidence, f.Title)
		}
	}
}

func TestMemoryWave4Rules_ZeroTimestampsInputsAndCatalogBands(t *testing.T) {
	// Undated (zero timestamp) positive events exercising ALL 14 Wave 4 rules
	// (including both base and escalated severities for eBPF).
	events := []model.Event{
		{
			ID: "z1a", CaseID: "case-z", Host: "lin-z.example.com", EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{"prog_id": "1", "prog_name": "custom_probe", "prog_type": "KPROBE", "attach_type": "kprobe"},
		},
		{
			ID: "z1b", CaseID: "case-z", Host: "lin-z.example.com", EventType: eventMemoryLinuxEBPF,
			Extra: map[string]string{"prog_id": "2", "prog_name": "", "prog_type": "TRACEPOINT", "attach_type": "sys_enter_kill"},
		},
		{
			ID: "z2", CaseID: "case-z", Host: "lin-z.example.com", EventType: eventMemoryLinuxNetfilterHook,
			Extra: map[string]string{"protocol": "IPV4", "hook_name": "PRE_ROUTING", "handler_addr": "0xffffffffc0001000", "module": "UNKNOWN", "hooked": "true"},
		},
		{
			ID: "z3", CaseID: "case-z", Host: "lin-z.example.com", PID: 333, ProcessName: "implant", EventType: eventMemoryLinuxProcMap,
			Extra: map[string]string{"pid": "333", "process": "implant", "path": "/memfd:exec (deleted)", "anomaly": "memfd_fileless"},
		},
		{
			ID: "z4", CaseID: "case-z", Host: "lin-z.example.com", PID: 334, ProcessName: "httpd", EventType: eventMemoryLinuxMalfind,
			Extra: map[string]string{"pid": "334", "process": "httpd", "start_vpn": "0x7f0000000000", "end_vpn": "0x7f0000010000", "protection": "rwxp"},
		},
		{
			ID: "z5", CaseID: "case-z", Host: "lin-z.example.com", EventType: eventMemoryLinuxMount,
			Extra: map[string]string{"mount_point": "/proc/999", "fs_type": "tmpfs", "mount_anomaly": "proc_pid_bind_mount"},
		},
		{
			ID: "z6", CaseID: "case-z", Host: "lin-z.example.com", EventType: eventMemoryLinuxPtrace,
			Extra: map[string]string{"tracer_pid": "400", "tracer_comm": "injector", "tracee_pid": "200", "tracee_comm": "sshd"},
		},
		{
			ID: "z7", CaseID: "case-z", Host: "lin-z.example.com", PID: 401, ProcessName: "worker", EventType: eventMemoryLinuxCapability,
			Extra: map[string]string{"pid": "401", "process": "worker", "uid": "1000", "effective_caps": "CAP_SYS_ADMIN"},
		},
		{
			ID: "z8", CaseID: "case-z", Host: "lin-z.example.com", EventType: eventMemoryLinuxIDTHook,
			Extra: map[string]string{"index": "0x80", "address": "0xffffffffc0009000", "module": "UNKNOWN", "symbol": "UNKNOWN"},
		},
		{
			ID: "z9", CaseID: "case-z", Host: "mac-z.example.com", EventType: eventMemoryMacKernelHook,
			Extra: map[string]string{"hook_kind": "syscall", "table_name": "sysent", "index": "59", "handler_addr": "0xffffff7f00010000", "module": "UNKNOWN"},
		},
		{
			ID: "z10", CaseID: "case-z", Host: "mac-z.example.com", EventType: eventMemoryMacFilterHook,
			Extra: map[string]string{"filter_kind": "kauth_listener", "name": "rogue", "scope": "vnode", "address": "0xffffff7f00020000", "module": "com.rogue.kext"},
		},
		{
			ID: "z11", CaseID: "case-z", Host: "mac-z.example.com", PID: 501, ProcessName: "cfprefsd", EventType: eventMemoryMacMalfind,
			Extra: map[string]string{"pid": "501", "process": "cfprefsd", "start_vpn": "0x100000000", "end_vpn": "0x100010000", "protection": "rwx"},
		},
		{
			ID: "z12", CaseID: "case-z", Host: "mac-z.example.com", PID: 502, ProcessName: "helper", EventType: eventMemoryMacFileHandle,
			Extra: map[string]string{"pid": "502", "process": "helper", "fd": "3", "path": "/tmp/dropped", "anomaly": "deleted_binary"},
		},
		{
			ID: "z13", CaseID: "case-z", Host: "mac-z.example.com", PID: 503, ProcessName: "zsh", EventType: eventMemoryMacEnvar,
			Extra: map[string]string{"pid": "503", "process": "zsh", "env_key": "DYLD_INSERT_LIBRARIES", "env_value": "/tmp/inject.dylib"},
		},
		{
			ID: "z14", CaseID: "case-z", CollectionID: "col-z", SourceFileID: "sf-z", Host: "mac-z.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventProcessCreate,
			ProcessName: "launchd", ProcessPath: "/tmp/launchd", PID: 999, PPID: 1,
			Extra: map[string]string{"memory_os": "macos"},
		},
	}

	rank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	wave4 := append(linuxMemoryWave4Rules(), macMemoryRules()...)
	if len(wave4) != 14 {
		t.Fatalf("expected 14 Wave 4 rules, got %d", len(wave4))
	}

	registered := map[string]bool{}
	for _, r := range All() {
		registered[r.ID()] = true
	}

	src := model.SliceSource(events)
	for _, r := range wave4 {
		if !registered[r.ID()] {
			t.Errorf("rule %s is not registered in All()", r.ID())
		}
		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("rule %s missing from catalog", r.ID())
		}

		fullFindings := r.Evaluate(events)
		if len(fullFindings) == 0 {
			t.Errorf("rule %s produced 0 findings on synthetic positive fixture", r.ID())
		}

		inRule, ok := r.(interface{ Inputs() model.EventFilter })
		if !ok {
			t.Fatalf("rule %s does not implement Inputs()", r.ID())
		}
		filtered, err := src.Load(inRule.Inputs())
		if err != nil {
			t.Fatal(err)
		}
		gotJSON, _ := json.Marshal(withoutCreatedAt(r.Evaluate(filtered)))
		wantJSON, _ := json.Marshal(withoutCreatedAt(fullFindings))
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("rule %s: Inputs() filtered findings differ from full set", r.ID())
		}

		for _, f := range fullFindings {
			if strings.Contains(f.Title+" "+f.Description, "0001-01-01") {
				t.Errorf("rule %s printed year 0001 on undated event: %s", r.ID(), f.Description)
			}
			if !f.FirstSeen.IsZero() || !f.LastSeen.IsZero() {
				t.Errorf("rule %s set non-zero window %v..%v on undated event", r.ID(), f.FirstSeen, f.LastSeen)
			}
			if rank[f.Severity] < rank[doc.BaseSeverity] || rank[f.Severity] > rank[doc.MaxSeverity] {
				t.Errorf("rule %s assigned severity %q outside catalog band %q..%q", r.ID(), f.Severity, doc.BaseSeverity, doc.MaxSeverity)
			}
			if confRank[f.Confidence] < confRank[doc.BaseConfidence] || confRank[f.Confidence] > confRank[doc.MaxConfidence] {
				t.Errorf("rule %s assigned confidence %q outside catalog band %q..%q", r.ID(), f.Confidence, doc.BaseConfidence, doc.MaxConfidence)
			}
		}
	}
}
