package volatility

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

func TestParseLinuxAnalysis(t *testing.T) {
	a := memory.Analysis{
		Schema:      memory.AnalysisSchema,
		Volatility:  "2.28.2",
		Isolation:   "bubblewrap",
		ImageName:   "linux-srv.mem",
		ImageSize:   1024 * 1024,
		CollectedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Info: map[string]string{
			"OS":          "linux",
			"LinuxBanner": "Linux version 6.8.0-87-generic #88-Ubuntu SMP",
			"BootTime":    "2025-11-19T16:58:39.781641+00:00",
		},
		Plugins: []memory.PluginResult{
			{
				Logical: "linux_hidden_modules",
				Plugin:  "linux.malware.hidden_modules.Hidden_modules",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"Module Name": "ghostmod", "Offset": float64(0xffffffffc0100000), "Code Size": float64(102400), "Taints": "OOT_MODULE,UNSIGNED_MODULE", "Load Arguments": ""},
				},
			},
			{
				Logical: "linux_check_ftrace",
				Plugin:  "linux.tracing.ftrace.CheckFtrace",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"Module": "ghostmod", "Module address": float64(0xffffffffc0100000), "Hooked symbols": "icmp_rcv", "Callback": nil, "Callback address": float64(0xffffffffc0101234), "ftrace_ops address": float64(0xffffffffc0105000)},
				},
			},
			{
				Logical: "linux_check_tracepoints",
				Plugin:  "linux.tracing.tracepoints.CheckTracepoints",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"Module": "ghostmod", "tracepoint": "sched_process_fork", "Probe": nil, "Probe address": float64(0xffffffffc0102000), "Probe priority": float64(10)},
				},
			},
			{
				Logical: "linux_pslist",
				Plugin:  "linux.pslist.PsList",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"PID": float64(1), "PPID": float64(0), "COMM": "systemd", "UID": float64(0), "EUID": float64(0), "CREATION TIME": "2025-11-19T16:58:41.115432+00:00"},
					{"PID": float64(2792), "PPID": float64(1), "COMM": "bash", "UID": float64(0), "EUID": float64(0), "CREATION TIME": "2025-11-19T17:41:02.000000+00:00"},
				},
			},
			{
				Logical: "linux_psaux",
				Plugin:  "linux.psaux.PsAux",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"PID": float64(2792), "PPID": float64(1), "COMM": "bash", "ARGS": "/bin/bash -i"},
				},
			},
			{
				Logical: "linux_sockstat",
				Plugin:  "linux.sockstat.Sockstat",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"PID": float64(2792), "Process Name": "bash", "Family": "AF_INET", "Proto": "TCP", "Type": "STREAM", "Source Addr": "192.0.2.10", "Source Port": "44321", "Destination Addr": "198.51.100.5", "Destination Port": "4444", "State": "ESTABLISHED"},
					{"PID": float64(1), "Process Name": "systemd", "Family": "AF_UNIX", "Source Addr": "/run/systemd/notify"},
				},
			},
			{
				Logical: "linux_bash",
				Plugin:  "linux.bash.Bash",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"PID": float64(2792), "Process": "bash", "CommandTime": "2025-11-19T17:41:06+00:00", "Command": "kill -59 $$"},
				},
			},
			{
				Logical: "linux_kmsg",
				Plugin:  "linux.kmsg.Kmsg",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"timestamp": "120.500000", "facility": "kern", "level": "warn", "caller": "Task(100)", "line": "ghostmod: loading out-of-tree module taints kernel."},
				},
			},
			{
				Logical: "linux_envars",
				Plugin:  "linux.envars.Envars",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"PID": float64(2792), "PPID": float64(1), "COMM": "bash", "KEY": "PATH", "VALUE": "/usr/bin"},
					{"PID": float64(2792), "PPID": float64(1), "COMM": "bash", "KEY": "LD_PRELOAD", "VALUE": "/tmp/evil.so"},
					{"PID": float64(2792), "PPID": float64(1), "COMM": "bash", "KEY": "MAGIC_KEY", "VALUE": "unlock"},
				},
			},
			{
				Logical: "linux_ip_addr",
				Plugin:  "linux.ip.Addr",
				Status:  memory.StatusOK,
				Rows: []map[string]any{
					{"Interface": "lo", "IP": "127.0.0.1", "Scope Type": "host"},
					{"Interface": "ens33", "IP": "192.0.2.10", "Scope Type": "global"},
				},
			},
		},
	}

	dir := t.TempDir()
	p := filepath.Join(dir, analysisFileName)
	b, _ := json.Marshal(a)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(p)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	counts := map[string]int{}
	for _, ev := range res.Events {
		counts[ev.EventType]++
	}
	for _, want := range []string{
		model.EventProcessCreate,
		model.EventNetworkConnection,
		model.EventMemoryConsole,
		EventMemoryLinuxHiddenModule,
		EventMemoryLinuxFtraceHook,
		EventMemoryLinuxTracepointHook,
		EventMemoryLinuxKmsg,
		EventMemoryLinuxEnvar,
		model.EventMemorySnapshot,
	} {
		if counts[want] == 0 {
			t.Errorf("expected at least 1 event of type %s, got 0 (all counts: %v)", want, counts)
		}
	}
	if counts[EventMemoryLinuxEnvar] != 2 {
		t.Errorf("expected 2 filtered envars (LD_PRELOAD + MAGIC_KEY, excluding PATH), got %d", counts[EventMemoryLinuxEnvar])
	}
	if counts[model.EventNetworkConnection] != 1 {
		t.Errorf("expected 1 AF_INET connection (excluding AF_UNIX), got %d", counts[model.EventNetworkConnection])
	}
}
