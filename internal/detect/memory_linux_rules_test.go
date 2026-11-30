package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestLinuxMemoryRules(t *testing.T) {
	ts := time.Date(2025, 11, 19, 17, 40, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "e1", CaseID: "c1", CollectionID: "col1", Timestamp: ts,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: memoryEventLinuxHiddenModule,
			ProcessName: "ghostmod",
			Extra:       map[string]string{"module_name": "ghostmod", "offset": "0xffffffffc0100000", "taints": "OOT_MODULE,UNSIGNED_MODULE", "source_plugin": "linux.malware.hidden_modules.Hidden_modules"},
		},
		{
			ID: "e2", CaseID: "c1", CollectionID: "col1", Timestamp: ts,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: memoryEventLinuxFtraceHook,
			ProcessName: "ghostmod",
			Extra:       map[string]string{"module": "ghostmod", "hooked_symbols": "icmp_rcv", "callback": ""},
		},
		{
			ID: "e3", CaseID: "c1", CollectionID: "col1", Timestamp: ts,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: memoryEventLinuxTracepointHook,
			ProcessName: "ghostmod",
			Extra:       map[string]string{"module": "ghostmod", "tracepoint": "sched_process_fork", "probe": ""},
		},
		{
			ID: "e4", CaseID: "c1", CollectionID: "col1", Timestamp: ts,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: memoryEventLinuxEnvar,
			PID: 2792, ProcessName: "bash",
			Extra: map[string]string{"env_key": "LD_PRELOAD", "env_value": "/tmp/hook.so"},
		},
		{
			ID: "e5", CaseID: "c1", CollectionID: "col1", Timestamp: ts,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: memoryEventLinuxKmsg,
			Extra: map[string]string{"line": "ghostmod: loading out-of-tree module taints kernel."},
		},
		// Benign VirtualBox OOT taint must NOT fire.
		{
			ID: "e6", CaseID: "c1", CollectionID: "col2", Timestamp: ts,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: memoryEventLinuxKmsg,
			Extra: map[string]string{"line": "vboxguest: loading out-of-tree module taints kernel."},
		},
		// Built-in resolved __kernel__ ftrace callback (e.g. Ubuntu 6.8 HID-BPF) must NOT fire.
		{
			ID: "e7", CaseID: "c1", CollectionID: "col1", Timestamp: ts,
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: memoryEventLinuxFtraceHook,
			ProcessName: "__kernel__",
			Extra:       map[string]string{"module": "__kernel__", "hooked_symbols": "__hid_bpf_tail_call", "callback": "ftrace_ops_list_func"},
		},
	}

	findings := Run("c1", events)
	gotRules := map[string]int{}
	for _, f := range findings {
		gotRules[f.RuleID]++
	}
	if gotRules["linux-memory-hidden-kernel-module"] != 1 {
		t.Errorf("expected 1 hidden module finding, got %d", gotRules["linux-memory-hidden-kernel-module"])
	}
	if gotRules["linux-memory-kernel-hook"] != 2 {
		t.Errorf("expected 2 kernel hook findings (ftrace + tracepoint), got %d", gotRules["linux-memory-kernel-hook"])
	}
	if gotRules["linux-memory-suspicious-env"] != 1 {
		t.Errorf("expected 1 suspicious env finding, got %d", gotRules["linux-memory-suspicious-env"])
	}
	if gotRules["linux-memory-tainted-kernel-log"] != 1 {
		t.Errorf("expected 1 tainted kmsg finding (excluding vboxguest), got %d", gotRules["linux-memory-tainted-kernel-log"])
	}
}
