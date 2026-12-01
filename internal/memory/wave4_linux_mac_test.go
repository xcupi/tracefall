package memory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeMultiOSVolPy is a synthetic mock Volatility 3 script supporting Windows,
// Linux, macOS, and banners plugins, plus optional call logging via a sidecar
// log file (vol + ".calls") and custom plugin list (vol + ".plugins").
const fakeMultiOSVolPy = `#!/usr/bin/python3
import json, os, sys

a = sys.argv[1:]
sidecar = sys.argv[0] + ".plugins"
plugins = [x.strip() for x in open(sidecar) if x.strip()] if os.path.exists(sidecar) else []

if a and a[0] == "-h":
    print("Volatility 3 Framework 2.28.2")
    for p in plugins:
        print("    " + p)
    sys.exit(0)

img = a[a.index("-f") + 1]
plugin = [x for x in a if "." in x and not x.startswith("-") and x != img and not x.startswith("/")][-1]

if "--cache-path" in a:
    cache_dir = a[a.index("--cache-path") + 1]
    log_path = os.path.join(cache_dir, "calls.log")
    with open(log_path, "a") as lf:
        lf.write(plugin + "\n")

doc = json.load(open(img))
if plugin not in doc:
    print("[]")
    sys.exit(0)

v = doc[plugin]
if isinstance(v, dict) and "__error" in v:
    sys.stderr.write(v["__error"] + "\n")
    sys.exit(1)

print(json.dumps([dict(r, __children=[]) for r in v]))
`

func fakeMultiOSRunner(t *testing.T, doc map[string]any, plugins []string, imgName string) (*Runner, string, string) {
	t.Helper()
	dir := t.TempDir()
	vol := filepath.Join(dir, "vol")
	if err := os.WriteFile(vol, []byte(fakeMultiOSVolPy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vol+".plugins", []byte(strings.Join(plugins, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	img := filepath.Join(t.TempDir(), imgName)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(img, b, 0o644); err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	r, err := NewRunner(Config{Vol: vol, CacheDir: cacheDir, Timeout: 30 * time.Second, AllowUnsandboxed: true})
	if err != nil {
		t.Fatal(err)
	}
	return r, img, filepath.Join(cacheDir, "calls.log")
}

func readCallLog(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func TestWave4LinuxPlan_OrderOptionalAndCandidates(t *testing.T) {
	wantOrder := []string{
		// Detection plugins first.
		"linux_hidden_modules",
		"linux_modxview",
		"linux_check_ftrace",
		"linux_check_tracepoints",
		"linux_check_syscall",
		// Wave 4 Linux detection plugins.
		"linux_ebpf",
		"linux_netfilter",
		"linux_malfind",
		"linux_check_idt",
		// Context plugins next.
		"linux_pslist",
		"linux_psaux",
		"linux_sockstat",
		"linux_bash",
		"linux_lsmod",
		"linux_kmsg",
		"linux_envars",
		"linux_ip_addr",
		"linux_kthreads",
		// Wave 4 Linux context plugins.
		"linux_elfs",
		"linux_lsof",
		"linux_maps",
		"linux_capabilities",
		"linux_ptrace",
		"linux_mountinfo",
	}

	gotOrder := LinuxPlanLogicals()
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("LinuxPlanLogicals() = %v\nwant %v", gotOrder, wantOrder)
	}

	wantWave4 := map[string][]string{
		"linux_ebpf":         {"linux.ebpf.EBPF"},
		"linux_netfilter":    {"linux.malware.netfilter.Netfilter", "linux.netfilter.Netfilter"},
		"linux_malfind":      {"linux.malware.malfind.Malfind", "linux.malfind.Malfind"},
		"linux_check_idt":    {"linux.malware.check_idt.Check_idt", "linux.check_idt.Check_idt"},
		"linux_elfs":         {"linux.elfs.Elfs"},
		"linux_lsof":         {"linux.lsof.Lsof"},
		"linux_maps":         {"linux.proc.Maps"},
		"linux_capabilities": {"linux.capabilities.Capabilities"},
		"linux_ptrace":       {"linux.ptrace.Ptrace"},
		"linux_mountinfo":    {"linux.mountinfo.MountInfo"},
	}

	seen := map[string]bool{}
	for _, sp := range linuxPlan {
		if seen[sp.logical] {
			t.Errorf("duplicate linuxPlan entry %q", sp.logical)
		}
		seen[sp.logical] = true
		if wantCands, isWave4 := wantWave4[sp.logical]; isWave4 {
			if !sp.optional {
				t.Errorf("Wave 4 Linux plugin %q must be optional", sp.logical)
			}
			if strings.Join(sp.candidates, ",") != strings.Join(wantCands, ",") {
				t.Errorf("linuxPlan[%q].candidates = %v, want %v", sp.logical, sp.candidates, wantCands)
			}
		}
	}
}

func TestWave4MacPlan_OrderOptionalAndCandidates(t *testing.T) {
	wantOrder := []string{
		// Detection plugins first.
		"mac_malfind",
		"mac_check_syscall",
		"mac_check_trap_table",
		"mac_check_sysctl",
		"mac_kauth_listeners",
		"mac_socket_filters",
		"mac_timers",
		// Context plugins next.
		"mac_pslist",
		"mac_psaux",
		"mac_pstree",
		"mac_netstat",
		"mac_ifconfig",
		"mac_lsof",
		"mac_lsmod",
		"mac_bash",
		"mac_dmesg",
		"mac_envars",
	}

	gotOrder := MacPlanLogicals()
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("MacPlanLogicals() = %v\nwant %v", gotOrder, wantOrder)
	}
	if len(macPlan) != 17 {
		t.Fatalf("len(macPlan) = %d, want 17", len(macPlan))
	}

	wantCandidates := map[string][]string{
		"mac_malfind":          {"mac.malfind.Malfind"},
		"mac_check_syscall":    {"mac.check_syscall.Check_syscall"},
		"mac_check_trap_table": {"mac.check_trap_table.Check_trap_table"},
		"mac_check_sysctl":     {"mac.check_sysctl.Check_sysctl"},
		"mac_kauth_listeners":  {"mac.kauth_listeners.Kauth_listeners"},
		"mac_socket_filters":   {"mac.socket_filters.Socket_filters"},
		"mac_timers":           {"mac.timers.Timers"},
		"mac_pslist":           {"mac.pslist.PsList"},
		"mac_psaux":            {"mac.psaux.PsAux"},
		"mac_pstree":           {"mac.pstree.PsTree"},
		"mac_netstat":          {"mac.netstat.Netstat"},
		"mac_ifconfig":         {"mac.ifconfig.Ifconfig"},
		"mac_lsof":             {"mac.lsof.Lsof"},
		"mac_lsmod":            {"mac.lsmod.Lsmod"},
		"mac_bash":             {"mac.bash.Bash"},
		"mac_dmesg":            {"mac.dmesg.Dmesg"},
		"mac_envars":           {"mac.envars.Envars"},
	}

	seen := map[string]bool{}
	for _, sp := range macPlan {
		if seen[sp.logical] {
			t.Errorf("duplicate macPlan entry %q", sp.logical)
		}
		seen[sp.logical] = true
		wantCands := wantCandidates[sp.logical]
		if strings.Join(sp.candidates, ",") != strings.Join(wantCands, ",") {
			t.Errorf("macPlan[%q].candidates = %v, want %v", sp.logical, sp.candidates, wantCands)
		}
		if sp.logical == "mac_pslist" {
			if sp.optional {
				t.Errorf("mac_pslist should be non-optional")
			}
		} else if !sp.optional {
			t.Errorf("macPlan[%q].optional = false, want true", sp.logical)
		}
	}
}

func baselineLinuxPlugins() []string {
	return []string{
		"windows.info.Info",
		"banners.Banners",
		"linux.boottime.Boottime",
		"linux.malware.hidden_modules.Hidden_modules",
		"linux.malware.modxview.Modxview",
		"linux.tracing.ftrace.CheckFtrace",
		"linux.tracing.tracepoints.CheckTracepoints",
		"linux.malware.check_syscall.Check_syscall",
		"linux.pslist.PsList",
		"linux.psaux.PsAux",
		"linux.sockstat.Sockstat",
		"linux.bash.Bash",
		"linux.lsmod.Lsmod",
		"linux.kmsg.Kmsg",
		"linux.envars.Envars",
		"linux.ip.Addr",
		"linux.kthreads.Kthreads",
	}
}

func wave4CanonicalLinuxPlugins() []string {
	return append(baselineLinuxPlugins(),
		"linux.ebpf.EBPF",
		"linux.malware.netfilter.Netfilter",
		"linux.malware.malfind.Malfind",
		"linux.malware.check_idt.Check_idt",
		"linux.elfs.Elfs",
		"linux.lsof.Lsof",
		"linux.proc.Maps",
		"linux.capabilities.Capabilities",
		"linux.ptrace.Ptrace",
		"linux.mountinfo.MountInfo",
	)
}

func wave4LinuxSyntheticDoc() map[string]any {
	return map[string]any{
		"windows.info.Info": map[string]any{
			"__error": "Unsatisfied requirement plugins.Info.kernel.symbol_table_name",
		},
		"banners.Banners": rows(map[string]any{
			"Banner": "Linux version 6.8.0-45-generic (buildd@synth-builder) #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Jan 10 12:00:00 UTC 2025",
			"Offset": 4096,
		}),
		"linux.boottime.Boottime": rows(map[string]any{
			"Boot Time": "2025-01-10T12:05:00+00:00",
			"TIME NS":   100,
		}),
		"linux.pslist.PsList": rows(map[string]any{
			"PID": 1, "PPID": 0, "COMM": "systemd",
		}),
		"linux.ebpf.EBPF": rows(map[string]any{
			"Name": "synth_prog", "Tag": "aabbccdd11223344", "Type": "BPF_PROG_TYPE_KPROBE",
		}),
		"linux.malware.netfilter.Netfilter": rows(map[string]any{
			"NetNS": 4026531840, "Proto": "IPV4", "Hook": "LOCAL_IN", "Module": "synth_nf",
		}),
		"linux.malware.malfind.Malfind": rows(map[string]any{
			"PID": 1337, "Process": "synth_agent", "Start": 0x7f0000001000, "Protection": "rwx",
		}),
		"linux.malware.check_idt.Check_idt": rows(map[string]any{
			"Index": 128, "Address": uint64(0xffffffff81001000), "Module": "kernel", "Symbol": "entry_INT80",
		}),
		"linux.elfs.Elfs": rows(map[string]any{
			"PID": 1337, "Process": "synth_agent", "File Path": "/usr/local/bin/synth_agent",
		}),
		"linux.lsof.Lsof": rows(map[string]any{
			"PID": 1337, "Process": "synth_agent", "FD": 3, "Path": "/var/log/synth.log",
		}),
		"linux.proc.Maps": rows(map[string]any{
			"PID": 1337, "Process": "synth_agent", "Flags": "r-xp", "Path": "/usr/local/bin/synth_agent",
		}),
		"linux.capabilities.Capabilities": rows(map[string]any{
			"PID": 1337, "Name": "synth_agent", "Effective": "cap_net_raw",
		}),
		"linux.ptrace.Ptrace": rows(map[string]any{
			"PID": 1338, "Process": "synth_tracer", "Traced PID": 1337,
		}),
		"linux.mountinfo.MountInfo": rows(map[string]any{
			"MOUNT ID": 22, "MOUNT POINT": "/mnt/synth", "FS TYPE": "tmpfs", "MOUNT SRC": "tmpfs",
		}),
	}
}

func TestCollect_Wave4LinuxCanonicalPlugins(t *testing.T) {
	r, img, _ := fakeMultiOSRunner(t, wave4LinuxSyntheticDoc(), wave4CanonicalLinuxPlugins(), "synth_linux.mem")
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if a.Info["OS"] != "linux" {
		t.Fatalf("Info[OS] = %q, want linux", a.Info["OS"])
	}

	gotOrder := make([]string, len(a.Plugins))
	byLogical := map[string]PluginResult{}
	for i, pr := range a.Plugins {
		gotOrder[i] = pr.Logical
		byLogical[pr.Logical] = pr
		if pr.Status != StatusOK {
			t.Errorf("%s: status=%s err=%q", pr.Logical, pr.Status, pr.Error)
		}
	}
	wantOrder := LinuxPlanLogicals()
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("plugin order = %v\nwant %v", gotOrder, wantOrder)
	}

	wantCanonical := map[string]string{
		"linux_ebpf":         "linux.ebpf.EBPF",
		"linux_netfilter":    "linux.malware.netfilter.Netfilter",
		"linux_malfind":      "linux.malware.malfind.Malfind",
		"linux_check_idt":    "linux.malware.check_idt.Check_idt",
		"linux_elfs":         "linux.elfs.Elfs",
		"linux_lsof":         "linux.lsof.Lsof",
		"linux_maps":         "linux.proc.Maps",
		"linux_capabilities": "linux.capabilities.Capabilities",
		"linux_ptrace":       "linux.ptrace.Ptrace",
		"linux_mountinfo":    "linux.mountinfo.MountInfo",
	}
	for logical, wantPlugin := range wantCanonical {
		pr, ok := byLogical[logical]
		if !ok || pr.Status != StatusOK || pr.Plugin != wantPlugin || len(pr.Rows) != 1 {
			t.Errorf("%s = %+v (ok=%v), want plugin=%q status=ok rows=1", logical, pr, ok, wantPlugin)
		}
	}
}

func TestCollect_Wave4LinuxLegacyFallback(t *testing.T) {
	legacyPlugins := append(baselineLinuxPlugins(),
		"linux.netfilter.Netfilter",
		"linux.malfind.Malfind",
		"linux.check_idt.Check_idt",
	)
	doc := wave4LinuxSyntheticDoc()
	doc["linux.netfilter.Netfilter"] = rows(map[string]any{"Hook": "LOCAL_OUT", "Module": "synth_legacy_nf"})
	doc["linux.malfind.Malfind"] = rows(map[string]any{"PID": 2001, "Process": "synth_legacy"})
	doc["linux.check_idt.Check_idt"] = rows(map[string]any{"Index": 128, "Symbol": "synth_idt"})

	r, img, _ := fakeMultiOSRunner(t, doc, legacyPlugins, "synth_linux_legacy.mem")
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	byLogical := map[string]PluginResult{}
	for _, pr := range a.Plugins {
		byLogical[pr.Logical] = pr
	}
	for logical, wantPlugin := range map[string]string{
		"linux_netfilter": "linux.netfilter.Netfilter",
		"linux_malfind":   "linux.malfind.Malfind",
		"linux_check_idt": "linux.check_idt.Check_idt",
	} {
		pr, ok := byLogical[logical]
		if !ok || pr.Status != StatusOK || pr.Plugin != wantPlugin || len(pr.Rows) != 1 {
			t.Errorf("legacy %s = %+v (ok=%v), want %q ok rows=1", logical, pr, ok, wantPlugin)
		}
	}
	// Optional Wave 4 plugins not advertised by legacy Volatility must be omitted.
	for _, absent := range []string{"linux_ebpf", "linux_elfs", "linux_lsof", "linux_maps", "linux_capabilities", "linux_ptrace", "linux_mountinfo"} {
		if _, exists := byLogical[absent]; exists {
			t.Errorf("absent optional Linux plugin %q should have been omitted", absent)
		}
	}
}

func TestCollect_Wave4LinuxOptionalGracefulOmission(t *testing.T) {
	r, img, _ := fakeMultiOSRunner(t, wave4LinuxSyntheticDoc(), baselineLinuxPlugins(), "synth_linux_baseline.mem")
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(a.Plugins) != 14 {
		t.Fatalf("len(a.Plugins) = %d, want 14 baseline Linux plugins", len(a.Plugins))
	}
	byLogical := map[string]PluginResult{}
	for _, pr := range a.Plugins {
		byLogical[pr.Logical] = pr
		if pr.Status != StatusOK {
			t.Errorf("%s: status=%s err=%q", pr.Logical, pr.Status, pr.Error)
		}
	}
	for _, wave4 := range []string{
		"linux_ebpf", "linux_netfilter", "linux_malfind", "linux_check_idt",
		"linux_elfs", "linux_lsof", "linux_maps", "linux_capabilities", "linux_ptrace", "linux_mountinfo",
	} {
		if _, exists := byLogical[wave4]; exists {
			t.Errorf("optional Wave 4 plugin %q must be omitted when absent from vol -h", wave4)
		}
	}
}

func TestPickDarwinBanner(t *testing.T) {
	rowsIn := []map[string]any{
		{"Banner": "Linux version 6.8.0-45-generic #45-Ubuntu SMP UTC 2025"},
		{"Banner": "prefix noise Darwin Kernel Version 23.4.0"},
		{"Banner": "Darwin Kernel Version 23.4.0: Fri Mar 15 00:11:05 PDT 2024; root:xnu-10063.101.17~1/RELEASE_X86_64"},
		{"Banner": "Darwin Kernel Version 23.4.0: Fri Mar 15 00:11:05 PDT 2024; root:xnu-10063.101.17~1/RELEASE_X86_64 trailing extra bytes"},
		{"Banner": "Darwin Kernel Version " + strings.Repeat("x", 400)},
	}
	got := pickDarwinBanner(rowsIn)
	want := "Darwin Kernel Version 23.4.0: Fri Mar 15 00:11:05 PDT 2024; root:xnu-10063.101.17~1/RELEASE_X86_64"
	if got != want {
		t.Fatalf("pickDarwinBanner = %q, want %q", got, want)
	}
	if empty := pickDarwinBanner([]map[string]any{{"Banner": "Linux version 6.8.0"}}); empty != "" {
		t.Fatalf("pickDarwinBanner(linux) = %q, want empty", empty)
	}
}

func allMacPlugins() []string {
	return []string{
		"windows.info.Info",
		"banners.Banners",
		"linux.boottime.Boottime",
		"mac.malfind.Malfind",
		"mac.check_syscall.Check_syscall",
		"mac.check_trap_table.Check_trap_table",
		"mac.check_sysctl.Check_sysctl",
		"mac.kauth_listeners.Kauth_listeners",
		"mac.socket_filters.Socket_filters",
		"mac.timers.Timers",
		"mac.pslist.PsList",
		"mac.psaux.PsAux",
		"mac.pstree.PsTree",
		"mac.netstat.Netstat",
		"mac.ifconfig.Ifconfig",
		"mac.lsof.Lsof",
		"mac.lsmod.Lsmod",
		"mac.bash.Bash",
		"mac.dmesg.Dmesg",
		"mac.envars.Envars",
	}
}

func synthMacDoc() map[string]any {
	return map[string]any{
		"windows.info.Info": map[string]any{
			"__error": "Unsatisfied requirement plugins.Info.kernel.symbol_table_name",
		},
		"banners.Banners": rows(map[string]any{
			"Banner": "Darwin Kernel Version 23.4.0: Fri Mar 15 00:11:05 PDT 2024; root:xnu-10063.101.17~1/RELEASE_X86_64",
			"Offset": 8192,
		}),
		"mac.malfind.Malfind": rows(map[string]any{
			"PID": 412, "Process": "synth_daemon", "Start": 0x104000000, "Protection": "rwx",
		}),
		"mac.check_syscall.Check_syscall": rows(map[string]any{
			"Index": 59, "Handler Name": "execve", "Address": uint64(0xffffff8000102030),
		}),
		"mac.check_trap_table.Check_trap_table": rows(map[string]any{
			"Index": 27, "Handler Name": "mach_msg_trap",
		}),
		"mac.check_sysctl.Check_sysctl": rows(map[string]any{
			"Name": "kern.ostype", "Number": 1, "Value": "Darwin",
		}),
		"mac.kauth_listeners.Kauth_listeners": rows(map[string]any{
			"Name": "com.apple.kauth.fileop", "Module": "com.synth.security",
		}),
		"mac.socket_filters.Socket_filters": rows(map[string]any{
			"Filter": "synth_sockflt", "Module": "com.synth.netfilter",
		}),
		"mac.timers.Timers": rows(map[string]any{
			"Function": "synth_timer_cb", "Module": "com.synth.kext",
		}),
		"mac.pslist.PsList": rows(map[string]any{
			"PID": 1, "PPID": 0, "NAME": "launchd",
		}),
		"mac.psaux.PsAux": rows(map[string]any{
			"PID": 412, "Process": "synth_daemon", "Args": "/usr/local/libexec/synth_daemon --check",
		}),
		"mac.pstree.PsTree": rows(map[string]any{
			"PID": 1, "PPID": 0, "NAME": "launchd",
		}),
		"mac.netstat.Netstat": rows(map[string]any{
			"Proto": "TCP", "Local IP": "192.0.2.15", "Local Port": 51234, "Remote IP": "198.51.100.20", "Remote Port": 443, "State": "ESTABLISHED",
		}),
		"mac.ifconfig.Ifconfig": rows(map[string]any{
			"Interface": "en0", "IP Address": "192.0.2.15", "Mac Address": "02:00:5e:00:53:01", "Promiscuous": false,
		}),
		"mac.lsof.Lsof": rows(map[string]any{
			"PID": 412, "File Descriptor": 4, "File Path": "/Library/Logs/synth.log",
		}),
		"mac.lsmod.Lsmod": rows(map[string]any{
			"Name": "com.synth.kext", "Size": 65536,
		}),
		"mac.bash.Bash": rows(map[string]any{
			"PID": 501, "Process": "bash", "Command": "ifconfig en0",
		}),
		"mac.dmesg.Dmesg": rows(map[string]any{
			"line": "Darwin Kernel Version 23.4.0 boot complete",
		}),
		"mac.envars.Envars": rows(map[string]any{
			"PID": 501, "Process": "bash", "Key": "USER", "Value": "synth_analyst",
		}),
	}
}

func TestIdentify_MacOSDarwinBannerAndPsList(t *testing.T) {
	r, img, callLog := fakeMultiOSRunner(t, synthMacDoc(), allMacPlugins(), "synth_macos.raw")
	id, err := Identify(context.Background(), r, img)
	if err != nil {
		t.Fatalf("Identify failed: %v", err)
	}
	if id.Info["OS"] != "macos" {
		t.Fatalf("Info[OS] = %q, want macos", id.Info["OS"])
	}
	wantBanner := "Darwin Kernel Version 23.4.0: Fri Mar 15 00:11:05 PDT 2024; root:xnu-10063.101.17~1/RELEASE_X86_64"
	if id.Info["DarwinBanner"] != wantBanner {
		t.Fatalf("Info[DarwinBanner] = %q, want %q", id.Info["DarwinBanner"], wantBanner)
	}
	calls := readCallLog(t, callLog)
	for _, c := range calls {
		if c == linuxBoottimePlugin {
			t.Errorf("linux.boottime.Boottime should not run when banners.Banners found no Linux banner; calls=%v", calls)
		}
	}
}

func TestIdentify_MacOSFallbackToMacBashWhenPsListUnavailable(t *testing.T) {
	plugins := []string{
		"windows.info.Info",
		"banners.Banners",
		"mac.bash.Bash",
	}
	r, img, callLog := fakeMultiOSRunner(t, synthMacDoc(), plugins, "synth_macos_bash.raw")
	id, err := Identify(context.Background(), r, img)
	if err != nil {
		t.Fatalf("Identify failed: %v", err)
	}
	if id.Info["OS"] != "macos" || id.Info["DarwinBanner"] == "" {
		t.Fatalf("unexpected macOS identity: %+v", id.Info)
	}
	calls := readCallLog(t, callLog)
	foundBash := false
	for _, c := range calls {
		if c == macBashPlugin {
			foundBash = true
		}
	}
	if !foundBash {
		t.Fatalf("expected mac.bash.Bash probe when mac.pslist.PsList unavailable; calls=%v", calls)
	}
}

func TestIdentify_MacOSMissingISFReturnsClearGuidance(t *testing.T) {
	doc := synthMacDoc()
	doc["mac.pslist.PsList"] = map[string]any{
		"__error": "Unsatisfied requirement plugins.PsList.kernel.symbol_table_name",
	}
	r, img, _ := fakeMultiOSRunner(t, doc, allMacPlugins(), "synth_macos_missing_isf.raw")
	_, err := Identify(context.Background(), r, img)
	if err == nil {
		t.Fatal("expected error when macOS ISF symbol table is missing")
	}
	if !errors.Is(err, ErrSymbols) {
		t.Fatalf("err = %v, want ErrSymbols", err)
	}
	msg := err.Error()
	for _, substr := range []string{"Darwin Kernel Version 23.4.0", "macOS ISF", "TRACEFALL_VOLATILITY_SYMBOLS"} {
		if !strings.Contains(msg, substr) {
			t.Errorf("error %q missing expected guidance %q", msg, substr)
		}
	}
}

func TestIdentify_FastRejectionOnNonDarwinImage(t *testing.T) {
	doc := map[string]any{
		"windows.info.Info": map[string]any{
			"__error": "Unable to validate the plugin requirements: ['plugins.Info.kernel.layer_name', 'plugins.Info.kernel.symbol_table_name']",
		},
		"banners.Banners": rows(),
		"mac.pslist.PsList": map[string]any{
			"__error": "should never be invoked when banners.Banners found no Darwin banner",
		},
	}
	r, img, callLog := fakeMultiOSRunner(t, doc, allMacPlugins(), "synth_unknown.raw")
	_, err := Identify(context.Background(), r, img)
	if !errors.Is(err, ErrSymbols) {
		t.Fatalf("err = %v, want ErrSymbols", err)
	}
	calls := readCallLog(t, callLog)
	for _, c := range calls {
		if c == macPsListPlugin || c == macBashPlugin || c == linuxBoottimePlugin {
			t.Errorf("non-Darwin image must fast-reject without probing %s; calls=%v", c, calls)
		}
	}
}

func TestIdentify_WindowsAndLinuxPrecedenceOverMac(t *testing.T) {
	t.Run("windows_wins", func(t *testing.T) {
		doc := map[string]any{
			"windows.info.Info": rows(
				map[string]any{"Variable": "NTBuildLab", "Value": "22621.1.amd64fre.synth"},
			),
		}
		r, img, callLog := fakeMultiOSRunner(t, doc, allMacPlugins(), "synth_win.raw")
		id, err := Identify(context.Background(), r, img)
		if err != nil {
			t.Fatalf("Identify failed: %v", err)
		}
		if id.Info["OS"] != "windows" {
			t.Fatalf("Info[OS] = %q, want windows", id.Info["OS"])
		}
		for _, c := range readCallLog(t, callLog) {
			if c == macPsListPlugin || c == linuxBoottimePlugin {
				t.Errorf("Windows image should not probe %s", c)
			}
		}
	})

	t.Run("linux_wins_before_mac", func(t *testing.T) {
		doc := wave4LinuxSyntheticDoc()
		plugins := append(wave4CanonicalLinuxPlugins(), "mac.pslist.PsList", "mac.ifconfig.Ifconfig")
		r, img, callLog := fakeMultiOSRunner(t, doc, plugins, "synth_linux_precedence.raw")
		id, err := Identify(context.Background(), r, img)
		if err != nil {
			t.Fatalf("Identify failed: %v", err)
		}
		if id.Info["OS"] != "linux" {
			t.Fatalf("Info[OS] = %q, want linux", id.Info["OS"])
		}
		for _, c := range readCallLog(t, callLog) {
			if c == macPsListPlugin {
				t.Errorf("Linux image should not probe %s", c)
			}
		}
	})
}

func TestCollect_MacOSFullPlanIncludingIfconfig(t *testing.T) {
	r, img, _ := fakeMultiOSRunner(t, synthMacDoc(), allMacPlugins(), "synth_macos_full.raw")

	var mu sync.Mutex
	var progressSeen []string
	a, err := Collect(context.Background(), r, img, func(plugin string) {
		mu.Lock()
		progressSeen = append(progressSeen, plugin)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if a.Info["OS"] != "macos" {
		t.Fatalf("Info[OS] = %q, want macos", a.Info["OS"])
	}
	if !strings.Contains(a.Info["DarwinBanner"], "Darwin Kernel Version 23.4.0") {
		t.Fatalf("Info[DarwinBanner] = %q", a.Info["DarwinBanner"])
	}
	if len(progressSeen) == 0 || progressSeen[0] != macPsListPlugin {
		t.Fatalf("first progress callback = %v, want %q", progressSeen, macPsListPlugin)
	}

	gotOrder := make([]string, len(a.Plugins))
	byLogical := map[string]PluginResult{}
	for i, pr := range a.Plugins {
		gotOrder[i] = pr.Logical
		byLogical[pr.Logical] = pr
		if pr.Status != StatusOK {
			t.Errorf("%s: status=%s err=%q", pr.Logical, pr.Status, pr.Error)
		}
	}
	wantOrder := MacPlanLogicals()
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("mac plugin order = %v\nwant %v", gotOrder, wantOrder)
	}

	ifconfigRes, ok := byLogical["mac_ifconfig"]
	if !ok || ifconfigRes.Plugin != "mac.ifconfig.Ifconfig" || len(ifconfigRes.Rows) != 1 {
		t.Fatalf("mac_ifconfig = %+v (ok=%v)", ifconfigRes, ok)
	}
	if ip, _ := ifconfigRes.Rows[0]["IP Address"].(string); ip != "192.0.2.15" {
		t.Errorf("mac_ifconfig IP Address = %q, want 192.0.2.15", ip)
	}
}

func TestCollect_MacOSOptionalPluginOmission(t *testing.T) {
	minimalPlugins := []string{
		"windows.info.Info",
		"banners.Banners",
		"mac.pslist.PsList",
		"mac.ifconfig.Ifconfig",
	}
	r, img, _ := fakeMultiOSRunner(t, synthMacDoc(), minimalPlugins, "synth_macos_minimal.raw")
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if a.Info["OS"] != "macos" {
		t.Fatalf("Info[OS] = %q, want macos", a.Info["OS"])
	}
	if len(a.Plugins) != 2 {
		t.Fatalf("len(a.Plugins) = %d, want 2 (mac_pslist, mac_ifconfig); got %+v", len(a.Plugins), a.Plugins)
	}
	if a.Plugins[0].Logical != "mac_pslist" || a.Plugins[0].Status != StatusOK {
		t.Errorf("a.Plugins[0] = %+v, want mac_pslist ok", a.Plugins[0])
	}
	if a.Plugins[1].Logical != "mac_ifconfig" || a.Plugins[1].Status != StatusOK {
		t.Errorf("a.Plugins[1] = %+v, want mac_ifconfig ok", a.Plugins[1])
	}
}
