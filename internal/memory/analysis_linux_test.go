package memory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const fakeLinuxVolPy = `#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
PLUGINS = [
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
]
if a and a[0] == "-h":
    print("Volatility 3 Framework 2.28.2")
    for p in PLUGINS:
        print("    " + p)
    sys.exit(0)
img = a[a.index("-f")+1]
plugin = [x for x in a if "." in x and not x.startswith("-") and x != img and not x.startswith("/")][-1]
doc = json.load(open(img))
if plugin == "windows.info.Info":
    sys.stderr.write("Unsatisfied requirement plugins.Info.kernel.symbol_table_name\n")
    sys.exit(1)
if plugin not in doc:
    print("[]")
    sys.exit(0)
print(json.dumps([dict(r, __children=[]) for r in doc[plugin]]))
`

func TestCollect_LinuxImageIdentificationAndPlugins(t *testing.T) {
	dir := t.TempDir()
	vol := filepath.Join(dir, "vol")
	if err := os.WriteFile(vol, []byte(fakeLinuxVolPy), 0o755); err != nil {
		t.Fatal(err)
	}
	imgDir := t.TempDir()
	img := filepath.Join(imgDir, "linux.mem")
	// Also write a sibling ISF JSON to verify siblingISFSymbolDirs detects it.
	isf := filepath.Join(imgDir, "Ubuntu_6.8.0.json")
	if err := os.WriteFile(isf, []byte(`{"metadata":{"format":"6.2.0"},"symbols":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"banners.Banners":                             rows(map[string]any{"Banner": "Linux version 6.8.0-87-generic #88-Ubuntu SMP", "Offset": 1234}),
		"linux.boottime.Boottime":                     rows(map[string]any{"Boot Time": "2025-11-19T16:58:39.781641+00:00", "TIME NS": 1}),
		"linux.malware.hidden_modules.Hidden_modules": rows(map[string]any{"Module Name": "ghostmod", "Offset": 4096, "Taints": "OOT_MODULE"}),
		"linux.pslist.PsList":                         rows(map[string]any{"PID": 1, "PPID": 0, "COMM": "systemd", "CREATION TIME": "2025-11-19T16:58:41+00:00"}),
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(img, b, 0o644); err != nil {
		t.Fatal(err)
	}

	if got := siblingISFSymbolDirs(img, nil, t.TempDir()); len(got) != 1 || got[0] != imgDir {
		t.Fatalf("siblingISFSymbolDirs = %v, want [%s]", got, imgDir)
	}

	r, err := NewRunner(Config{Vol: vol, CacheDir: t.TempDir(), Timeout: 30 * time.Second, AllowUnsandboxed: true})
	if err != nil {
		t.Fatal(err)
	}
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if a.Info["OS"] != "linux" || a.Info["BootTime"] == "" || a.Info["LinuxBanner"] == "" {
		t.Fatalf("unexpected Linux Info: %+v", a.Info)
	}
	foundHidden := false
	for _, pr := range a.Plugins {
		if pr.Logical == "linux_hidden_modules" && pr.Status == StatusOK && len(pr.Rows) == 1 {
			foundHidden = true
		}
	}
	if !foundHidden {
		t.Fatalf("expected linux_hidden_modules row in plugins: %+v", a.Plugins)
	}
}
