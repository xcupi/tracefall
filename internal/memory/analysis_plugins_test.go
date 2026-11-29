package memory

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// The order the analysis asks for plugins. Detection plugins come first so a
// later, slow context plugin can never consume the budget before the checks
// that look for hidden processes, injection and hidden services have run.
var wantPluginOrder = []string{
	// Detection.
	"pslist", "psscan", "psxview", "malfind", "hollowprocesses", "processghosting",
	"pebmasquerade", "ldrmodules", "suspicious_threads", "svcdiff", "drivermodule",
	// Context.
	"cmdline", "netscan", "netstat", "sessions", "getsids", "privileges", "dlllist",
	"svcscan", "cmdscan", "consoles", "filescan", "userassist", "scheduled_tasks",
	"shimcachemem", "amcache", "hivelist",
}

func allPluginsDoc() map[string]any {
	doc := fullDoc()
	for _, name := range []string{
		"windows.malware.psxview.PsXView", "windows.malware.hollowprocesses.HollowProcesses",
		"windows.malware.processghosting.ProcessGhosting", "windows.malware.pebmasquerade.PebMasquerade",
		"windows.malware.ldrmodules.LdrModules", "windows.malware.suspicious_threads.SuspiciousThreads",
		"windows.malware.svcdiff.SvcDiff", "windows.malware.drivermodule.DriverModule",
		"windows.netstat.NetStat", "windows.sessions.Sessions", "windows.getsids.GetSIDs",
		"windows.privileges.Privs", "windows.dlllist.DllList", "windows.registry.userassist.UserAssist",
		"windows.registry.scheduled_tasks.ScheduledTasks", "windows.shimcachemem.ShimcacheMem",
		"windows.registry.amcache.Amcache", "windows.registry.hivelist.HiveList",
	} {
		doc[name] = rows()
	}
	return doc
}

// fakeImageWithPlugins lets a test describe what this Volatility offers, so a
// release that only knows an old plugin name can be modelled.
func fakeImageWithPlugins(t *testing.T, doc map[string]any, plugins []string) (*Runner, string) {
	t.Helper()
	r, img := fakeImage(t, doc)
	vol := r.cfg.Vol
	if len(plugins) > 0 {
		if err := os.WriteFile(vol+".plugins", []byte(strings.Join(plugins, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return r, img
}

func TestCollect_RunsTheHighValuePluginsInDetectionFirstOrder(t *testing.T) {
	r, img := fakeImage(t, allPluginsDoc())
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	byLogical := map[string]PluginResult{}
	for _, p := range a.Plugins {
		got = append(got, p.Logical)
		byLogical[p.Logical] = p
	}
	if strings.Join(got, ",") != strings.Join(wantPluginOrder, ",") {
		t.Fatalf("plugin order = %v\nwant %v", got, wantPluginOrder)
	}
	for _, logical := range wantPluginOrder {
		if p := byLogical[logical]; p.Status != StatusOK {
			t.Errorf("%s: %s (%s)", logical, p.Status, p.Error)
		}
	}
	// The names this Volatility offers are the 2.28.2 ones, so the new
	// location must be preferred over the legacy one.
	for logical, want := range map[string]string{
		"psxview": "windows.malware.psxview.PsXView", "hollowprocesses": "windows.malware.hollowprocesses.HollowProcesses",
		"processghosting": "windows.malware.processghosting.ProcessGhosting", "pebmasquerade": "windows.malware.pebmasquerade.PebMasquerade",
		"ldrmodules": "windows.malware.ldrmodules.LdrModules", "suspicious_threads": "windows.malware.suspicious_threads.SuspiciousThreads",
		"svcdiff": "windows.malware.svcdiff.SvcDiff", "drivermodule": "windows.malware.drivermodule.DriverModule",
		"userassist": "windows.registry.userassist.UserAssist", "scheduled_tasks": "windows.registry.scheduled_tasks.ScheduledTasks",
		"amcache": "windows.registry.amcache.Amcache", "hivelist": "windows.registry.hivelist.HiveList",
	} {
		if got := byLogical[logical].Plugin; got != want {
			t.Errorf("%s resolved to %q, want %q", logical, got, want)
		}
	}
}

func TestCollect_ResolvesLegacyPluginNamesWhenThatIsAllThisVolatilityOffers(t *testing.T) {
	legacy := []string{
		"windows.info.Info", "windows.pslist.PsList", "windows.psscan.PsScan", "windows.cmdline.CmdLine",
		"windows.netscan.NetScan", "windows.malfind.Malfind", "windows.svcscan.SvcScan",
		"windows.cmdscan.CmdScan", "windows.consoles.Consoles", "windows.filescan.FileScan", "windows.dumpfiles.DumpFiles",
		"windows.psxview.PsXView", "windows.hollowprocesses.HollowProcesses", "windows.processghosting.ProcessGhosting",
		"windows.ldrmodules.LdrModules", "windows.suspicious_threads.SuspiciousThreads", "windows.svcdiff.SvcDiff",
		"windows.drivermodule.DriverModule", "windows.netstat.NetStat", "windows.sessions.Sessions",
		"windows.getsids.GetSIDs", "windows.privileges.Privs", "windows.dlllist.DllList",
		"windows.registry.userassist.UserAssist", "windows.scheduled_tasks.ScheduledTasks",
		"windows.shimcachemem.ShimcacheMem", "windows.registry.amcache.Amcache", "windows.registry.hivelist.HiveList",
	}
	r, img := fakeImageWithPlugins(t, func() map[string]any {
		doc := allPluginsDoc()
		for _, old := range legacy {
			doc[old] = rows()
		}
		return doc
	}(), legacy)
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatal(err)
	}
	byLogical := map[string]PluginResult{}
	for _, p := range a.Plugins {
		byLogical[p.Logical] = p
	}
	for logical, want := range map[string]string{
		"psxview": "windows.psxview.PsXView", "hollowprocesses": "windows.hollowprocesses.HollowProcesses",
		"processghosting": "windows.processghosting.ProcessGhosting", "ldrmodules": "windows.ldrmodules.LdrModules",
		"suspicious_threads": "windows.suspicious_threads.SuspiciousThreads", "svcdiff": "windows.svcdiff.SvcDiff",
		"drivermodule": "windows.drivermodule.DriverModule", "scheduled_tasks": "windows.scheduled_tasks.ScheduledTasks",
	} {
		p := byLogical[logical]
		if p.Status != StatusOK || p.Plugin != want {
			t.Errorf("%s = %q %s (%s), want %q ok", logical, p.Plugin, p.Status, p.Error, want)
		}
	}
}

func TestCollect_PerPluginTimeoutIsRecordedAndTheSweepContinues(t *testing.T) {
	doc := allPluginsDoc()
	doc["windows.malware.psxview.PsXView"] = map[string]any{"__sleep": 3}
	r, img := fakeImage(t, doc)
	r.cfg.PluginTimeout = 150 * time.Millisecond
	r.cfg.Timeout = 30 * time.Second
	start := time.Now()
	a, err := Collect(context.Background(), r, img, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("a plugin timeout must not fail the analysis: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("the per-plugin timeout was not enforced: %s", elapsed)
	}
	byLogical := map[string]PluginResult{}
	for _, p := range a.Plugins {
		byLogical[p.Logical] = p
	}
	psx := byLogical["psxview"]
	if psx.Status != StatusFailed || !strings.Contains(strings.ToLower(psx.Error), "timed out") {
		t.Errorf("psxview = %+v, want a recorded timeout", psx)
	}
	if p := byLogical["hollowprocesses"]; p.Status != StatusOK {
		t.Errorf("the sweep stopped after a plugin timeout: hollowprocesses = %+v", p)
	}
	if p := byLogical["hivelist"]; p.Status != StatusOK {
		t.Errorf("the last plugin did not run after a plugin timeout: %+v", p)
	}
}

func TestCollect_TotalBudgetIsHonouredAndRemainingPluginsAreRecorded(t *testing.T) {
	doc := allPluginsDoc()
	doc["windows.pslist.PsList"] = map[string]any{"__sleep": 3}
	r, img := fakeImage(t, doc)
	// Run serially here so the single sleeping plugin consumes the entire sweep
	// budget; parallel worker concurrency and cancellation are tested separately.
	r.cfg.Workers = 1
	r.cfg.PluginTimeout = 5 * time.Second
	r.cfg.Timeout = 500 * time.Millisecond
	start := time.Now()
	a, err := Collect(context.Background(), r, img, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("exhausting the analysis budget must be recorded, not returned as a failure: %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("the total budget was not enforced: %s", elapsed)
	}
	if len(a.Plugins) != len(wantPluginOrder) {
		t.Fatalf("%d plugin results, want %d: every plugin must be accounted for", len(a.Plugins), len(wantPluginOrder))
	}
	byLogical := map[string]PluginResult{}
	for _, p := range a.Plugins {
		byLogical[p.Logical] = p
	}
	if p := byLogical["pslist"]; p.Status != StatusFailed || !strings.Contains(strings.ToLower(p.Error), "budget") {
		t.Errorf("pslist = %+v, want a recorded budget exhaustion", p)
	}
	budgeted := 0
	for _, p := range a.Plugins {
		if p.Logical == "pslist" {
			continue
		}
		if p.Status == StatusFailed && strings.Contains(strings.ToLower(p.Error), "budget") {
			budgeted++
		}
	}
	if budgeted < 20 {
		t.Errorf("only %d plugins recorded as not run after the budget was spent", budgeted)
	}
}
