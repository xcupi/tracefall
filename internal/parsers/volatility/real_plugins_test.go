package volatility

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

// This test maps the JSON that Volatility 3 printed for a local sparse image.
// It is skipped unless TRACEFALL_REAL_PLUGIN_JSON_DIR names the directory
// those exports were written to; it does not read the image itself. The point
// is what an incomplete image must NOT produce: sessions and getsids print
// nothings there, and nothings must not become events.
func TestRealSparsePluginJSON_MapsOnlyWhatThePluginsSaid(t *testing.T) {
	dir := os.Getenv("TRACEFALL_REAL_PLUGIN_JSON_DIR")
	if dir == "" {
		t.Skip("set TRACEFALL_REAL_PLUGIN_JSON_DIR to the directory of real plugin JSON exports to run")
	}
	load := func(file, logical, plugin string) (memory.PluginResult, bool) {
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return memory.PluginResult{}, false
		}
		rows, err := memory.ParseRows(raw)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		return memory.PluginResult{Logical: logical, Plugin: plugin, Status: memory.StatusOK, Rows: rows}, true
	}
	a := baseAnalysis()
	a.Plugins = nil
	names := []struct{ file, logical, plugin string }{
		{"PsList.json", "pslist", "windows.pslist.PsList"},
		{"PsXView.json", "psxview", "windows.malware.psxview.PsXView"},
		{"PebMasquerade.json", "pebmasquerade", "windows.malware.pebmasquerade.PebMasquerade"},
		{"Sessions.json", "sessions", "windows.sessions.Sessions"},
		{"GetSIDs.json", "getsids", "windows.getsids.GetSIDs"},
		{"Privs.json", "privileges", "windows.privileges.Privs"},
		{"HiveList.json", "hivelist", "windows.registry.hivelist.HiveList"},
	}
	loaded := 0
	for _, n := range names {
		if pr, ok := load(n.file, n.logical, n.plugin); ok {
			a.Plugins = append(a.Plugins, pr)
			loaded++
		}
	}
	if loaded == 0 {
		t.Fatalf("no plugin JSON found in %s", dir)
	}
	evs := parseAll(t, a)
	byTypeCount := map[string]int{}
	for _, e := range evs {
		byTypeCount[e.EventType]++
	}
	if byTypeCount[EventMemoryPsXView] == 0 {
		t.Error("the real psxview rows produced no events")
	}
	// These were the real empty shapes. Any event here would be invented.
	for _, typ := range []string{EventMemorySession, EventMemoryProcessSIDs, EventMemoryMasquerade, EventMemoryHive} {
		if n := byTypeCount[typ]; n != 0 {
			t.Errorf("%s: %d events from rows the plugin could not populate", typ, n)
		}
	}
	var hiddenFindings int
	for _, e := range evs {
		if e.EventType == EventMemoryPsXView && e.Extra["pslist"] == "false" && e.Extra["psscan"] == "true" {
			hiddenFindings++
		}
	}
	if hiddenFindings == 0 {
		t.Error("psxview reported no pool-only processes, so this check would be vacuous")
	}
	// The rule side: without a readable pslist, none of those rows may become
	// a hidden-process finding. That is asserted in internal/detect; here we
	// only pin that no process event claims pslist was read.
	// The real pslist exported two rows with no ImageFileName and no
	// CreateTime. They are not processes the parser can place, so no
	// process event may come from them — and the hidden-process rule
	// therefore has no readable pslist to compare against.
	if procs := byType(evs, model.EventProcessCreate); len(procs) != 0 {
		t.Errorf("%d process events from pslist rows that carry no name or create time", len(procs))
	}
	for _, e := range byType(evs, model.EventProcessCreate) {
		if e.Extra["memory_source"] == "pslist" {
			t.Error("a pslist-sourced process event exists, so the image's active list was readable after all")
		}
	}
}
