package report

import (
	"strings"
	"testing"
)

func TestRenderMemoryNoveltyExport_OnlyTheMemorySectionWithCaveat(t *testing.T) {
	data := MemoryNoveltyData{
		CaseName:         "CASE-EXAMPLE",
		MemoryCollection: "mem-1",
		DiskCollections:  []string{"disk-1"},
		GeneratedAt:      "2026-11-14T00:00:00Z",
		StatusCounts: []Count{
			{Name: "also_on_disk", N: 2},
			{Name: "memory_only", N: 3},
		},
		Items: []MemoryNoveltyItem{
			{Kind: "process", Title: "curl.exe", Time: "2026-10-21T09:05:40Z", EventIDs: "m1",
				Detail: "process image recovered from memory; no disk record within 2m"},
			{Kind: "string_indicator", Title: "not-in-disk<example>", EventIDs: "m2", Detail: "indicator"},
		},
	}
	out := string(RenderMemoryNoveltyExport(data))
	for _, want := range []string{
		"Temuan baru dari memory (tidak ada di disk)",
		"ada di memory saat akuisisi dan tidak ditemukan di bukti disk yang diimpor",
		"ketiadaan di disk bisa karena log terhapus/tidak dikumpulkan, bukan bukti tersembunyi",
		"curl.exe",
		"CASE-EXAMPLE",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("export lacks %q", want)
		}
	}
	if !strings.Contains(out, "not-in-disk&lt;example&gt;") {
		t.Errorf("item title was not HTML-escaped: %s", out)
	}
	if strings.Contains(out, "not-in-disk<example>") {
		t.Error("unescaped title reached the document")
	}
	// This document is the memory collection's export; it must not present
	// disk-side findings as its own.
	if strings.Contains(strings.ToLower(out), "disk report") {
		t.Error("memory export must not claim to be a disk report")
	}
}
