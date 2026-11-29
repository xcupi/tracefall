package model

import (
	"maps"
	"testing"
	"time"
)

// Change one object attribute at a time under an identical PID/time. These
// attributes belong to the memory observation, unlike renderer notes or source
// row numbers, which must remain irrelevant to identity.
func TestDedupHash_MemoryObjectAttributesRemainDistinct(t *testing.T) {
	for _, tc := range []struct {
		name, typ, field, a, b string
	}{
		{"region start", EventMemoryInjection, "start_vpn", "0x1000", "0x2000"},
		{"region end", EventMemoryInjection, "end_vpn", "0x1fff", "0x2fff"},
		{"service name", EventMemoryService, "service_name", "BITS", "Schedule"},
		{"service state", EventMemoryService, "state", "SERVICE_RUNNING", "SERVICE_STOPPED"},
		{"service start", EventMemoryService, "start_type", "SERVICE_AUTO_START", "SERVICE_DISABLED"},
		{"service type", EventMemoryService, "service_type", "SERVICE_WIN32_SHARE_PROCESS", "SERVICE_WIN32_OWN_PROCESS"},
		{"service dll", EventMemoryService, "dll", `C:\Windows\a.dll`, `C:\Windows\b.dll`},
		{"service registry binary", EventMemoryService, "binary_registry", `C:\a.exe`, `C:\b.exe`},
		{"connection local port", EventNetworkConnection, "local_port", "51000", "51001"},
		{"connection protocol", EventNetworkConnection, "protocol", "TCPv4", "UDPv4"},
		{"connection state", EventNetworkConnection, "state", "ESTABLISHED", "CLOSED"},
		{"listener local port", EventNetworkListener, "local_port", "135", "445"},
		{"listener protocol", EventNetworkListener, "protocol", "TCPv4", "UDPv4"},
		{"file content sha256", EventMemoryFileContent, "sha256", "aaaa", "bbbb"},
		{"file content cache", EventMemoryFileContent, "memory_cache", "DataSectionObject", "ImageSectionObject"},
		{"file content file object offset", EventMemoryFileContent, "file_object_offset", "0x1000", "0x2000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Event{EventType: tc.typ, ArtifactType: ArtifactMemoryAnalysis, PID: 600,
				Timestamp: time.Date(2024, 7, 15, 7, 0, 8, 0, time.UTC), Extra: map[string]string{tc.field: tc.a}}
			b := a
			b.Extra = map[string]string{tc.field: tc.b}
			if a.ComputeDedupHash() == b.ComputeDedupHash() {
				t.Fatalf("different %s collapsed at the same snapshot time", tc.name)
			}
		})
	}
}

func TestDedupHash_MemoryLocalAddressesRemainDistinct(t *testing.T) {
	for _, typ := range []string{EventNetworkConnection, EventNetworkListener} {
		a := Event{EventType: typ, ArtifactType: ArtifactMemoryAnalysis, PID: 600,
			NetworkSource: "10.0.0.5", Timestamp: time.Date(2024, 7, 15, 7, 0, 8, 0, time.UTC)}
		b := a
		b.NetworkSource = "127.0.0.1"
		if a.ComputeDedupHash() == b.ComputeDedupHash() {
			t.Errorf("%s: sockets bound to different local addresses collapsed", typ)
		}
	}
}

func TestDedupHash_MemoryDuplicateIgnoresProvenanceAndRendererDetails(t *testing.T) {
	for _, typ := range []string{EventMemoryInjection, EventMemoryService, EventNetworkConnection, EventNetworkListener} {
		a := Event{EventType: typ, ArtifactType: ArtifactMemoryAnalysis, PID: 600,
			Timestamp: time.Date(2024, 7, 15, 7, 0, 8, 0, time.UTC), Extra: map[string]string{
				"start_vpn": "0x1000", "end_vpn": "0x1fff", "service_name": "BITS", "local_port": "135", "protocol": "TCPv4"}}
		b := a
		b.Extra = maps.Clone(a.Extra)
		b.CollectionID, b.SourceFileID, b.SourceReference = "another-collection", "another-file", "another-row"
		b.Parser, b.RawEvidenceID, b.Confidence = "another-renderer", "another-raw", 0.1
		b.Extra["notes"], b.Extra["disasm_head"], b.Extra["plugins"] = "different rendering", "different assembly", "different plugin version"
		if a.ComputeDedupHash() != b.ComputeDedupHash() {
			t.Errorf("%s: genuine recollection stopped deduplicating", typ)
		}
	}
}

func TestDedupHash_MemoryFixPreservesHistoricalNonMemoryIdentity(t *testing.T) {
	const beforeFix = "aac8e6520194e4192bdcd20aabe36a6bfbcd9d02a6f9bff86a159d67bd3adda1"
	a := sampleEvent()
	a.ArtifactType = ArtifactPrefetch // Windows Event Log hashes intentionally change.
	a.Extra = map[string]string{"start_vpn": "0x1000", "end_vpn": "0x1fff", "service_name": "BITS", "protocol": "TCPv4", "state": "CLOSED"}
	if got := a.ComputeDedupHash(); got != beforeFix {
		t.Fatalf("non-memory event hash changed: %s, want historical %s", got, beforeFix)
	}
	b := a
	b.Extra = map[string]string{"start_vpn": "0x2000", "service_name": "Schedule", "protocol": "UDPv4"}
	b.NetworkSource = "127.0.0.1"
	if b.ComputeDedupHash() != beforeFix {
		t.Fatal("memory-only attributes now affect non-memory evidence identity")
	}

	// NetworkConnection is also reused by packet captures. Pin that
	// historical non-Windows identity to protect both artifact guards.
	network := sampleEvent()
	network.ArtifactType = ArtifactNetworkCapture
	network.EventType, network.NetworkDest, network.NetworkDestPort = EventNetworkConnection, "203.0.113.77", 443
	network.NetworkSource = "10.0.0.5"
	network.Extra = map[string]string{"local_port": "51000", "protocol": "TCPv4", "state": "ESTABLISHED"}
	const historicalNetwork = "11a2b7a6b15bf24194d18eaaa52659e985141d8b99fc53f2da1ddacd88f7f305"
	if got := network.ComputeDedupHash(); got != historicalNetwork {
		t.Fatalf("non-memory network event changed identity: %s", got)
	}
}

func TestDedupHash_MemoryFileContentDistinctFilesAndIdenticalReimport(t *testing.T) {
	at := time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)
	base := Event{
		EventType:    EventMemoryFileContent,
		ArtifactType: ArtifactMemoryAnalysis,
		Host:         "WKSTN-042",
		Timestamp:    at,
		FilePath:     `\Tools\a.exe`,
		Extra: map[string]string{
			"sha256":             "abababababababababababababababababababababababababababababababab",
			"memory_cache":       "DataSectionObject",
			"file_object_offset": "0xfa8001234560",
			"observation":        "bytes read back from memory",
		},
	}

	// Same path, different memory cache section (DataSectionObject vs ImageSectionObject)
	// and different hash must NOT collapse.
	otherCache := base
	otherCache.Extra = maps.Clone(base.Extra)
	otherCache.Extra["memory_cache"] = "ImageSectionObject"
	otherCache.Extra["sha256"] = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	if base.ComputeDedupHash() == otherCache.ComputeDedupHash() {
		t.Fatal("two distinct memory file parts (DataSectionObject vs ImageSectionObject) collapsed to the same dedup hash")
	}

	// Different file path at the same snapshot time must NOT collapse.
	otherFile := base
	otherFile.FilePath = `\Tools\b.exe`
	if base.ComputeDedupHash() == otherFile.ComputeDedupHash() {
		t.Fatal("two distinct file_content_from_memory paths collapsed to the same dedup hash")
	}

	// Same path and cache but different kernel FILE_OBJECT offset must NOT collapse.
	otherObj := base
	otherObj.Extra = maps.Clone(base.Extra)
	otherObj.Extra["file_object_offset"] = "0xfa8009999990"
	if base.ComputeDedupHash() == otherObj.ComputeDedupHash() {
		t.Fatal("two distinct FILE_OBJECT offsets collapsed to the same dedup hash")
	}

	// Identical file re-imported in another collection with different provenance
	// and renderer notes MUST deduplicate to the same hash.
	reimport := base
	reimport.Extra = maps.Clone(base.Extra)
	reimport.CaseID = "case-2"
	reimport.CollectionID = "col-2"
	reimport.SourceFileID = "sf-2"
	reimport.RawEvidenceID = "raw-2"
	reimport.SourceReference = "windows.dumpfiles file 9 part 3"
	reimport.Confidence = 0.5
	reimport.Extra["observation"] = "different renderer note"
	reimport.Extra["indicators"] = "different indicator list"
	if base.ComputeDedupHash() != reimport.ComputeDedupHash() {
		t.Fatalf("identical file_content_from_memory re-import produced different dedup hashes:\nbase=%s\nreimport=%s",
			base.ComputeDedupHash(), reimport.ComputeDedupHash())
	}
}
