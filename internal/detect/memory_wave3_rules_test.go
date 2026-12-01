package detect

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestArtifactLSASSMinidumpFound(t *testing.T) {
	base := time.Date(2026, 6, 10, 14, 30, 0, 0, time.UTC)
	rule := artifactLSASSMinidumpFound{}

	events := []model.Event{
		// Positive 1: LSASS minidump match
		{
			ID: "md1", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-lsass-1",
			Host: "WKSTN-01.example.com", Timestamp: base,
			ArtifactType: "windows_minidump", EventType: eventMinidumpSummary,
			FilePath: `C:\Windows\Temp\debug.dmp`,
			Extra: map[string]string{
				"dump_format":           "MDMP",
				"os_major":              "10",
				"os_minor":              "0",
				"os_build":              "20348",
				"processor_arch":        "x64",
				"process_id":            "644",
				"module_count":          "118",
				"thread_count":          "12",
				"memory_region_count":   "310",
				"rwx_region_count":      "1",
				"lsass_signature_match": "true",
				"lsass_matched_modules": "lsasrv.dll,msv1_0.dll,kerberos.dll,wdigest.dll",
				"file_size_bytes":       "48234496",
			},
		},
		// Duplicate summary row for same source file -> must group with md1
		{
			ID: "md1b", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-lsass-1",
			Host: "WKSTN-01.example.com", Timestamp: base.Add(time.Second),
			ArtifactType: "windows_minidump", EventType: eventMinidumpSummary,
			FilePath: `C:\Windows\Temp\debug.dmp`,
			Extra: map[string]string{
				"process_id":            "644",
				"lsass_signature_match": "true",
				"lsass_matched_modules": "lsasrv.dll,msv1_0.dll,kerberos.dll",
			},
		},
		// Negative: normal application crash minidump (not LSASS)
		{
			ID: "md2", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-app-1",
			Host: "WKSTN-01.example.com", Timestamp: base,
			ArtifactType: "windows_minidump", EventType: eventMinidumpSummary,
			FilePath: `C:\ProgramData\App\crash.dmp`,
			Extra: map[string]string{
				"dump_format":           "MDMP",
				"process_id":            "4112",
				"module_count":          "45",
				"lsass_signature_match": "false",
				"lsass_matched_modules": "",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
		t.Errorf("severity/confidence = %s/%s, want critical/high", f.Severity, f.Confidence)
	}
	if len(f.Techniques) != 1 || f.Techniques[0] != "T1003.001" {
		t.Errorf("techniques = %v, want [T1003.001]", f.Techniques)
	}
	for _, want := range []string{`C:\Windows\Temp\debug.dmp`, "lsasrv.dll", "644", "2026-06-10T14:30:00Z"} {
		if !strings.Contains(f.Description, want) {
			t.Errorf("description missing %q: %s", want, f.Description)
		}
	}
	if len(f.SupportingEvents) != 2 {
		t.Errorf("supporting events = %d, want 2", len(f.SupportingEvents))
	}
}

func TestArtifactMinidumpAnomalousRegion(t *testing.T) {
	base := time.Date(2026, 6, 10, 15, 0, 0, 0, time.UTC)
	rule := artifactMinidumpAnomalousRegion{}

	events := []model.Event{
		// Dump 1: multiple private_rwx regions + suspicious_path module -> MUST group into 1 finding
		{
			ID: "r1", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-dmp-1",
			Host: "APP-01.example.com", Timestamp: base, FilePath: `C:\Dumps\proc1.dmp`,
			EventType: eventMinidumpMemoryRegion,
			Extra: map[string]string{
				"base_address":   "0x000001a400000000",
				"region_size":    "0x20000",
				"state":          "MEM_COMMIT",
				"protect":        "PAGE_EXECUTE_READWRITE",
				"memory_type":    "MEM_PRIVATE",
				"region_anomaly": "private_rwx",
			},
		},
		{
			ID: "r2", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-dmp-1",
			Host: "APP-01.example.com", Timestamp: base.Add(time.Second), FilePath: `C:\Dumps\proc1.dmp`,
			EventType: eventMinidumpMemoryRegion,
			Extra: map[string]string{
				"base_address":   "0x000001a400040000",
				"region_size":    "0x10000",
				"state":          "MEM_COMMIT",
				"protect":        "PAGE_EXECUTE_READWRITE",
				"memory_type":    "MEM_PRIVATE",
				"region_anomaly": "private_rwx",
			},
		},
		{
			ID: "m1", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-dmp-1",
			Host: "APP-01.example.com", Timestamp: base, FilePath: `C:\Dumps\proc1.dmp`,
			EventType: eventMinidumpModule,
			Extra: map[string]string{
				"module_name":     "loader.dll",
				"module_path":     `C:\Users\Public\loader.dll`,
				"suspicious_path": "true",
			},
		},
		// Dump 2: odsole70.dll + known LOLDriver + temp-path DLL -> 1 finding for dump 2
		{
			ID: "m2", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-dmp-2",
			Host: "SQL-01.example.com", Timestamp: base, FilePath: `C:\Dumps\sql.dmp`,
			EventType: eventMinidumpModule,
			Extra: map[string]string{
				"module_name":     "odsole70.dll",
				"module_path":     `C:\Program Files\Microsoft SQL Server\MSSQL\Binn\odsole70.dll`,
				"suspicious_path": "false",
			},
		},
		{
			ID: "m3", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-dmp-2",
			Host: "SQL-01.example.com", Timestamp: base, FilePath: `C:\Dumps\sql.dmp`,
			EventType: eventMinidumpModule,
			Extra: map[string]string{
				"module_name":     "RTCore64.sys",
				"module_path":     `C:\Windows\System32\drivers\RTCore64.sys`,
				"suspicious_path": "false",
			},
		},
		{
			ID: "m4", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-dmp-3",
			Host: "WKSTN-02.example.com", Timestamp: base, FilePath: `C:\Dumps\proc3.dmp`,
			EventType: eventMinidumpModule,
			Extra: map[string]string{
				"module_name":     "helper.dll",
				"module_path":     `C:\Windows\Temp\helper.dll`,
				"suspicious_path": "false",
			},
		},
		// Negatives: normal modules + unbacked_exec only -> 0 findings
		{
			ID: "n1", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-clean",
			Host: "CLEAN-01.example.com", Timestamp: base, FilePath: `C:\Dumps\clean.dmp`,
			EventType: eventMinidumpModule,
			Extra: map[string]string{
				"module_name":     "kernel32.dll",
				"module_path":     `C:\Windows\System32\kernel32.dll`,
				"suspicious_path": "false",
			},
		},
		{
			ID: "n2", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-clean",
			Host: "CLEAN-01.example.com", Timestamp: base, FilePath: `C:\Dumps\clean.dmp`,
			EventType: eventMinidumpMemoryRegion,
			Extra: map[string]string{
				"base_address":   "0x0000020000000000",
				"protect":        "PAGE_EXECUTE_READ",
				"region_anomaly": "unbacked_exec",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("finding %q severity/confidence = %s/%s, want high/high", f.Title, f.Severity, f.Confidence)
		}
	}
}

func TestMemoryRogueRootCertificate(t *testing.T) {
	base := time.Date(2026, 6, 10, 16, 0, 0, 0, time.UTC)
	rule := memoryRogueRootCertificate{}

	events := []model.Event{
		// Positive 1: Burp proxy interception CA in Root store
		{
			ID: "c1", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-10.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":            "Root",
				"subject":          "CN=PortSwigger CA, OU=PortSwigger CA, O=PortSwigger",
				"issuer":           "CN=PortSwigger CA, OU=PortSwigger CA, O=PortSwigger",
				"thumbprint":       "11223344556677889900AABBCCDDEEFF00112233",
				"key_path":         `HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates\11223344`,
				"certificate_name": "PortSwigger CA",
				"self_signed":      "true",
			},
		},
		// Positive 2: Custom self-signed CA in AuthRoot
		{
			ID: "c2", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-10.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":            "AuthRoot",
				"subject":          "CN=Phantom Interception RootCA",
				"issuer":           "CN=Phantom Interception RootCA",
				"thumbprint":       "AABBCCDDEEFF00112233445566778899AABBCCDD",
				"key_path":         `HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates\AABBCCDD`,
				"certificate_name": "Phantom Interception RootCA",
				"self_signed":      "true",
			},
		},
		// Positive 3: Unknown custom Root CA in TrustedPublisher
		{
			ID: "c3", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-11.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":       "TrustedPublisher",
				"subject":     "CN=Example Shadow Signer",
				"issuer":      "CN=Example Shadow Signer",
				"thumbprint":  "FFEEDDCCBBAA99887766554433221100FFEEDDCC",
				"self_signed": "false",
			},
		},
		// Negative 1: Built-in Microsoft Root CA (self-signed, MUST be allowlisted)
		{
			ID: "cn1", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-10.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":       "Root",
				"subject":     "CN=Microsoft Root Certificate Authority 2011",
				"issuer":      "CN=Microsoft Root Certificate Authority 2011",
				"thumbprint":  "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
				"self_signed": "true",
			},
		},
		// Negative 2: DigiCert public Root CA
		{
			ID: "cn2", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-10.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":       "Root",
				"subject":     "CN=DigiCert Global Root G2",
				"issuer":      "CN=DigiCert Global Root G2",
				"self_signed": "true",
			},
		},
		// Negative 3: Let's Encrypt / ISRG Root X1
		{
			ID: "cn3", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-10.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":       "AuthRoot",
				"subject":     "CN=ISRG Root X1, O=Internet Security Research Group",
				"issuer":      "CN=ISRG Root X1, O=Internet Security Research Group",
				"self_signed": "true",
			},
		},
		// Negative 4: Certificate in Disallowed or Personal (My) store -> NOT trusted Root
		{
			ID: "cn4", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-10.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":       "Disallowed",
				"subject":     "CN=Untrusted Test Proxy",
				"issuer":      "CN=Untrusted Test Proxy",
				"self_signed": "true",
			},
		},
		{
			ID: "cn5", CaseID: "case-w3", CollectionID: "col-1", Host: "WKSTN-10.example.com",
			Timestamp: base, EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":       "My",
				"subject":     "CN=localhost",
				"issuer":      "CN=localhost",
				"self_signed": "true",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("finding %q severity/confidence = %s/%s, want high/high", f.Title, f.Severity, f.Confidence)
		}
		if len(f.Techniques) != 1 || f.Techniques[0] != "T1553.004" {
			t.Errorf("unexpected techniques: %v", f.Techniques)
		}
	}
}

func TestMemoryDeletedMFTExecutable(t *testing.T) {
	base := time.Date(2026, 6, 10, 17, 0, 0, 0, time.UTC)
	rule := memoryDeletedMFTExecutable{}

	events := []model.Event{
		// Positive A1 & A2: Deleted exe + deleted dmp on same host -> grouped into 1 finding
		{
			ID: "mft1", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base, EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "48120",
				"file_name":     `C:\Users\Public\stage_tool.exe`,
				"record_type":   "FILE",
				"in_use":        "false",
				"is_ads":        "false",
			},
		},
		{
			ID: "mft2", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base.Add(time.Minute), EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "48125",
				"file_name":     `C:\Windows\Temp\memdump.dmp`,
				"record_type":   "deleted_file",
				"in_use":        "false",
				"is_ads":        "false",
			},
		},
		// Positive B: Suspicious non-benign ADS
		{
			ID: "mft3", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base, EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "51200",
				"file_name":     `C:\Users\alice\Documents\notes.txt`,
				"record_type":   "FILE",
				"in_use":        "true",
				"is_ads":        "true",
				"ads_name":      "hidden_payload.exe",
			},
		},
		// Negatives: benign ADS, Windows Update / WinSxS / Chrome cache noise, active exe, deleted txt
		{
			ID: "mftn1", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base, EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "60001",
				"file_name":     `C:\Users\alice\Downloads\report.pdf`,
				"in_use":        "true",
				"is_ads":        "true",
				"ads_name":      "Zone.Identifier",
			},
		},
		{
			ID: "mftn2", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base, EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "60002",
				"file_name":     `C:\Windows\SoftwareDistribution\Download\patch.exe`,
				"in_use":        "false",
				"is_ads":        "false",
			},
		},
		{
			ID: "mftn3", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base, EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "60003",
				"file_name":     `C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Cache\temp.dll`,
				"in_use":        "false",
				"is_ads":        "false",
			},
		},
		{
			ID: "mftn4", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base, EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "60004",
				"file_name":     `C:\Windows\System32\notepad.exe`,
				"in_use":        "true",
				"is_ads":        "false",
			},
		},
		{
			ID: "mftn5", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-05.example.com",
			Timestamp: base, EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "60005",
				"file_name":     `C:\Users\alice\temp_notes.txt`,
				"in_use":        "false",
				"is_ads":        "false",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	var sawDeleted, sawADS bool
	for _, f := range fs {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("finding %q severity/confidence = %s/%s, want high/high", f.Title, f.Severity, f.Confidence)
		}
		if strings.Contains(f.Title, "deleted") {
			sawDeleted = true
			if len(f.SupportingEvents) != 2 {
				t.Errorf("deleted group supporting events = %d, want 2", len(f.SupportingEvents))
			}
		}
		if strings.Contains(f.Title, "Alternate Data Stream") {
			sawADS = true
			if !strings.Contains(f.Description, "hidden_payload.exe") {
				t.Errorf("ADS finding missing stream name: %s", f.Description)
			}
		}
	}
	if !sawDeleted || !sawADS {
		t.Fatalf("expected both deleted_executable and suspicious_ads findings, got deleted=%v ads=%v", sawDeleted, sawADS)
	}
}

func TestMemoryPagefileSuspiciousArtifact(t *testing.T) {
	base := time.Date(2026, 6, 10, 18, 0, 0, 0, time.UTC)
	rule := memoryPagefileSuspiciousArtifact{}

	events := []model.Event{
		// Positive 1: YARA match in pagefile (duplicated twice -> 1 HIGH finding)
		{
			ID: "pf1", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-pf1",
			Host: "WKSTN-20.example.com", Timestamp: base, EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_pagefile",
				"indicator_kind": "yara_match",
				"rule_name":      "Synthetic_Beacon_Stage",
				"indicator":      "Synthetic_Beacon_Stage",
				"snippet":        "beacon_config host=198.51.100.42",
				"byte_offset":    "0x4012000",
				"claim_scope":    "swapped_memory_page_presence",
			},
		},
		{
			ID: "pf1b", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-pf1",
			Host: "WKSTN-20.example.com", Timestamp: base.Add(time.Second), EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_pagefile",
				"indicator_kind": "yara_match",
				"rule_name":      "Synthetic_Beacon_Stage",
				"indicator":      "Synthetic_Beacon_Stage",
				"snippet":        "beacon_config host=198.51.100.42",
				"byte_offset":    "0x8024000",
				"claim_scope":    "swapped_memory_page_presence",
			},
		},
		// Positive 2: Cloud IMDS in hiberfil (HIGH + secret token MUST be redacted)
		{
			ID: "pf2", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-hiber1",
			Host: "EC2-09.example.com", Timestamp: base, EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_hiberfil",
				"indicator_kind": "cloud_imds",
				"indicator":      "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
				"snippet":        "curl -H 'Authorization: Bearer SECRET_PF_TOKEN_77777' http://169.254.169.254/latest/meta-data/iam/security-credentials/",
				"byte_offset":    "0x120050",
				"claim_scope":    "hibernation_file_presence",
			},
		},
		// Positive 3: Command fragment in pagefile (MEDIUM + password redacted)
		{
			ID: "pf3", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-pf1",
			Host: "WKSTN-20.example.com", Timestamp: base, EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_pagefile",
				"indicator_kind": "command_fragment",
				"indicator":      "powershell -enc",
				"snippet":        "net use \\\\198.51.100.5\\admin$ /user:admin /password:TopSecretPass99!",
				"byte_offset":    "0x900100",
				"claim_scope":    "swapped_memory_page_presence",
			},
		},
		// Positive 4: macOS encrypted DMG header in swapfile (MEDIUM)
		{
			ID: "pf4", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-macswap1",
			Host: "MACBOOK-01.example.com", Timestamp: base, EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "macos_swapfile",
				"indicator_kind": "encrypted_dmg_header",
				"indicator":      "encrcdsa",
				"snippet":        "encrcdsa header at swap page",
				"byte_offset":    "0x1004000",
				"claim_scope":    "macos_vm_swap_presence",
			},
		},
		// Negatives: generic URL and PE header alone -> MUST NOT fire
		{
			ID: "pfn1", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-pf1",
			Host: "WKSTN-20.example.com", Timestamp: base, EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_pagefile",
				"indicator_kind": "url",
				"indicator":      "https://www.example.com/index.html",
				"claim_scope":    "swapped_memory_page_presence",
			},
		},
		{
			ID: "pfn2", CaseID: "case-w3", CollectionID: "col-1", SourceFileID: "sf-pf1",
			Host: "WKSTN-20.example.com", Timestamp: base, EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_pagefile",
				"indicator_kind": "pe_header",
				"indicator":      "MZ",
				"claim_scope":    "swapped_memory_page_presence",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 4 {
		t.Fatalf("got %d findings, want 4: %+v", len(fs), fs)
	}
	byKind := map[string]model.Finding{}
	for _, f := range fs {
		for _, k := range []string{"yara_match", "cloud_imds", "command_fragment", "encrypted_dmg_header"} {
			if strings.Contains(f.Title, k) {
				byKind[k] = f
			}
		}
		if strings.Contains(f.Description, "SECRET_PF_TOKEN_77777") || strings.Contains(f.Description, "TopSecretPass99!") {
			t.Errorf("secret leaked unredacted in pagefile finding: %s", f.Description)
		}
	}
	if byKind["yara_match"].Severity != model.SeverityHigh || !strings.Contains(byKind["yara_match"].Description, "swapped_memory_page_presence") {
		t.Errorf("unexpected yara_match finding: %+v", byKind["yara_match"])
	}
	if len(byKind["yara_match"].SupportingEvents) != 2 {
		t.Errorf("expected yara_match duplicates to group into 2 supporting events, got %d", len(byKind["yara_match"].SupportingEvents))
	}
	if byKind["cloud_imds"].Severity != model.SeverityHigh || !strings.Contains(byKind["cloud_imds"].Description, "hibernation_file_presence") {
		t.Errorf("unexpected cloud_imds finding: %+v", byKind["cloud_imds"])
	}
	if byKind["command_fragment"].Severity != model.SeverityMedium {
		t.Errorf("command_fragment severity = %q, want medium", byKind["command_fragment"].Severity)
	}
	if byKind["encrypted_dmg_header"].Severity != model.SeverityMedium || !strings.Contains(byKind["encrypted_dmg_header"].Description, "macos_vm_swap_presence") {
		t.Errorf("unexpected encrypted_dmg_header finding: %+v", byKind["encrypted_dmg_header"])
	}
}

func TestMemoryCredPostureAnomaly(t *testing.T) {
	base := time.Date(2026, 6, 10, 19, 0, 0, 0, time.UTC)
	rule := memoryCredPostureAnomaly{}

	// Synthetic dummy 32-hex value to ensure raw hash-like strings are never emitted.
	dummyHexHash := "0123456789abcdef0123456789abcdef"

	events := []model.Event{
		// Positive 1: Duplicate NT hash reuse -> HIGH
		{
			ID: "cp1", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-10.example.com",
			Timestamp: base, EventType: eventMemoryCredPosture,
			Extra: map[string]string{
				"audit_source":               "hashdump",
				"account_count":              "6",
				"active_nt_hash_count":       "4",
				"lm_hash_count":              "0",
				"duplicate_nt_hash_groups":   "1",
				"duplicate_nt_hash_accounts": "Administrator,support_bak," + dummyHexHash,
				"hidden_dollar_accounts":     "0",
				"hashes_redacted":            "true",
			},
		},
		// Positive 2: Legacy LM hash only -> MEDIUM
		{
			ID: "cp2", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-11.example.com",
			Timestamp: base, EventType: eventMemoryCredPosture,
			Extra: map[string]string{
				"audit_source":             "hashdump",
				"account_count":            "4",
				"active_nt_hash_count":     "2",
				"lm_hash_count":            "2",
				"duplicate_nt_hash_groups": "0",
				"hidden_dollar_accounts":   "0",
				"hashes_redacted":          "true",
			},
		},
		// Positive 3: Hidden '$' local account -> HIGH
		{
			ID: "cp3", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-12.example.com",
			Timestamp: base, EventType: eventMemoryCredPosture,
			Extra: map[string]string{
				"audit_source":             "cachedump",
				"account_count":            "5",
				"active_nt_hash_count":     "3",
				"lm_hash_count":            "0",
				"duplicate_nt_hash_groups": "0",
				"hidden_dollar_accounts":   "helpdesk$",
				"hashes_redacted":          "true",
			},
		},
		// Negative: Clean credential posture with 0 anomalies -> 0 findings
		{
			ID: "cpn1", CaseID: "case-w3", CollectionID: "col-1", Host: "SRV-13.example.com",
			Timestamp: base, EventType: eventMemoryCredPosture,
			Extra: map[string]string{
				"audit_source":             "hashdump",
				"account_count":            "5",
				"active_nt_hash_count":     "3",
				"lm_hash_count":            "0",
				"duplicate_nt_hash_groups": "0",
				"hidden_dollar_accounts":   "0",
				"hashes_redacted":          "true",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}

	var sawDup, sawLM, sawHidden bool
	for _, f := range fs {
		if strings.Contains(f.Description, dummyHexHash) {
			t.Errorf("raw hash-like token leaked in description: %s", f.Description)
		}
		if !strings.Contains(strings.ToLower(f.Description), "redacted at parse time") {
			t.Errorf("description must explicitly note hashes were redacted at parse time: %s", f.Description)
		}
		switch {
		case strings.Contains(f.Description, "SRV-10.example.com"):
			sawDup = true
			if f.Severity != model.SeverityHigh {
				t.Errorf("duplicate hash severity = %q, want high", f.Severity)
			}
		case strings.Contains(f.Description, "SRV-11.example.com"):
			sawLM = true
			if f.Severity != model.SeverityMedium {
				t.Errorf("LM hash only severity = %q, want medium", f.Severity)
			}
		case strings.Contains(f.Description, "SRV-12.example.com"):
			sawHidden = true
			if f.Severity != model.SeverityHigh {
				t.Errorf("hidden '$' account severity = %q, want high", f.Severity)
			}
		}
	}
	if !sawDup || !sawLM || !sawHidden {
		t.Fatalf("missing expected cred posture findings: dup=%v lm=%v hidden=%v", sawDup, sawLM, sawHidden)
	}
}

func TestMemoryWave3Rules_ZeroTimestampsInputsAndCatalogBands(t *testing.T) {
	// One undated (zero timestamp) positive event for every Wave 3 rule,
	// exercising both base and escalated severity levels where applicable.
	events := []model.Event{
		{
			ID: "w3u1", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z1",
			Host: "H1.example.com", FilePath: `C:\Temp\lsass_copy.dmp`,
			EventType: eventMinidumpSummary,
			Extra: map[string]string{
				"process_id":            "644",
				"lsass_signature_match": "true",
				"lsass_matched_modules": "lsasrv.dll,msv1_0.dll,kerberos.dll",
			},
		},
		{
			ID: "w3u2", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z2",
			Host: "H1.example.com", FilePath: `C:\Temp\proc.dmp`,
			EventType: eventMinidumpMemoryRegion,
			Extra: map[string]string{
				"base_address":   "0x0000010000000000",
				"region_size":    "0x10000",
				"protect":        "PAGE_EXECUTE_READWRITE",
				"region_anomaly": "private_rwx",
			},
		},
		{
			ID: "w3u3", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z3",
			Host:      "H1.example.com",
			EventType: eventMemoryCertificate,
			Extra: map[string]string{
				"store":       "Root",
				"subject":     "CN=Synthetic MitmProxy Root",
				"issuer":      "CN=Synthetic MitmProxy Root",
				"self_signed": "true",
			},
		},
		{
			ID: "w3u4", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z4",
			Host:      "H1.example.com",
			EventType: eventMemoryMFTEntry,
			Extra: map[string]string{
				"record_number": "1001",
				"file_name":     `C:\Users\Public\runner.exe`,
				"in_use":        "false",
				"is_ads":        "false",
			},
		},
		{
			ID: "w3u5a", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z5",
			Host:      "H1.example.com",
			EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_pagefile",
				"indicator_kind": "command_fragment",
				"indicator":      "powershell -nop",
				"snippet":        "powershell -nop -w hidden",
				"claim_scope":    "swapped_memory_page_presence",
			},
		},
		{
			ID: "w3u5b", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z5",
			Host:      "H1.example.com",
			EventType: eventPagefileIndicator,
			Extra: map[string]string{
				"source_kind":    "windows_pagefile",
				"indicator_kind": "yara_match",
				"rule_name":      "Synthetic_Implant",
				"claim_scope":    "swapped_memory_page_presence",
			},
		},
		{
			ID: "w3u6a", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z6",
			Host:      "H1.example.com",
			EventType: eventMemoryCredPosture,
			Extra: map[string]string{
				"audit_source":             "hashdump",
				"account_count":            "3",
				"lm_hash_count":            "1",
				"duplicate_nt_hash_groups": "0",
				"hidden_dollar_accounts":   "0",
			},
		},
		{
			ID: "w3u6b", CaseID: "case-zero", CollectionID: "col-z", SourceFileID: "sf-z7",
			Host:      "H2.example.com",
			EventType: eventMemoryCredPosture,
			Extra: map[string]string{
				"audit_source":             "hashdump",
				"account_count":            "4",
				"lm_hash_count":            "0",
				"duplicate_nt_hash_groups": "1",
				"hidden_dollar_accounts":   "0",
			},
		},
	}

	rank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	src := model.SliceSource(events)
	for _, r := range memoryWave3Rules() {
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
