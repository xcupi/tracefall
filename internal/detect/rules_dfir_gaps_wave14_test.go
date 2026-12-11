package detect

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestDFIRGapWave14_CachedDomainAdminAndAutoLogon(t *testing.T) {
	ts := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	r := cachedDomainAdminCredentialRule{}
	dcc2Sentinel := "$DCC2$10240#Administrator#00112233445566778899aabbccddeeff"

	events := []model.Event{
		{
			ID: "e1", CaseID: "c1", Host: "WS01", User: `CORP.EXAMPLE\Administrator`, Timestamp: ts,
			EventType: model.EventCachedDomainLogon, ArtifactType: model.ArtifactCachedDomainLogon,
			RegistryPath: `HKLM\SECURITY\Cache\NL$1`,
			Extra: map[string]string{
				"cache_slot":        "NL$1",
				"account_name":      "Administrator",
				"dns_domain_name":   "CORP.EXAMPLE",
				"user_rid":          "500",
				"privileged_groups": "Domain Admins (512), Enterprise Admins (519)",
				"dcc2_hash_status":  "decoded",
				"dcc2_hash":         dcc2Sentinel,
			},
		},
		{
			ID: "e2", CaseID: "c1", Host: "WS01", User: `CORP.EXAMPLE\j.ops`, Timestamp: ts,
			EventType: model.EventCachedDomainLogon, ArtifactType: model.ArtifactCachedDomainLogon,
			RegistryPath: `HKLM\SECURITY\Cache\NL$2`,
			Extra: map[string]string{
				"cache_slot":        "NL$2",
				"account_name":      "j.ops",
				"dns_domain_name":   "CORP.EXAMPLE",
				"user_rid":          "1104",
				"privileged_groups": "Domain Admins (512)",
				"dcc2_hash_status":  "decoded",
				"dcc2_hash":         "$DCC2$10240#j.ops#11112222333344445555666677778888",
			},
		},
		// Second cache slot for the same privileged account -> must consolidate with e2.
		{
			ID: "e2b", CaseID: "c1", Host: "WS01", User: `CORP.EXAMPLE\j.ops`, Timestamp: ts.Add(time.Hour),
			EventType: model.EventCachedDomainLogon, ArtifactType: model.ArtifactCachedDomainLogon,
			RegistryPath: `HKLM\SECURITY\Cache\NL$4`,
			Extra: map[string]string{
				"cache_slot":        "NL$4",
				"account_name":      "j.ops",
				"dns_domain_name":   "CORP.EXAMPLE",
				"user_rid":          "1104",
				"privileged_groups": "Domain Admins (512)",
				"dcc2_hash_status":  "decoded",
				"dcc2_hash":         "$DCC2$10240#j.ops#11112222333344445555666677778888",
			},
		},
		// Regular non-admin domain user -> must NOT alert.
		{
			ID: "e3", CaseID: "c1", Host: "WS01", User: `CORP.EXAMPLE\a.user`, Timestamp: ts,
			EventType: model.EventCachedDomainLogon, ArtifactType: model.ArtifactCachedDomainLogon,
			RegistryPath: `HKLM\SECURITY\Cache\NL$3`,
			Extra: map[string]string{
				"cache_slot":       "NL$3",
				"account_name":     "a.user",
				"dns_domain_name":  "CORP.EXAMPLE",
				"user_rid":         "1109",
				"dcc2_hash_status": "decoded",
			},
		},
		// Empty DefaultPassword placeholder -> must NOT alert.
		{
			ID: "e4", CaseID: "c1", Host: "WS01", Timestamp: ts,
			EventType: model.EventLSASecretInventory, ArtifactType: model.ArtifactCachedDomainLogon,
			RegistryPath: `HKLM\SECURITY\Policy\Secrets\DefaultPassword`,
			Extra: map[string]string{
				"lsa_secret_kind":  "autologon_password",
				"secret_populated": "false",
			},
		},
		// Populated DefaultPassword -> Medium alert.
		{
			ID: "e5", CaseID: "c1", Host: "WS02", Timestamp: ts,
			EventType: model.EventLSASecretInventory, ArtifactType: model.ArtifactCachedDomainLogon,
			RegistryPath: `HKLM\SECURITY\Policy\Secrets\DefaultPassword`,
			Extra: map[string]string{
				"lsa_secret_kind":  "autologon_password",
				"secret_populated": "true",
			},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3 (2 high tier-0 cached creds + 1 medium autologon)", len(got))
	}
	for _, f := range got {
		blob, _ := json.Marshal(f)
		if strings.Contains(string(blob), dcc2Sentinel) || strings.Contains(string(blob), "$DCC2$") {
			t.Fatalf("SECURITY VIOLATION: DCC2 hash leaked into finding: %s", string(blob))
		}
	}
}

func TestDFIRGapWave14_AnomalousSUIDBinary(t *testing.T) {
	r := linuxAnomalousSUIDBinaryRule{}
	events := []model.Event{
		{
			ID: "s1", CaseID: "c1", Host: "app01", EventType: model.EventLinuxLiveMetadata,
			FilePath: "/tmp/rootshell",
			Extra: map[string]string{
				"live_kind":    "suid_binary",
				"suid_anomaly": "writable_or_unusual_path",
				"source_file":  "catscale_out/Misc/app01-20260215-0830-Setuid-Setguid-tools.txt",
			},
		},
		{
			ID: "s2", CaseID: "c1", Host: "app01", EventType: model.EventLinuxLiveMetadata,
			FilePath: "/usr/bin/python3",
			Extra: map[string]string{
				"live_kind":    "suid_binary",
				"suid_anomaly": "shell_or_gtfobin_suid",
			},
		},
		// Non-SUID metadata -> ignored.
		{
			ID: "s3", CaseID: "c1", Host: "app01", EventType: model.EventLinuxLiveMetadata,
			Extra: map[string]string{"live_kind": "kernel_module", "module_name": "ext4"},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh {
			t.Errorf("expected high severity for %+v", f)
		}
	}
}

func TestDFIRGapWave14_CatalogCoverage(t *testing.T) {
	for _, r := range dfirGapWave14Rules() {
		if _, ok := DocFor(r.ID()); !ok {
			t.Errorf("Wave 14 rule %q missing from catalog.go", r.ID())
		}
	}
}
