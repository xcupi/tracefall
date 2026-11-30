package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestNetworkWave2Rules(t *testing.T) {
	// 1. Cleartext FTP upload + risky SMTP attachment
	rFTP := networkCleartextProtocolOrFTPExfilRule{}
	f1 := rFTP.Evaluate([]model.Event{
		{
			ID:              "ftp-1",
			CaseID:          "c1",
			EventType:       model.EventNetworkFileTransfer,
			User:            "backup",
			FilePath:        "ntds.dit.7z",
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "198.51.100.30",
			NetworkDestPort: 21,
			Extra:           map[string]string{"application": "ftp", "ftp_command": "STOR", "ftp_arg": "ntds.dit.7z"},
		},
		{
			ID:            "smtp-1",
			CaseID:        "c1",
			EventType:     model.EventNetworkConnection,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "198.51.100.25",
			Extra:         map[string]string{"application": "smtp", "smtp_attachment": "payload.ps1", "smtp_mailfrom": "a@corp.local"},
		},
	})
	if len(f1) != 2 || f1[0].Severity != model.SeverityHigh || f1[1].Severity != model.SeverityHigh {
		t.Fatalf("expected 2 HIGH cleartext FTP/SMTP findings, got %+v", f1)
	}

	// 2. ARP Spoofing + ICMP Tunneling
	rInfra := networkICMPTunnelingOrARPSpoofRule{}
	f2 := rInfra.Evaluate([]model.Event{
		{
			ID:            "arp-1",
			CaseID:        "c1",
			EventType:     model.EventNetworkConnection,
			NetworkSource: "10.0.0.1",
			NetworkDest:   "10.0.0.5",
			Extra:         map[string]string{"application": "arp", "arp_conflict": "true", "arp_mac": "de:ad:be:ef:00:01", "arp_previous_mac": "00:11:22:33:44:55"},
		},
		{
			ID:            "icmp-1",
			CaseID:        "c1",
			EventType:     model.EventNetworkConnection,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "198.51.100.88",
			Extra:         map[string]string{"application": "icmp", "icmp_echo_requests": "12", "icmp_max_payload": "300", "icmp_total_bytes": "3600", "icmp_unique_payloads": "10"},
		},
	})
	if len(f2) != 2 || f2[0].Severity != model.SeverityHigh || f2[1].Severity != model.SeverityHigh {
		t.Fatalf("expected 2 HIGH ARP/ICMP findings, got %+v", f2)
	}

	// 3. DCE/RPC DRSUAPI DCSync (CRITICAL) + SVCCTL CreateService (HIGH)
	rRPC := networkDCERPCLateralOrDCSyncWireRule{}
	f3 := rRPC.Evaluate([]model.Event{
		{
			ID:            "rpc-1",
			CaseID:        "c1",
			EventType:     model.EventNetworkConnection,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "10.0.0.10",
			Extra:         map[string]string{"application": "dcerpc", "dcerpc_interface": "DRSUAPI", "dcerpc_operation": "IDL_DRSGetNCChanges"},
		},
		{
			ID:            "rpc-2",
			CaseID:        "c1",
			EventType:     model.EventNetworkConnection,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "10.0.0.12",
			Extra:         map[string]string{"application": "dcerpc", "dcerpc_interface": "SVCCTL", "dcerpc_operation": "RCreateServiceW"},
		},
	})
	if len(f3) != 2 || f3[0].Severity != model.SeverityCritical || f3[1].Severity != model.SeverityHigh {
		t.Fatalf("expected CRITICAL DRSUAPI + HIGH SVCCTL findings, got %+v", f3)
	}
}
