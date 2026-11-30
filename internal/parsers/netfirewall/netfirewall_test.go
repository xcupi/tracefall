package netfirewall

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
)

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect("logs/cisco_asa.log") || !p.Detect("panos_traffic.csv") || !p.Detect("fortigate_utm.log") || !p.Detect("pfsense_filterlog.log") {
		t.Fatal("expected Detect true for perimeter firewall logs")
	}
	if p.Detect("Windows/System32/LogFiles/Firewall/pfirewall.log") {
		t.Fatal("netfirewall must never steal Windows pfirewall.log")
	}
	if p.DetectContent([]byte("Apr 15 10:00:00 host sshd[123]: Accepted publickey for root")) {
		t.Fatal("netfirewall must not match Linux authlog/syslog")
	}
}

func TestParseAllFourFirewallVendors(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. Cisco ASA Built + Teardown + Deny
	asaLog := "" +
		`Apr 15 2026 10:00:01 fw01 : %ASA-6-302013: Built outbound TCP connection 101 for outside:198.51.100.20/443 (198.51.100.20/443) to inside:10.0.0.5/51000 (203.0.113.1/51000)` + "\n" +
		`Apr 15 2026 10:00:15 fw01 : %ASA-6-302014: Teardown TCP connection 101 for outside:198.51.100.20/443 to inside:10.0.0.5/51000 duration 0:00:14 bytes 20971520 TCP FINs` + "\n" +
		`Apr 15 2026 10:00:20 fw01 : %ASA-4-106023: Deny tcp src inside:10.0.0.5/51001 dst outside:198.51.100.99/4444 by access-group "inside_in"` + "\n"
	fpASA := filepath.Join(dir, "asa.log")
	if err := os.WriteFile(fpASA, []byte(asaLog), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(asaLog)) {
		t.Fatal("expected DetectContent true for Cisco ASA")
	}
	resASA, err := p.Parse(fpASA)
	if err != nil {
		t.Fatal(err)
	}
	if len(resASA.Events) != 3 || resASA.Events[0].NetworkSource != "10.0.0.5" || resASA.Events[0].NetworkDest != "198.51.100.20" || resASA.Events[2].Extra["firewall_action"] != "deny" {
		t.Fatalf("unexpected ASA events: %+v", resASA.Events)
	}

	// 2. Palo Alto PAN-OS TRAFFIC + THREAT
	panCSV := "" +
		"1,2026/04/15 10:01:00,001122,TRAFFIC,end,2049,2026/04/15 10:01:00,10.0.0.5,198.51.100.20,203.0.113.1,198.51.100.20,allow-web,corp\\alice,,ssl,vsys1,trust,untrust,eth1/1,eth1/2,log,2026/04/15 10:01:00,1,1,51000,443,51000,443,0x0,tcp,allow,50000,45000,5000\n" +
		"1,2026/04/15 10:01:05,001122,THREAT,vulnerability,2049,2026/04/15 10:01:05,10.0.0.5,198.51.100.20,203.0.113.1,198.51.100.20,allow-web,corp\\alice,,ssl,vsys1,trust,untrust,eth1/1,eth1/2,log,2026/04/15 10:01:05,2,1,51002,443,51002,443,0x0,tcp,alert,,Cobalt Strike C2 Beacon,command-and-control,critical\n"
	fpPAN := filepath.Join(dir, "panos.csv")
	if err := os.WriteFile(fpPAN, []byte(panCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(panCSV)) {
		t.Fatal("expected DetectContent true for PAN-OS")
	}
	resPAN, err := p.Parse(fpPAN)
	if err != nil {
		t.Fatal(err)
	}
	if len(resPAN.Events) != 2 || resPAN.Events[0].EventType != model.EventNetworkConnection || resPAN.Events[1].EventType != model.EventNetworkAlert || resPAN.Events[1].Extra["alert_severity"] != "high" {
		t.Fatalf("unexpected PAN-OS events: %+v", resPAN.Events)
	}

	// 3. Fortinet FortiGate traffic + UTM IPS alert
	fgLog := "" +
		`date=2026-04-15 time=10:02:00 devname="FGT-EDGE" logid="0000000013" type="traffic" subtype="forward" srcip=10.0.0.5 srcport=52000 dstip=203.0.113.50 dstport=443 proto=6 action="accept" policyid=12 transip=198.51.100.1 sentbyte=15000000 rcvdbyte=2000` + "\n" +
		`date=2026-04-15 time=10:02:05 devname="FGT-EDGE" logid="0419016384" type="utm" subtype="ips" srcip=10.0.0.5 srcport=52001 dstip=203.0.113.50 dstport=443 proto=6 action="dropped" attack="Meterpreter.Reverse.HTTPS" crlevel="critical"` + "\n"
	fpFG := filepath.Join(dir, "fortigate.log")
	if err := os.WriteFile(fpFG, []byte(fgLog), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(fgLog)) {
		t.Fatal("expected DetectContent true for FortiGate")
	}
	resFG, err := p.Parse(fpFG)
	if err != nil {
		t.Fatal(err)
	}
	if len(resFG.Events) != 2 || resFG.Events[0].Extra["bytes_to_server"] != "15000000" || resFG.Events[1].EventType != model.EventNetworkAlert {
		t.Fatalf("unexpected FortiGate events: %+v", resFG.Events)
	}

	// 4. pfSense filterlog
	pfLog := `2026-04-15T10:03:00Z gw01 filterlog[999]: 12,,,1000000103,em0,match,block,in,4,0x0,,64,1234,0,DF,6,tcp,60,198.51.100.77,10.0.0.5,55555,3389,0,S,1,2,3,4` + "\n"
	fpPF := filepath.Join(dir, "filterlog.log")
	if err := os.WriteFile(fpPF, []byte(pfLog), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(pfLog)) {
		t.Fatal("expected DetectContent true for pfSense filterlog")
	}
	resPF, err := p.Parse(fpPF)
	if err != nil {
		t.Fatal(err)
	}
	if len(resPF.Events) != 1 || resPF.Events[0].NetworkDestPort != 3389 || resPF.Events[0].Extra["firewall_action"] != "block" {
		t.Fatalf("unexpected pfSense events: %+v", resPF.Events)
	}
}
