package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestFOR526_FOR577_FOR572_Rules_PositiveAndAntiFP(t *testing.T) {
	ts := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)

	// 1. FOR526 pool-tag carving
	rPool := memPoolTagSuspiciousSocketOrProcess{}
	if got := rPool.Evaluate([]model.Event{
		{ID: "m1", Host: "WKSTN-01", EventType: model.EventMemoryPoolTagArtifact, Timestamp: ts, ProcessName: "notepad.exe", Extra: map[string]string{"pool_kind": "eprocess_stub", "image_name": "notepad.exe"}},
	}); len(got) != 0 {
		t.Fatalf("benign notepad.exe pool stub triggered FP: %+v", got)
	}
	if got := rPool.Evaluate([]model.Event{
		{ID: "m2", Host: "WKSTN-01", EventType: model.EventMemoryPoolTagArtifact, Timestamp: ts, ProcessName: "beacon_x64.exe", Extra: map[string]string{"pool_kind": "eprocess_stub", "image_name": "beacon_x64.exe"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical pool-tag finding, got %+v", got)
	}

	// 2. FOR577 eBPF rootkit vs benign systemd/cilium
	rBPF := linuxEBPFRootkitOrCovertHook{}
	if got := rBPF.Evaluate([]model.Event{
		{ID: "l1", Host: "APP-01", EventType: model.EventLinuxBPFProgram, Timestamp: ts, Extra: map[string]string{"bpf_type": "cgroup_device", "bpf_name": "sd_devices", "bpf_btf_id": "12"}},
	}); len(got) != 0 {
		t.Fatalf("benign systemd eBPF triggered FP: %+v", got)
	}
	if got := rBPF.Evaluate([]model.Event{
		{ID: "l2", Host: "APP-01", EventType: model.EventLinuxBPFProgram, Timestamp: ts, Extra: map[string]string{"bpf_type": "kprobe", "bpf_name": "hide_getdents64", "bpf_btf_id": "0"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical eBPF rootkit finding, got %+v", got)
	}

	// 3. FOR577 Netfilter backdoor vs normal INPUT policy
	rNF := linuxNetfilterBackdoorOrFirewallTamper{}
	if got := rNF.Evaluate([]model.Event{
		{ID: "l3", Host: "APP-01", EventType: model.EventLinuxNetfilterRule, CommandLine: ":INPUT ACCEPT [0:0]", Extra: map[string]string{"is_policy": "true", "rule_table": "filter", "rule_chain": "INPUT"}},
	}); len(got) != 0 {
		t.Fatalf("normal INPUT policy triggered FP: %+v", got)
	}
	if got := rNF.Evaluate([]model.Event{
		{ID: "l4", Host: "APP-01", EventType: model.EventLinuxNetfilterRule, CommandLine: "-A PREROUTING -p tcp --dport 443 -j REDIRECT --to-ports 42391", Extra: map[string]string{"is_policy": "false", "rule_table": "nat", "rule_chain": "PREROUTING"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical Netfilter backdoor finding, got %+v", got)
	}

	// 4. FOR577 LSOF deleted binary + active outbound socket
	rLSOF := linuxDeletedBinaryOrMemfdLSOF{}
	if got := rLSOF.Evaluate([]model.Event{
		{ID: "l5", Host: "APP-01", EventType: model.EventLinuxLSOFEntry, PID: 100, ProcessName: "nginx", FilePath: "/var/log/nginx/access.log (deleted)", Extra: map[string]string{"fd": "4w", "deleted": "true"}},
	}); len(got) != 0 {
		t.Fatalf("benign deleted log fd triggered FP: %+v", got)
	}
	if got := rLSOF.Evaluate([]model.Event{
		{ID: "l6", Host: "APP-01", EventType: model.EventLinuxLSOFEntry, PID: 2211, ProcessName: "implant", FilePath: "/tmp/implant (deleted)", Extra: map[string]string{"fd": "txt", "deleted": "true"}},
		{ID: "l7", Host: "APP-01", EventType: model.EventLinuxLSOFEntry, PID: 2211, ProcessName: "implant", NetworkDest: "198.51.100.99", NetworkDestPort: 443, Extra: map[string]string{"fd": "3u", "is_socket": "true"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical lsof deleted binary + socket finding, got %+v", got)
	}

	// 5. FOR577 Fish / SSH tunnel post-exploit
	rShell := linuxFishOrSSHTunnelPostExploit{}
	if got := rShell.Evaluate([]model.Event{
		{ID: "l8", Host: "APP-01", User: "ops", EventType: model.EventLinuxShellCommand, CommandLine: "ls -la /etc", Extra: map[string]string{"shell_kind": "fish"}},
	}); len(got) != 0 {
		t.Fatalf("benign fish command triggered FP: %+v", got)
	}
	if got := rShell.Evaluate([]model.Event{
		{ID: "l9", Host: "APP-01", User: "root", EventType: model.EventLinuxShellCommand, CommandLine: "Host pivot: DynamicForward 1080", Extra: map[string]string{"shell_kind": "ssh_client_config", "ssh_directive": "dynamicforward", "ssh_host": "pivot", "ssh_value": "1080"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high SSH DynamicForward finding, got %+v", got)
	}

	// 6. FOR572 SOCKS5 / WireGuard tunnel
	rTun := netPCAPSocksOrWireGuardPivotTunnel{}
	if got := rTun.Evaluate([]model.Event{
		{ID: "n1", EventType: model.EventNetworkTunnel, Timestamp: ts, NetworkSource: "192.0.2.10", NetworkDest: "198.51.100.50", NetworkDestPort: 1080, Extra: map[string]string{"tunnel_protocol": "socks5", "tunnel_target": "192.0.2.200:445"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high SOCKS5 tunnel finding, got %+v", got)
	}

	// 7. FOR572 Disguised PE object transfer
	rObj := netPCAPTransferredExecutableOrMasquerade{}
	if got := rObj.Evaluate([]model.Event{
		{ID: "n2", ArtifactType: model.ArtifactNetworkCapture, EventType: model.EventNetworkFileTransfer, Timestamp: ts, NetworkSource: "192.0.2.10", NetworkDest: "198.51.100.50", Extra: map[string]string{"filename": "logo.png", "content_type": "image/png", "magic_type": "pe", "magic_mismatch": "true", "byte_size": "256"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical masqueraded PE transfer finding, got %+v", got)
	}

	// 8. FOR572 HTTP/2 C2 beacon
	rH2 := netPCAPHTTP2SuspiciousC2OrExfil{}
	if got := rH2.Evaluate([]model.Event{
		{ID: "n3", EventType: model.EventNetworkHTTP2, Timestamp: ts, NetworkSource: "192.0.2.10", NetworkDest: "198.51.100.50", NetworkDestPort: 443, Extra: map[string]string{"method": "GET", "authority": "cdn.example.com", "path": "/index.html", "data_bytes": "1200"}},
	}); len(got) != 0 {
		t.Fatalf("benign HTTP/2 GET triggered FP: %+v", got)
	}
	if got := rH2.Evaluate([]model.Event{
		{ID: "n4", EventType: model.EventNetworkHTTP2, Timestamp: ts, NetworkSource: "192.0.2.10", NetworkDest: "198.51.100.50", NetworkDestPort: 8080, Extra: map[string]string{"method": "POST", "authority": "c2.example.org", "path": "/api/v2/beacon", "data_bytes": "512"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high HTTP/2 C2 finding, got %+v", got)
	}

	// 9. FOR572 HTTP/2 Range OOB-read / memory disclosure
	rH2Leak := netPCAPHTTP2RangeMemoryDisclosure{}
	if got := rH2Leak.Evaluate([]model.Event{
		{ID: "h2b1", EventType: model.EventNetworkHTTP2, Timestamp: ts, NetworkSource: "192.0.2.10", NetworkDest: "10.0.0.5", NetworkDestPort: 443, Extra: map[string]string{"method": "GET", "path": "/assets/manual.pdf", "status": "206", "range_header": "bytes=0-65535", "content_type": "application/pdf", "data_bytes": "65536"}},
	}); len(got) != 0 {
		t.Fatalf("benign single-range HTTP/2 206 triggered FP: %+v", got)
	}
	if got := rH2Leak.Evaluate([]model.Event{
		{ID: "h2p1", EventType: model.EventNetworkHTTP2, Timestamp: ts, NetworkSource: "198.51.100.44", NetworkDest: "10.0.0.5", NetworkDestPort: 443, Extra: map[string]string{"method": "GET", "path": "/index.html", "status": "200", "data_bytes": "9101"}},
		{ID: "h2p2", EventType: model.EventNetworkHTTP2, Timestamp: ts, NetworkSource: "198.51.100.44", NetworkDest: "10.0.0.5", NetworkDestPort: 443, Extra: map[string]string{"method": "GET", "path": "/index.html", "status": "206", "range_header": "bytes=9101-,512-", "content_type": "multipart/byteranges; boundary=X", "data_bytes": "17957", "response_null_bytes": "24"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high HTTP/2 206 multi-range OOB-read finding, got %+v", got)
	}
	if got := rH2Leak.Evaluate([]model.Event{
		{ID: "h2l1", EventType: model.EventNetworkHTTP2, Timestamp: ts, NetworkSource: "198.51.100.44", NetworkDest: "10.0.0.5", NetworkDestPort: 443, Extra: map[string]string{"method": "GET", "path": "/index.html", "status": "206", "range_header": "bytes=9101-,4096-", "content_type": "multipart/byteranges; boundary=X", "data_bytes": "14376", "response_null_bytes": "1732", "disclosure_preview": "<configuration><connectionStrings><add name=\"App\" connectionString=\"Server=db01;Password=Secret123!\" /></connectionStrings></configuration>"}},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical HTTP/2 config disclosure finding, got %+v", got)
	}
}
