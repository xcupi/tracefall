package correlate

import (
	"testing"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

func TestBuildFOR526FOR577FOR572Chains(t *testing.T) {
	t0 := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	events := []model.Event{
		// Linux eBPF + Netfilter redirect chain
		{
			ID:        "lnx-bpf",
			Host:      "APP-01",
			Timestamp: t0,
			EventType: model.EventLinuxBPFProgram,
			Extra:     map[string]string{"bpf_type": "kprobe", "bpf_name": "hide_getdents64", "bpf_btf_id": "0"},
		},
		{
			ID:          "lnx-nf",
			Host:        "APP-01",
			EventType:   model.EventLinuxNetfilterRule,
			CommandLine: "-A PREROUTING -p tcp --dport 443 -j REDIRECT --to-ports 42391",
			Extra:       map[string]string{"is_policy": "false", "rule_table": "nat", "rule_chain": "PREROUTING"},
		},
		// Network SOCKS5 tunnel -> Memory carved TcpE socket matching same C2 IP
		{
			ID:              "net-socks",
			Timestamp:       t0,
			EventType:       model.EventNetworkTunnel,
			NetworkSource:   "192.0.2.10",
			NetworkDest:     "198.51.100.44",
			NetworkDestPort: 1080,
			Extra:           map[string]string{"tunnel_protocol": "socks5", "tunnel_target": "192.0.2.200:445"},
		},
		{
			ID:              "mem-tcpe",
			Host:            "WKSTN-01",
			Timestamp:       t0.Add(3 * time.Minute),
			EventType:       model.EventMemoryPoolTagArtifact,
			NetworkSource:   "192.0.2.10",
			NetworkDest:     "198.51.100.44",
			NetworkDestPort: 1080,
			Extra:           map[string]string{"pool_kind": "tcp_endpoint"},
		},
	}

	reg := hostid.Build(events)
	chains := BuildFOR526FOR577FOR572Chains("case-tri", events, reg)
	var sawLinux, sawNetMem bool
	for _, c := range chains {
		if c.Type == corrLinuxEBPFOrDeletedImplant && len(c.EventIDs) == 2 {
			sawLinux = true
		}
		if c.Type == corrNetworkObjectToHostOrMemory && len(c.EventIDs) == 2 {
			sawNetMem = true
		}
	}
	if !sawLinux || !sawNetMem {
		t.Fatalf("expected both tri-domain chains (linux=%v, netMem=%v), got %+v", sawLinux, sawNetMem, chains)
	}
}
