package correlate

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

const (
	corrLinuxEBPFOrDeletedImplant   = "linux_ebpf_or_deleted_implant_chain"
	corrNetworkObjectToHostOrMemory = "network_object_to_host_or_memory_chain"
	maxTriDomainChainsPerType       = 50
	netObjHostLeadWindow            = 5 * time.Minute
	netObjHostFollowWindow          = 45 * time.Minute
)

// BuildFOR526FOR577FOR572Chains constructs two high-value cross-domain
// correlation chains spanning Memory (FOR526), Linux IR (FOR577), and
// Network Forensics (FOR572):
//  1. linux_ebpf_or_deleted_implant_chain: links suspicious Linux eBPF hooks,
//     covert Netfilter REDIRECT rules, or lsof (deleted)/memfd binaries with
//     companion live-response sockets, Fish/SSH client tunnels, or shell commands.
//  2. network_object_to_host_or_memory_chain: links PCAP transferred payloads
//     or SOCKS5/WireGuard/DoH tunnels with host execution or carved memory
//     pool-tag/YARA artifacts matching the same remote IP or payload filename.
func BuildFOR526FOR577FOR572Chains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var out []model.Correlation
	out = append(out, buildLinuxEBPFOrDeletedImplantChains(caseID, events, reg)...)
	out = append(out, buildNetworkObjectToHostOrMemoryChains(caseID, events, reg)...)
	return out
}

func buildLinuxEBPFOrDeletedImplantChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	byHostSeeds := map[string][]model.Event{}
	byHostCompanions := map[string][]model.Event{}

	for _, e := range events {
		h := canonicalHost(e, reg)
		if h == "" {
			h = "LINUX_HOST"
		}
		switch e.EventType {
		case model.EventLinuxBPFProgram:
			ptype := strings.ToLower(e.Extra["bpf_type"])
			pname := strings.ToLower(e.Extra["bpf_name"])
			if strings.Contains(pname, "hide") || strings.Contains(pname, "getdents") || strings.Contains(pname, "bpfdoor") ||
				strings.Contains(pname, "rootkit") || pname == "" || e.Extra["bpf_btf_id"] == "0" || ptype == "kprobe" || ptype == "xdp" {
				byHostSeeds[h] = append(byHostSeeds[h], e)
			}
		case model.EventLinuxLSOFEntry:
			if strings.EqualFold(e.Extra["deleted"], "true") || strings.EqualFold(e.Extra["memfd"], "true") {
				if strings.EqualFold(e.Extra["fd"], "txt") || strings.EqualFold(e.Extra["memfd"], "true") {
					byHostSeeds[h] = append(byHostSeeds[h], e)
					continue
				}
			}
			if strings.EqualFold(e.Extra["is_socket"], "true") && e.NetworkDest != "" {
				byHostCompanions[h] = append(byHostCompanions[h], e)
			}
		case model.EventLinuxNetfilterRule:
			if !strings.EqualFold(e.Extra["is_policy"], "true") &&
				(strings.Contains(strings.ToUpper(e.CommandLine), "REDIRECT") || strings.Contains(strings.ToUpper(e.CommandLine), "DNAT")) {
				byHostCompanions[h] = append(byHostCompanions[h], e)
			}
		case model.EventLinuxShellCommand:
			dir := strings.ToLower(e.Extra["ssh_directive"])
			if dir == "dynamicforward" || dir == "remoteforward" || dir == "proxycommand" ||
				strings.Contains(strings.ToLower(e.CommandLine), "| sh") || strings.Contains(strings.ToLower(e.CommandLine), "/dev/tcp/") {
				byHostCompanions[h] = append(byHostCompanions[h], e)
			}
		}
	}

	hosts := make([]string, 0, len(byHostSeeds))
	for h := range byHostSeeds {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Correlation
	for _, h := range hosts {
		if len(out) >= maxTriDomainChainsPerType {
			break
		}
		seeds := byHostSeeds[h]
		comps := byHostCompanions[h]
		if len(seeds) == 0 || len(comps) == 0 {
			continue
		}
		all := make([]model.Event, 0, len(seeds)+len(comps))
		all = append(all, seeds...)
		all = append(all, comps...)
		if len(all) > 20 {
			all = all[:20]
		}
		ids := make([]string, 0, len(all))
		var dated []model.Event
		for _, ev := range all {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				dated = append(dated, ev)
			}
		}
		var firstTS, lastTS time.Time
		if len(dated) > 0 {
			first, last := chainRange(dated...)
			firstTS, lastTS = first.Timestamp, last.Timestamp
		}
		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   corrLinuxEBPFOrDeletedImplant,
			Title:  fmt.Sprintf("Linux eBPF / fileless implant correlated with covert firewall, socket, or tunnel on %s", h),
			Description: fmt.Sprintf(
				"Host %s shows %d eBPF/deleted-binary implant indicator(s) paired with %d companion covert Netfilter redirect, outbound lsof socket, or SSH/Fish tunnel artifact(s).",
				h, len(seeds), len(comps),
			),
			EventIDs:  ids,
			FirstSeen: firstTS,
			LastSeen:  lastTS,
		})
	}
	return out
}

func buildNetworkObjectToHostOrMemoryChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var netSeeds []model.Event
	var hostMem []model.Event

	for _, e := range events {
		switch e.EventType {
		case model.EventNetworkFileTransfer:
			if e.ArtifactType == model.ArtifactNetworkCapture {
				netSeeds = append(netSeeds, e)
			}
		case model.EventNetworkTunnel, model.EventNetworkHTTP2:
			netSeeds = append(netSeeds, e)
		case model.EventProcessCreate, model.EventPrefetchExecution, model.EventMemoryPoolTagArtifact, "memory_yara_match":
			hostMem = append(hostMem, e)
		}
	}
	if len(netSeeds) == 0 || len(hostMem) == 0 {
		return nil
	}

	sort.SliceStable(netSeeds, func(i, j int) bool { return netSeeds[i].Timestamp.Before(netSeeds[j].Timestamp) })

	var out []model.Correlation
	for _, n := range netSeeds {
		if len(out) >= maxTriDomainChainsPerType {
			break
		}
		nServer := strings.TrimSpace(n.NetworkDest)
		nFile := strings.ToLower(strings.TrimSpace(n.Extra["filename"]))
		nStem := strings.TrimSuffix(nFile, path.Ext(nFile))

		var matched []model.Event
		for _, hm := range hostMem {
			if !n.Timestamp.IsZero() && !hm.Timestamp.IsZero() {
				delta := hm.Timestamp.Sub(n.Timestamp)
				if delta < -netObjHostLeadWindow || delta > netObjHostFollowWindow {
					continue
				}
			}
			hmBlob := strings.ToLower(strings.Join([]string{hm.ProcessName, hm.ProcessPath, hm.FilePath, hm.CommandLine, hm.NetworkDest, hm.Extra["yara_rule"]}, " "))
			ipMatch := nServer != "" && (hm.NetworkDest == nServer || strings.Contains(hmBlob, strings.ToLower(nServer)))
			fileMatch := (nFile != "" && len(nFile) >= 5 && strings.Contains(hmBlob, nFile)) ||
				(len(nStem) >= 5 && strings.Contains(hmBlob, nStem))
			if !ipMatch && !fileMatch {
				continue
			}
			matched = append(matched, hm)
			if len(matched) >= 10 {
				break
			}
		}
		if len(matched) == 0 {
			continue
		}

		chainEvs := append([]model.Event{n}, matched...)
		var dated []model.Event
		ids := make([]string, 0, len(chainEvs))
		for _, ev := range chainEvs {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				dated = append(dated, ev)
			}
		}
		var firstTS, lastTS time.Time
		if len(dated) > 0 {
			first, last := chainRange(dated...)
			firstTS, lastTS = first.Timestamp, last.Timestamp
		}
		subject := n.Extra["filename"]
		if subject == "" {
			subject = n.Extra["tunnel_protocol"]
		}
		if subject == "" {
			subject = nServer
		}
		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   corrNetworkObjectToHostOrMemory,
			Title:  fmt.Sprintf("Network %s (%s) correlated with host/memory execution or socket", n.EventType, subject),
			Description: fmt.Sprintf(
				"Wire-level network artifact (%s, server=%s) matches %d host execution or carved memory/YARA artifact(s).",
				subject, nServer, len(matched),
			),
			EventIDs:  ids,
			FirstSeen: firstTS,
			LastSeen:  lastTS,
		})
	}
	return out
}
