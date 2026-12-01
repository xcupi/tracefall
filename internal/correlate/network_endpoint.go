package correlate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

const (
	netToEndpointWindow          = 5 * time.Minute
	netToEndpointDNSWindow       = 2 * time.Minute
	maxNetToEndpointCorrelations = 100
	maxNetToEndpointEventIDs     = 25
)

var networkSensorArtifacts = map[string]bool{
	model.ArtifactNetworkCapture:     true,
	model.ArtifactZeekLog:            true,
	model.ArtifactSuricataEVE:        true,
	model.ArtifactSquidLog:           true,
	model.ArtifactNetFlow:            true,
	model.ArtifactPerimeterFirewall:  true,
	model.ArtifactWindowsFirewallLog: true,
}

type dhcpLease struct {
	IP       string
	Hostname string
	MAC      string
	Time     time.Time
	EventID  string
}

// BuildNetworkToEndpoint correlates network-layer telemetry (PCAP, Zeek,
// Suricata, Squid, NetFlow, Perimeter Firewalls) with endpoint host telemetry
// (Sysmon Event 3/22, Security 4624/5140, Linux auditd SOCKADDR, SSH authlog)
// using explicit IP matching, DHCP IP-to-hostname attribution, and hostid
// resolution. Every correlation states the exact attribution basis and never
// invents missing links.
func BuildNetworkToEndpoint(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	// 1. Collect DHCP leases (from PCAP DHCP or Zeek dhcp.log) for IP -> Host attribution.
	dhcpByIP := make(map[string][]dhcpLease)
	var (
		netConns  []model.Event
		netDNS    []model.Event
		hostConns []model.Event
		hostDNS   []model.Event
		hostAuths []model.Event
	)

	for _, e := range events {
		if strings.EqualFold(e.Extra["application"], "dhcp") {
			ip := resolveDHCPLeaseIP(e)
			hn := strings.TrimSpace(firstNonEmptyStr(e.Extra["dhcp_hostname"], e.Host))
			if ip != "" && hn != "" {
				dhcpByIP[ip] = append(dhcpByIP[ip], dhcpLease{
					IP:       ip,
					Hostname: hn,
					MAC:      e.Extra["dhcp_mac"],
					Time:     e.Timestamp,
					EventID:  e.ID,
				})
			}
		}

		isNet := networkSensorArtifacts[e.ArtifactType]
		if isNet {
			switch e.EventType {
			case model.EventNetworkConnection, model.EventTLSHandshake, model.EventNetworkAlert, model.EventWebRequest:
				netConns = append(netConns, e)
			case model.EventDNSQuery:
				netDNS = append(netDNS, e)
			}
			continue
		}

		// Endpoint / host telemetry
		switch e.EventType {
		case model.EventNetworkConnection:
			if e.NetworkDest != "" && (e.Host != "" || e.ProcessName != "") {
				hostConns = append(hostConns, e)
			}
		case model.EventDNSQuery:
			if e.NetworkDest != "" && (e.Host != "" || e.ProcessName != "") {
				hostDNS = append(hostDNS, e)
			}
		case model.EventLogonSuccess, model.EventSMBShareAccess:
			if e.NetworkSource != "" && e.Host != "" {
				hostAuths = append(hostAuths, e)
			}
		}
	}

	// Helper: resolve an IP to a hostname via hostid.Registry or DHCP lease.
	resolveIP := func(ip string, at time.Time) (host, basis, dhcpEventID string) {
		normIP := canonicalIP(ip)
		if normIP == "" {
			return "", "", ""
		}
		if reg != nil {
			if r := reg.ByIP(normIP); r.Identity != nil && !r.Ambiguous {
				return r.Identity.Name, r.Basis.Describe(), ""
			}
		}
		leases := dhcpByIP[normIP]
		if len(leases) > 0 {
			best := leases[0]
			if !at.IsZero() {
				bestDiff := absDur(at.Sub(best.Time))
				for _, l := range leases[1:] {
					if d := absDur(at.Sub(l.Time)); d < bestDiff {
						best, bestDiff = l, d
					}
				}
			}
			desc := fmt.Sprintf("DHCP lease for %s (MAC %s)", normIP, orDashCorr(best.MAC))
			return best.Hostname, desc, best.EventID
		}
		return "", "", ""
	}

	hostMatches := func(a, b string) bool {
		a = shortHost(a)
		b = shortHost(b)
		return a != "" && b != "" && a == b
	}

	type corrGroup struct {
		key       string
		title     string
		desc      string
		eventIDs  []string
		seenIDs   map[string]bool
		firstSeen time.Time
		lastSeen  time.Time
	}
	groups := make(map[string]*corrGroup)
	var groupKeys []string

	addToGroup := func(gk, title, desc string, evs ...model.Event) {
		g, ok := groups[gk]
		if !ok {
			if len(groups) >= maxNetToEndpointCorrelations {
				return
			}
			g = &corrGroup{key: gk, title: title, desc: desc, seenIDs: make(map[string]bool)}
			groups[gk] = g
			groupKeys = append(groupKeys, gk)
		}
		for _, ev := range evs {
			if ev.ID == "" || g.seenIDs[ev.ID] {
				continue
			}
			if len(g.eventIDs) < maxNetToEndpointEventIDs {
				g.eventIDs = append(g.eventIDs, ev.ID)
			}
			g.seenIDs[ev.ID] = true
			if !ev.Timestamp.IsZero() {
				if g.firstSeen.IsZero() || ev.Timestamp.Before(g.firstSeen) {
					g.firstSeen = ev.Timestamp
				}
				if g.lastSeen.IsZero() || ev.Timestamp.After(g.lastSeen) {
					g.lastSeen = ev.Timestamp
				}
			}
		}
	}

	// ---- Pivot 1: Endpoint outbound connection (Sysmon 3 / auditd SOCKADDR) <-> Network sensor (PCAP/Zeek/Suricata/Proxy/NetFlow/Firewall) ----
	// Index host connections by (dstIP, dstPort)
	hostConnIdx := make(map[string][]model.Event)
	for _, he := range hostConns {
		dst := canonicalIP(he.NetworkDest)
		if dst == "" || he.NetworkDestPort <= 0 {
			continue
		}
		k := fmt.Sprintf("%s:%d", dst, he.NetworkDestPort)
		hostConnIdx[k] = append(hostConnIdx[k], he)
	}

	for _, ne := range netConns {
		dst := canonicalIP(ne.NetworkDest)
		if dst == "" || ne.NetworkDestPort <= 0 {
			continue
		}
		cands := hostConnIdx[fmt.Sprintf("%s:%d", dst, ne.NetworkDestPort)]
		if len(cands) == 0 {
			continue
		}
		netSrc := canonicalIP(ne.NetworkSource)
		resolvedHost, basis, dhcpID := resolveIP(netSrc, ne.Timestamp)

		for _, he := range cands {
			if !netWithinWindow(ne.Timestamp, he.Timestamp, netToEndpointWindow) {
				continue
			}
			hostSrc := canonicalIP(he.NetworkSource)
			sameIP := netSrc != "" && hostSrc != "" && netSrc == hostSrc
			sameHost := resolvedHost != "" && hostMatches(resolvedHost, he.Host)
			if !sameIP && !sameHost {
				continue
			}

			attrNote := fmt.Sprintf("matched by source IP %s", netSrc)
			if sameHost && basis != "" {
				attrNote = fmt.Sprintf("attributed %s to host %s via %s", netSrc, he.Host, basis)
			}
			proc := orDashCorr(he.ProcessName)
			gk := fmt.Sprintf("conn|%s|%s|%s:%d", shortHost(he.Host), strings.ToLower(proc), dst, ne.NetworkDestPort)
			title := fmt.Sprintf("Endpoint process %s on %s correlated with network %s to %s:%d",
				proc, orDashCorr(he.Host), ne.ArtifactType, dst, ne.NetworkDestPort)
			desc := fmt.Sprintf(
				"Network telemetry (%s / %s, %s -> %s:%d) aligns within %s with endpoint process %s (PID %d, user %s) on host %s (%s).",
				ne.ArtifactType, ne.EventType, orDashCorr(netSrc), dst, ne.NetworkDestPort,
				netToEndpointWindow, proc, he.PID, orDashCorr(he.User), orDashCorr(he.Host), attrNote)

			addToGroup(gk, title, desc, he, ne)
			if dhcpID != "" {
				if g := groups[gk]; g != nil && !g.seenIDs[dhcpID] && len(g.eventIDs) < maxNetToEndpointEventIDs {
					g.eventIDs = append(g.eventIDs, dhcpID)
					g.seenIDs[dhcpID] = true
				}
			}
		}
	}

	// ---- Pivot 2: Endpoint DNS query (Sysmon 22) <-> Network DNS (PCAP/Zeek/Suricata) ----
	hostDNSIdx := make(map[string][]model.Event)
	for _, he := range hostDNS {
		q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(firstNonEmptyStr(he.Extra["dns_query"], he.NetworkDest))), ".")
		if q == "" {
			continue
		}
		hostDNSIdx[q] = append(hostDNSIdx[q], he)
	}
	for _, ne := range netDNS {
		q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(firstNonEmptyStr(ne.Extra["dns_query"], ne.NetworkDest))), ".")
		if q == "" {
			continue
		}
		cands := hostDNSIdx[q]
		if len(cands) == 0 {
			continue
		}
		netSrc := canonicalIP(ne.NetworkSource)
		resolvedHost, basis, dhcpID := resolveIP(netSrc, ne.Timestamp)
		for _, he := range cands {
			if !netWithinWindow(ne.Timestamp, he.Timestamp, netToEndpointDNSWindow) {
				continue
			}
			sameIP := netSrc != "" && canonicalIP(he.NetworkSource) == netSrc
			sameHost := resolvedHost != "" && hostMatches(resolvedHost, he.Host)
			if !sameIP && !sameHost {
				continue
			}
			proc := orDashCorr(he.ProcessName)
			attrNote := fmt.Sprintf("source IP %s", netSrc)
			if sameHost && basis != "" {
				attrNote = fmt.Sprintf("%s attributed via %s", netSrc, basis)
			}
			gk := fmt.Sprintf("dns|%s|%s|%s", shortHost(he.Host), strings.ToLower(proc), q)
			title := fmt.Sprintf("Endpoint DNS query for %s by %s on %s corroborated on wire", q, proc, orDashCorr(he.Host))
			desc := fmt.Sprintf(
				"Network DNS telemetry (%s) observed lookup for %q from %s (%s), corroborating endpoint DNS query by %s (PID %d) on host %s.",
				ne.ArtifactType, q, orDashCorr(netSrc), attrNote, proc, he.PID, orDashCorr(he.Host))
			addToGroup(gk, title, desc, he, ne)
			if dhcpID != "" {
				if g := groups[gk]; g != nil && !g.seenIDs[dhcpID] && len(g.eventIDs) < maxNetToEndpointEventIDs {
					g.eventIDs = append(g.eventIDs, dhcpID)
					g.seenIDs[dhcpID] = true
				}
			}
		}
	}

	// ---- Pivot 3: Remote source IP in Network telemetry <-> Endpoint Logon / SMB Share Access ----
	hostAuthIdx := make(map[string][]model.Event)
	for _, he := range hostAuths {
		src := canonicalIP(he.NetworkSource)
		if src == "" {
			continue
		}
		hostAuthIdx[src] = append(hostAuthIdx[src], he)
	}
	for _, ne := range netConns {
		netSrc := canonicalIP(ne.NetworkSource)
		netDst := canonicalIP(ne.NetworkDest)
		if netSrc == "" || netDst == "" {
			continue
		}
		cands := hostAuthIdx[netSrc]
		if len(cands) == 0 {
			continue
		}
		dstHost, basis, dhcpID := resolveIP(netDst, ne.Timestamp)
		if dstHost == "" {
			continue
		}
		for _, he := range cands {
			if !hostMatches(dstHost, he.Host) || !netWithinWindow(ne.Timestamp, he.Timestamp, netToEndpointWindow) {
				continue
			}
			gk := fmt.Sprintf("auth|%s|%s|%s", shortHost(he.Host), netSrc, strings.ToLower(orDashCorr(he.User)))
			title := fmt.Sprintf("Network session from %s to %s (%s) correlated with endpoint %s",
				netSrc, he.Host, netDst, he.EventType)
			desc := fmt.Sprintf(
				"Network telemetry (%s, %s -> %s:%d; %s attributed to %s via %s) aligns with endpoint %s (user %s) on host %s.",
				ne.ArtifactType, netSrc, netDst, ne.NetworkDestPort, netDst, he.Host, basis,
				he.EventType, orDashCorr(he.User), he.Host)
			addToGroup(gk, title, desc, ne, he)
			if dhcpID != "" {
				if g := groups[gk]; g != nil && !g.seenIDs[dhcpID] && len(g.eventIDs) < maxNetToEndpointEventIDs {
					g.eventIDs = append(g.eventIDs, dhcpID)
					g.seenIDs[dhcpID] = true
				}
			}
		}
	}

	sort.Strings(groupKeys)
	out := make([]model.Correlation, 0, len(groupKeys))
	for _, k := range groupKeys {
		g := groups[k]
		if len(g.eventIDs) < 2 {
			continue
		}
		out = append(out, model.Correlation{
			CaseID:      caseID,
			Type:        model.CorrelationNetworkToEndpoint,
			Title:       g.title,
			Description: g.desc,
			EventIDs:    g.eventIDs,
			FirstSeen:   g.firstSeen,
			LastSeen:    g.lastSeen,
		})
	}
	return out
}

func canonicalIP(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "[]"))
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

// validDHCPUnicastIP returns the canonical IP string if s parses as a valid
// non-unspecified, non-multicast, non-broadcast unicast IP address.
func validDHCPUnicastIP(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "[]"))
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return ""
	}
	if addr.Is4() && addr.As4() == [4]byte{255, 255, 255, 255} {
		return ""
	}
	return addr.String()
}

// resolveDHCPLeaseIP extracts the client IP to bind to dhcp_hostname from a
// DHCP telemetry event without ever misattributing the DHCP server IP.
//
// Precedence:
//  1. Explicit dhcp_assigned_ip (when valid unicast).
//  2. For server->client replies (NetworkDestPort == 68) without an explicit
//     dhcp_assigned_ip, unicast NetworkDest (client address).
//  3. For client->server packets (e.g. DHCP REQUEST/INFORM to UDP port 67)
//     without an explicit dhcp_assigned_ip, unicast NetworkSource (client
//     address) — NEVER NetworkDest, which is the DHCP server.
func resolveDHCPLeaseIP(e model.Event) string {
	msgType := strings.ToUpper(strings.TrimSpace(e.Extra["dhcp_msg_type"]))
	if msgType == "NAK" {
		return ""
	}
	if ip := validDHCPUnicastIP(e.Extra["dhcp_assigned_ip"]); ip != "" {
		return ip
	}
	switch msgType {
	case "OFFER", "ACK":
		if e.NetworkDestPort == 68 {
			return validDHCPUnicastIP(e.NetworkDest)
		}
		return ""
	case "REQUEST", "DISCOVER", "INFORM", "RENEW", "REBIND", "RELEASE", "DECLINE":
		return validDHCPUnicastIP(e.NetworkSource)
	default:
		if e.NetworkDestPort == 68 {
			return validDHCPUnicastIP(e.NetworkDest)
		}
		return validDHCPUnicastIP(e.NetworkSource)
	}
}

func shortHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i > 0 {
		return h[:i]
	}
	return h
}

func netWithinWindow(a, b time.Time, max time.Duration) bool {
	if a.IsZero() || b.IsZero() {
		return false
	}
	return absDur(a.Sub(b)) <= max
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func orDashCorr(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
