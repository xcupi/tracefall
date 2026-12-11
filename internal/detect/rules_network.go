package detect

import (
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

// Rules over what a packet capture shows. A capture shows traffic between
// addresses; it never shows what happened on either machine, and the rules say
// so in their findings.

// rdpBurstMin is how many separate connections to one Remote Desktop server
// from one client make a burst worth a lead. A handful is ordinary reconnection;
// guessing a password takes many.
const rdpBurstMin = 50

// rdpSessionMin is how many packets a Remote Desktop connection must exchange
// to be called a session. A handshake plus negotiation is a few dozen.
const rdpSessionMin = 200

// ---------- Many Remote Desktop connections, then a session ----------

type rdpConnectionBurst struct{}

func (rdpConnectionBurst) ID() string { return "rdp-connection-burst" }

func (rdpConnectionBurst) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}, Within: []string{model.ArtifactNetworkCapture}}
}

func (r rdpConnectionBurst) Evaluate(events []model.Event) []model.Finding {
	type pair struct{ client, server string }
	convs := map[pair]model.Event{}
	sessions := map[pair][]model.Event{}
	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.ArtifactType != model.ArtifactNetworkCapture || e.Extra["application"] != "rdp" {
			continue
		}
		k := pair{e.NetworkSource, e.NetworkDest}
		if e.Extra["session"] == "true" {
			sessions[k] = append(sessions[k], e)
			continue
		}
		convs[k] = e
	}
	keys := make([]pair, 0, len(convs))
	for k := range convs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].client != keys[j].client {
			return keys[i].client < keys[j].client
		}
		return keys[i].server < keys[j].server
	})
	var out []model.Finding
	for _, k := range keys {
		c := convs[k]
		n, _ := strconv.Atoi(c.Extra["connections"])
		if n < rdpBurstMin {
			continue
		}
		// A connection of a few dozen packets is a handshake with a little
		// negotiation, which probes produce too. Only a connection that went
		// on for a while is a session worth pointing at.
		var long []model.Event
		var largest model.Event
		var largestPkts int
		for _, s := range sessions[k] {
			p, _ := strconv.Atoi(s.Extra["packets"])
			if p > largestPkts {
				largest, largestPkts = s, p
			}
			if p >= rdpSessionMin {
				long = append(long, s)
			}
		}
		sort.SliceStable(long, func(i, j int) bool { return long[i].Timestamp.Before(long[j].Timestamp) })
		sev, conf := model.SeverityMedium, model.ConfidenceLow
		tail := "No connection from this client went beyond a handshake and a little negotiation."
		if largestPkts > 0 {
			tail = fmt.Sprintf("The longest connection from this client was only %d packets, which is a handshake with some negotiation, not a working session.", largestPkts)
		}
		supporting := []model.Event{c}
		if len(long) > 0 {
			sev, conf = model.SeverityHigh, model.ConfidenceMedium
			first := long[0]
			tail = fmt.Sprintf("%d connection(s) from this client then went on for %d packets or more, the first starting %s from client port %s (%s packets). "+
				"That is a session that got past the handshake. Whether a logon succeeded cannot be read from encrypted Remote Desktop traffic: "+
				"match the client port against the server's logon events (Windows event 4624 records the source port).",
				len(long), rdpSessionMin, first.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"), first.Extra["client_port"], first.Extra["packets"])
			supporting = append(supporting, long...)
		} else if largestPkts > 0 {
			supporting = append(supporting, largest)
		}
		cookie := ""
		if u := c.Extra["rdp_cookie_user"]; u != "" {
			cookie = fmt.Sprintf(" The clients' connection requests named the user %q; that is text the client sent, not an authenticated identity.", u)
		}
		title := fmt.Sprintf("%d Remote Desktop connections from %s to %s", n, c.NetworkSource, c.NetworkDest)
		desc := fmt.Sprintf(
			"The capture shows %d separate TCP connections from %s to the Remote Desktop port of %s, starting %s. "+
				"A burst like this is what password guessing against Remote Desktop looks like on the wire, and it is also what a scanner, "+
				"a load balancer's health check or a client with a broken saved credential looks like. %s%s "+
				"Times are the capturing machine's clock.",
			n, c.NetworkSource, c.NetworkDest, c.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"), tail, cookie)
		out = append(out, newFinding(c.CaseID, r.ID(), title, sev, conf, desc, []string{"T1110.001", "T1021.001"}, capEvents(supporting)))
	}
	return out
}

// ---------- An executable delivered over HTTP from a bare address ----------

type executableFromBareAddress struct{}

func (executableFromBareAddress) ID() string { return "executable-over-http-from-address" }

func (executableFromBareAddress) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}, Within: []string{model.ArtifactNetworkCapture}}
}

func runnableSignature(sig string) bool {
	s := strings.ToLower(sig)
	return strings.Contains(s, "executable") || strings.Contains(s, "elf") || strings.Contains(s, "msi") || strings.Contains(s, "java")
}

// ipLiteral reports whether an HTTP Host (or, failing that, the destination)
// is an IP address rather than a name.
func ipLiteral(host string) bool {
	if i := strings.LastIndexByte(host, ':'); i > 0 && strings.Count(host, ":") == 1 {
		host = host[:i]
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

func (r executableFromBareAddress) Evaluate(events []model.Event) []model.Finding {
	type key struct{ client, server, sha string }
	groups := map[key][]model.Event{}
	for _, e := range byType(events, model.EventWebRequest) {
		if e.ArtifactType != model.ArtifactNetworkCapture || e.Extra["status"] != "200" || e.Extra["reassembly"] != "complete" {
			continue
		}
		if !runnableSignature(e.Extra["file_signature"]) {
			continue
		}
		host := e.Extra["http_host"]
		if host == "" {
			host = e.NetworkDest
		}
		if !ipLiteral(host) {
			continue
		}
		k := key{e.NetworkSource, e.NetworkDest, e.Extra["response_sha256"]}
		groups[k] = append(groups[k], e)
	}
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.client != b.client {
			return a.client < b.client
		}
		if a.server != b.server {
			return a.server < b.server
		}
		return a.sha < b.sha
	})
	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g, func(i, j int) bool { return g[i].Timestamp.Before(g[j].Timestamp) })
		e := g[0]
		name := e.Extra["filename"]
		if name == "" {
			name = "(no file name)"
		}
		title := fmt.Sprintf("%s fetched over HTTP from the address %s", name, k.server)
		desc := fmt.Sprintf(
			"The capture shows %s requesting %s%s over unencrypted HTTP at %s and receiving a %s of %s bytes (SHA-256 %s), %d time(s). "+
				"Legitimate software is normally fetched from a named site; a program served from a bare address is a common way for malware to be staged, "+
				"and a common way for internal tooling to be distributed. "+
				"The capture shows the bytes reached the client. It does not show they were saved, run, or what the program does: that needs the file or the client's own records. "+
				"Times are the capturing machine's clock.",
			k.client, e.Extra["http_host"], e.Extra["uri"], e.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"),
			e.Extra["file_signature"], e.Extra["response_size"], k.sha, len(g))
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceMedium, desc, []string{"T1105"}, capEvents(g)))
	}
	return out
}

// ---------- TCP port scan observed in packet capture ----------

const (
	portScanMinPorts       = 25
	portScanHighPorts      = 200
	portScanSmallByteLimit = 256
)

type networkPortScan struct{}

func (networkPortScan) ID() string { return "network-port-scan" }

func (networkPortScan) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}, Within: []string{model.ArtifactNetworkCapture}}
}

func (r networkPortScan) Evaluate(events []model.Event) []model.Finding {
	type pair struct{ src, dst string }
	type portStat struct {
		probe bool
	}
	type group struct {
		ports  map[int]portStat
		events []model.Event
	}
	groups := map[pair]*group{}
	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.ArtifactType != model.ArtifactNetworkCapture ||
			e.Extra["session"] == "true" ||
			e.Extra["smb_event"] == "true" {
			continue
		}
		if proto := strings.ToLower(e.Extra["protocol"]); proto != "" && proto != "tcp" {
			continue
		}
		if e.NetworkSource == "" || e.NetworkDest == "" || e.NetworkDestPort <= 0 {
			continue
		}
		k := pair{e.NetworkSource, e.NetworkDest}
		g := groups[k]
		if g == nil {
			g = &group{ports: map[int]portStat{}}
			groups[k] = g
		}
		est, _ := strconv.Atoi(e.Extra["established"])
		bToS, _ := strconv.ParseUint(e.Extra["bytes_to_server"], 10, 64)
		bToC, _ := strconv.ParseUint(e.Extra["bytes_to_client"], 10, 64)
		isProbe := est == 0 || (bToS+bToC) < portScanSmallByteLimit
		if prev, exists := g.ports[e.NetworkDestPort]; !exists {
			g.ports[e.NetworkDestPort] = portStat{probe: isProbe}
		} else if !isProbe {
			prev.probe = false
			g.ports[e.NetworkDestPort] = prev
		}
		g.events = append(g.events, e)
	}

	keys := make([]pair, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].src != keys[j].src {
			return keys[i].src < keys[j].src
		}
		return keys[i].dst < keys[j].dst
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		distinct := len(g.ports)
		if distinct < portScanMinPorts {
			continue
		}
		probeCount := 0
		for _, st := range g.ports {
			if st.probe {
				probeCount++
			}
		}
		// Require at least 70% of probed ports to be unestablished or carry
		// minimal payload bytes (< 256), excluding routine multi-port clients.
		if probeCount*10 < distinct*7 {
			continue
		}
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		sev := model.SeverityMedium
		if distinct >= portScanHighPorts {
			sev = model.SeverityHigh
		}
		first := g.events[0]
		title := fmt.Sprintf("TCP port scan from %s to %s (%d distinct ports)", k.src, k.dst, distinct)
		desc := fmt.Sprintf(
			"The capture shows %s contacting %d distinct TCP destination ports on %s starting %s, of which %d (%d%%) were unestablished "+
				"or exchanged fewer than %d payload bytes. This traffic pattern is consistent with TCP port scanning or service discovery, "+
				"though vulnerability scanners and network inventory tools produce a similar shape. Times are the capturing machine's clock.",
			k.src, distinct, k.dst, first.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"),
			probeCount, (probeCount*100)/distinct, portScanSmallByteLimit)
		out = append(out, newFinding(first.CaseID, r.ID(), title, sev, model.ConfidenceMedium, desc, []string{"T1046"}, capEvents(g.events)))
	}
	return out
}

// ---------- SSH connection burst observed in packet capture ----------

const (
	sshBurstMin          = 25
	sshBurstHighConns    = 50
	sshBurstHighEstConns = 25
)

type sshConnectionBurst struct{}

func (sshConnectionBurst) ID() string { return "ssh-connection-burst" }

func (sshConnectionBurst) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}, Within: []string{model.ArtifactNetworkCapture}}
}

func (r sshConnectionBurst) Evaluate(events []model.Event) []model.Finding {
	type pair struct{ client, server string }
	type group struct {
		conns int
		est   int
		evs   []model.Event
	}
	groups := map[pair]*group{}
	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.ArtifactType != model.ArtifactNetworkCapture ||
			e.Extra["session"] == "true" ||
			e.Extra["smb_event"] == "true" {
			continue
		}
		if proto := strings.ToLower(e.Extra["protocol"]); proto != "" && proto != "tcp" {
			continue
		}
		if e.NetworkDestPort != 22 && !strings.EqualFold(e.Extra["service_hint"], "ssh") {
			continue
		}
		if e.NetworkSource == "" || e.NetworkDest == "" {
			continue
		}
		k := pair{e.NetworkSource, e.NetworkDest}
		g := groups[k]
		if g == nil {
			g = &group{}
			groups[k] = g
		}
		c, _ := strconv.Atoi(e.Extra["connections"])
		est, _ := strconv.Atoi(e.Extra["established"])
		g.conns += c
		g.est += est
		g.evs = append(g.evs, e)
	}

	keys := make([]pair, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].client != keys[j].client {
			return keys[i].client < keys[j].client
		}
		return keys[i].server < keys[j].server
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		if g.conns < sshBurstMin {
			continue
		}
		sort.SliceStable(g.evs, func(i, j int) bool {
			if !g.evs[i].Timestamp.Equal(g.evs[j].Timestamp) {
				return g.evs[i].Timestamp.Before(g.evs[j].Timestamp)
			}
			return g.evs[i].ID < g.evs[j].ID
		})
		sev, conf := model.SeverityMedium, model.ConfidenceLow
		if g.conns >= sshBurstHighConns && g.est >= sshBurstHighEstConns {
			sev, conf = model.SeverityHigh, model.ConfidenceMedium
		}
		first := g.evs[0]
		title := fmt.Sprintf("%d SSH connections from %s to %s", g.conns, k.client, k.server)
		desc := fmt.Sprintf(
			"The capture shows %d separate TCP connections (%d established) from %s to the SSH service on %s starting %s. "+
				"A high rate of distinct SSH connections from one source is consistent with SSH password guessing or automated probing, "+
				"though automation frameworks and monitoring probes can also open repeated connections. Because SSH is encrypted, "+
				"the capture does not show which accounts were tried or whether any logon succeeded; corroborate with host authentication logs. "+
				"Times are the capturing machine's clock.",
			g.conns, g.est, k.client, k.server, first.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"))
		out = append(out, newFinding(first.CaseID, r.ID(), title, sev, conf, desc, []string{"T1110.001", "T1021.004"}, capEvents(g.evs)))
	}
	return out
}

// ---------- SMB lateral movement / webshell upload observed in capture ----------

type smbLateralMovementCapture struct{}

func (smbLateralMovementCapture) ID() string { return "smb-lateral-movement-capture" }

func (smbLateralMovementCapture) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}, Within: []string{model.ArtifactNetworkCapture}}
}

var (
	smbAdminExecExts = map[string]bool{
		".exe": true, ".dll": true, ".ps1": true, ".bat": true,
	}
	smbWebShellExts = map[string]bool{
		".aspx": true, ".ashx": true, ".asmx": true, ".jsp": true, ".jspx": true, ".php": true, ".phtml": true,
	}
)

func smbIsAdminShare(share string) (isAdmin, isC bool) {
	s := strings.TrimRight(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(share)), "/", `\`), `\`)
	if s == "admin$" || strings.HasSuffix(s, `\admin$`) {
		return true, false
	}
	if s == "c$" || strings.HasSuffix(s, `\c$`) {
		return false, true
	}
	return false, false
}

func smbRemoteExecToolName(baseLower string) bool {
	return baseLower == "psexesvc.exe" ||
		strings.Contains(baseLower, "paexec") ||
		strings.Contains(baseLower, "remcom") ||
		strings.Contains(baseLower, "csexec")
}

func (r smbLateralMovementCapture) Evaluate(events []model.Event) []model.Finding {
	type pair struct{ src, dst string }
	type group struct {
		hasAdminShare bool
		hasCShare     bool
		adminShares   []model.Event
		cShares       []model.Event
		remoteExec    []model.Event
		adminExec     []model.Event
		webScripts    []model.Event
		execNames     map[string]bool
		webNames      map[string]bool
	}
	groups := map[pair]*group{}
	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.ArtifactType != model.ArtifactNetworkCapture || e.Extra["smb_event"] != "true" {
			continue
		}
		if e.NetworkSource == "" || e.NetworkDest == "" {
			continue
		}
		k := pair{e.NetworkSource, e.NetworkDest}
		g := groups[k]
		if g == nil {
			g = &group{execNames: map[string]bool{}, webNames: map[string]bool{}}
			groups[k] = g
		}
		switch e.Extra["smb_action"] {
		case "tree_connect":
			isAdmin, isC := smbIsAdminShare(firstNonEmptyStr(e.Extra["smb_share"], e.FilePath))
			if isAdmin {
				g.hasAdminShare = true
				g.adminShares = append(g.adminShares, e)
			}
			if isC {
				g.hasCShare = true
				g.cShares = append(g.cShares, e)
			}
		case "file_create":
			name := firstNonEmptyStr(e.Extra["smb_file"], e.FilePath)
			base := model.LastElement(name)
			if base == "" {
				continue
			}
			ext := strings.ToLower(path.Ext(base))
			if smbRemoteExecToolName(base) {
				g.remoteExec = append(g.remoteExec, e)
				g.execNames[name] = true
			} else if smbAdminExecExts[ext] {
				g.adminExec = append(g.adminExec, e)
				g.execNames[name] = true
			}
			if smbWebShellExts[ext] {
				g.webScripts = append(g.webScripts, e)
				g.webNames[name] = true
			}
		}
	}

	keys := make([]pair, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].src != keys[j].src {
			return keys[i].src < keys[j].src
		}
		return keys[i].dst < keys[j].dst
	})

	sortedSet := func(m map[string]bool) []string {
		xs := make([]string, 0, len(m))
		for k := range m {
			xs = append(xs, k)
		}
		sort.Strings(xs)
		return xs
	}

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		// Case A: PsExec / remote service execution over ADMIN$ or C$.
		var caseAFiles []model.Event
		if g.hasAdminShare {
			caseAFiles = append(caseAFiles, g.remoteExec...)
			caseAFiles = append(caseAFiles, g.adminExec...)
		} else if g.hasCShare {
			caseAFiles = append(caseAFiles, g.remoteExec...)
		}
		if len(caseAFiles) > 0 {
			supporting := append(append([]model.Event{}, g.adminShares...), g.cShares...)
			supporting = append(supporting, caseAFiles...)
			sort.SliceStable(supporting, func(i, j int) bool {
				if !supporting[i].Timestamp.Equal(supporting[j].Timestamp) {
					return supporting[i].Timestamp.Before(supporting[j].Timestamp)
				}
				return supporting[i].ID < supporting[j].ID
			})
			fileList := map[string]bool{}
			for _, fe := range caseAFiles {
				fileList[firstNonEmptyStr(fe.Extra["smb_file"], fe.FilePath)] = true
			}
			names := sortedSet(fileList)
			first := supporting[0]
			title := fmt.Sprintf("SMB administrative share staging from %s to %s (%s)", k.src, k.dst, strings.Join(names, ", "))
			desc := fmt.Sprintf(
				"The capture shows SMB2 traffic from %s to %s connecting to an administrative share (ADMIN$/C$) and issuing file create "+
					"request(s) for executable or remote-service payload(s): %s (starting %s). Staging an executable or service binary over ADMIN$/C$ "+
					"is characteristic of PsExec-style remote execution and lateral movement. The capture records the SMB requests on the wire; "+
					"corroborate with host service installation (Event 7045) and process execution logs to verify whether execution occurred. "+
					"Times are the capturing machine's clock.",
				k.src, k.dst, strings.Join(names, ", "), first.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"))
			out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1021.002", "T1569.002", "T1570"}, capEvents(supporting)))
		}

		// Case B: Webshell / server-side script upload over SMB share.
		if len(g.webScripts) > 0 {
			supporting := append([]model.Event{}, g.webScripts...)
			sort.SliceStable(supporting, func(i, j int) bool {
				if !supporting[i].Timestamp.Equal(supporting[j].Timestamp) {
					return supporting[i].Timestamp.Before(supporting[j].Timestamp)
				}
				return supporting[i].ID < supporting[j].ID
			})
			names := sortedSet(g.webNames)
			first := supporting[0]
			title := fmt.Sprintf("Web script uploaded over SMB from %s to %s (%s)", k.src, k.dst, strings.Join(names, ", "))
			desc := fmt.Sprintf(
				"The capture shows SMB2 file create request(s) from %s to %s for server-side web script file(s): %s (starting %s). "+
					"Deploying web-script files (.aspx/.ashx/.jsp/.php) over an SMB share is a common technique for planting a web shell "+
					"or staging lateral movement payloads. The capture shows the SMB create request on the wire; corroborate with destination "+
					"filesystem and web server access logs. Times are the capturing machine's clock.",
				k.src, k.dst, strings.Join(names, ", "), first.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"))
			out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1505.003", "T1021.002"}, capEvents(supporting)))
		}
	}
	return out
}

// ---------- Apache ActiveMQ OpenWire RCE (CVE-2023-46604) in capture ----------

type openWireRCECapture struct{}

func (openWireRCECapture) ID() string { return "openwire-rce-capture" }

func (openWireRCECapture) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}, Within: []string{model.ArtifactNetworkCapture}}
}

func (r openWireRCECapture) Evaluate(events []model.Event) []model.Finding {
	var matched []model.Event
	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.ArtifactType != model.ArtifactNetworkCapture || e.Extra["openwire_class"] == "" {
			continue
		}
		matched = append(matched, e)
	}
	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].NetworkSource != matched[j].NetworkSource {
			return matched[i].NetworkSource < matched[j].NetworkSource
		}
		if matched[i].NetworkDest != matched[j].NetworkDest {
			return matched[i].NetworkDest < matched[j].NetworkDest
		}
		if matched[i].NetworkDestPort != matched[j].NetworkDestPort {
			return matched[i].NetworkDestPort < matched[j].NetworkDestPort
		}
		return matched[i].ID < matched[j].ID
	})
	var out []model.Finding
	for _, e := range matched {
		cls := e.Extra["openwire_class"]
		urlNote := ""
		if u := e.Extra["openwire_url"]; u != "" {
			urlNote = fmt.Sprintf(" referencing payload URL %s", u)
		}
		title := fmt.Sprintf("ActiveMQ OpenWire RCE payload from %s to %s:%d", e.NetworkSource, e.NetworkDest, e.NetworkDestPort)
		desc := fmt.Sprintf(
			"The capture shows a TCP conversation from %s to %s:%d starting %s carrying the Spring %s class instantiation payload%s. "+
				"This payload matches the Apache ActiveMQ OpenWire unsafe deserialization exploit pattern (CVE-2023-46604). "+
				"The capture establishes that the exploit payload crossed the wire; verify host process creation, outbound HTTP fetches, "+
				"and ActiveMQ logs to confirm whether exploitation succeeded. Times are the capturing machine's clock.",
			e.NetworkSource, e.NetworkDest, e.NetworkDestPort, e.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"), cls, urlNote)
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1190"}, []model.Event{e}))
	}
	return out
}

// ---------- Suspicious HTTP payload delivery in packet capture ----------

type suspiciousHTTPPayloadCapture struct{}

func (suspiciousHTTPPayloadCapture) ID() string { return "suspicious-http-payload-capture" }

func (suspiciousHTTPPayloadCapture) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}, Within: []string{model.ArtifactNetworkCapture}}
}

var (
	httpScriptExts = map[string]bool{
		".ps1": true, ".bat": true, ".cmd": true, ".vbs": true, ".vbe": true,
		".js": true, ".jse": true, ".hta": true, ".sh": true, ".py": true, ".wsf": true,
	}
	httpOffensiveScriptTokens = []string{
		"powerdump", "smbexec", "mimikatz", "powerview", "bloodhound", "sharphound", "rubeus", "invoke-",
	}
	httpImageExts = map[string]bool{
		".jpg": true, ".jpeg": true, ".png": true, ".gif": true,
	}
	httpStandardPorts = map[int]bool{
		80: true, 443: true, 8080: true, 8443: true,
	}
	httpBinaryExts = map[string]bool{
		".dll": true, ".exe": true, ".scr": true, ".msi": true,
	}
	httpDispositionRiskyExts = map[string]bool{
		".js": true, ".jse": true, ".vbs": true, ".vbe": true, ".hta": true, ".wsf": true,
		".ps1": true, ".bat": true, ".cmd": true, ".scr": true, ".exe": true, ".dll": true,
	}
	httpBinaryContentTypes = map[string]bool{
		"application/octet-stream":    true,
		"application/x-msdos-program": true,
		"application/x-dosexec":       true,
	}
	httpTrustedDomains = []string{
		"microsoft.com", "windowsupdate.com", "windows.net", "msedge.net", "sfx.ms",
		"akamai.net", "akamaiedge.net", "akamaitechnologies.com", "akamaihd.net", "akamai.com",
		"cloudflare.com", "cloudflare.net", "amazonaws.com",
		"github.com", "githubusercontent.com",
		"digicert.com", "verisign.com", "symantec.com", "sectigo.com", "letsencrypt.org",
		"mozilla.org", "google.com",
		"ubuntu.com", "debian.org", "fedoraproject.org", "centos.org", "redhat.com",
		"archive.ubuntu.com", "security.ubuntu.com",
		"pypi.org", "npmjs.org", "golang.org",
	}
	httpDynamicDNSSuffixes = []string{
		"duckdns.org", "serveirc.com", "ddns.net", "no-ip.org",
		"hopto.org", "zapto.org", "sytes.net", "ngrok.io",
	}
	httpRiskyTLDs = []string{
		".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".su", ".ru", ".cn",
	}
	httpFrontendJSPathMarkers = []string{
		"/js/", "/static/", "/assets/", "/dist/", "/build/", "/webpack",
		"/_next/", "/chunks/", "/ring/", "/plugins/", "/node_modules/",
		"/vendor/", "/lib/", "/scripts/", "/public/", "/media/",
		"/wp-content/", "/wp-includes/",
	}
	httpFrontendJSSuffixes = []string{
		".min.js", ".bundle.js", ".chunk.js", ".esm.js", ".umd.js", ".cjs.js",
	}
	httpFrontendJSLibNames = map[string]bool{
		"app.js": true, "main.js": true, "index.js": true, "common.js": true,
		"bundle.js": true, "vendor.js": true, "runtime.js": true, "polyfills.js": true,
		"sw.js": true, "service-worker.js": true, "jquery.js": true, "bootstrap.js": true,
	}
	httpFrontendJSThreatTokens = []string{
		"powerdump", "smbexec", "mimikatz", "powerview", "bloodhound", "sharphound", "rubeus", "invoke-",
		"shell", "payload", "beacon", "stager", "implant", "reverse", "dropper", "exploit", "backdoor",
		"wscript", "cscript", "ransom", "loader", "cobalt", "meterpreter",
	}
)

// isBenignFrontendJSAsset returns true when an HTTP .js response from a bare IP
// looks like a routine web application frontend bundle (static asset directory,
// minified/chunked bundle, or standard web library) rather than a staged dropper.
func isBenignFrontendJSAsset(uri, fname, sig string, hasDisp bool) bool {
	if hasDisp || runnableSignature(sig) {
		return false
	}
	lowName := strings.ToLower(strings.TrimSpace(fname))
	lowURI := strings.ToLower(strings.TrimSpace(uri))
	if q := strings.IndexByte(lowURI, '?'); q >= 0 {
		lowURI = lowURI[:q]
	}
	for _, tok := range httpFrontendJSThreatTokens {
		if strings.Contains(lowName, tok) || strings.Contains(lowURI, tok) {
			return false
		}
	}
	if httpFrontendJSLibNames[lowName] {
		return true
	}
	for _, suf := range httpFrontendJSSuffixes {
		if strings.HasSuffix(lowName, suf) {
			return true
		}
	}
	for _, marker := range httpFrontendJSPathMarkers {
		if strings.Contains(lowURI, marker) {
			return true
		}
	}
	return false
}

// isBrowserLoadedPrivateWebUIJSAsset suppresses standard frontend JavaScript
// assets (.js) fetched by a regular web browser (Mozilla UA + same-host Referer)
// from an RFC1918 private-network admin portal (e.g., router/firewall/intranet
// UI on port 80/443/8080/8443) when no Content-Disposition, runnable binary
// signature, or threat/WSH indicator is present.
func isBrowserLoadedPrivateWebUIJSAsset(e model.Event, hostName, fname, sig string, serverPort int, hasDisp bool) bool {
	if hasDisp || runnableSignature(sig) {
		return false
	}
	if serverPort != 0 && !httpStandardPorts[serverPort] {
		return false
	}
	addr, err := netip.ParseAddr(strings.Trim(hostName, "[]"))
	if err != nil || (!addr.IsPrivate() && !addr.IsLoopback()) {
		return false
	}
	ua := strings.ToLower(strings.TrimSpace(e.Extra["user_agent"]))
	if !strings.Contains(ua, "mozilla/") || isScriptOrCLIClientUA(ua) {
		return false
	}
	ref := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["referrer"], e.Extra["referer"], e.Extra["http_referer"])))
	if ref == "" || !strings.Contains(ref, strings.ToLower(hostName)) {
		return false
	}
	lowName := strings.ToLower(strings.TrimSpace(fname))
	lowURI := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["uri"], e.Extra["http_uri"])))
	for _, tok := range httpFrontendJSThreatTokens {
		if strings.Contains(lowName, tok) || strings.Contains(lowURI, tok) {
			return false
		}
	}
	if len(matchWSHDropperIndicators(e.Extra["script_indicators"], firstNonEmptyStr(e.Extra["body_preview"], e.Extra["http_response_body"]))) > 0 {
		return false
	}
	return true
}

func stripHostPort(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			return h[1:end]
		}
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		return h[:i]
	}
	return h
}

func domainMatchesSuffix(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func isTrustedHTTPDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if strings.Contains(h, "akamai") {
		return true
	}
	for _, dom := range httpTrustedDomains {
		if domainMatchesSuffix(h, dom) {
			return true
		}
	}
	return false
}

func isDynamicDNSHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, suf := range httpDynamicDNSSuffixes {
		if domainMatchesSuffix(h, suf) {
			return true
		}
	}
	return false
}

func isRiskyTLDHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, tld := range httpRiskyTLDs {
		if strings.HasSuffix(h, tld) {
			return true
		}
	}
	return false
}

func (r suspiciousHTTPPayloadCapture) Evaluate(events []model.Event) []model.Finding {
	type key struct{ pattern, client, server, sha string }
	type match struct {
		sev  string
		tech []string
		why  string
		evs  []model.Event
	}
	groups := map[key]*match{}
	addMatch := func(k key, sev string, tech []string, why string, e model.Event) {
		m := groups[k]
		if m == nil {
			m = &match{sev: sev, tech: tech, why: why}
			groups[k] = m
		} else if sev == model.SeverityHigh {
			m.sev = model.SeverityHigh
		}
		m.evs = append(m.evs, e)
	}

	for _, e := range byType(events, model.EventWebRequest) {
		if e.ArtifactType != model.ArtifactNetworkCapture || e.Extra["status"] != "200" || e.Extra["reassembly"] != "complete" {
			continue
		}
		rawHost := e.Extra["http_host"]
		if rawHost == "" {
			rawHost = e.NetworkDest
		}
		bareIP := ipLiteral(rawHost)
		hostName := stripHostPort(strings.ToLower(rawHost))
		fname := strings.ToLower(strings.TrimSpace(e.Extra["filename"]))
		ext := strings.ToLower(path.Ext(fname))
		sig := strings.ToLower(strings.TrimSpace(e.Extra["file_signature"]))
		ctype := strings.ToLower(strings.TrimSpace(e.Extra["content_type"]))
		if semi := strings.IndexByte(ctype, ';'); semi >= 0 {
			ctype = strings.TrimSpace(ctype[:semi])
		}
		size, _ := strconv.ParseUint(firstNonEmptyStr(e.Extra["response_size"], e.Extra["bytes"]), 10, 64)
		serverPort := e.NetworkDestPort
		if serverPort == 0 {
			serverPort, _ = strconv.Atoi(e.Extra["server_port"])
		}
		hasDisp := e.Extra["has_content_disposition"] == "true"
		bodyIsText := e.Extra["body_is_text"] == "true"
		sha := e.Extra["response_sha256"]

		// Pattern 1: Script staged over HTTP from bare IP.
		if bareIP && (strings.Contains(sig, "script") || httpScriptExts[ext]) {
			if ext == ".js" && (isBenignFrontendJSAsset(e.Extra["uri"], fname, e.Extra["file_signature"], hasDisp) ||
				isBrowserLoadedPrivateWebUIJSAsset(e, hostName, fname, e.Extra["file_signature"], serverPort, hasDisp)) {
				continue
			}
			sev := model.SeverityMedium
			for _, tok := range httpOffensiveScriptTokens {
				if strings.Contains(fname, tok) {
					sev = model.SeverityHigh
					break
				}
			}
			k := key{"bare_ip_script", e.NetworkSource, e.NetworkDest, sha}
			addMatch(k, sev, []string{"T1105"}, "a script staged over unencrypted HTTP from a bare IP address", e)
			continue
		}

		// Pattern 2: Masqueraded raster image payload (text/script body with binary
		// raster image MIME/extension, excluding text-based vector formats like SVG)
		// served from a bare IP or non-standard HTTP port.
		nonStdPort := serverPort > 0 && !httpStandardPorts[serverPort]
		isTextVectorImage := ctype == "image/svg+xml" || ext == ".svg" || ctype == "image/x-icon" || ctype == "image/vnd.microsoft.icon" || ext == ".ico"
		if (bareIP || nonStdPort) && !isTextVectorImage && (strings.HasPrefix(ctype, "image/") || httpImageExts[ext]) && sig == "" && bodyIsText && size >= 512 {
			k := key{"masqueraded_image", e.NetworkSource, e.NetworkDest, sha}
			addMatch(k, model.SeverityHigh, []string{"T1036", "T1105"}, "an HTTP response claiming to be an image whose body is printable text rather than image data", e)
			continue
		}

		// Pattern 3: Unencrypted HTTP download of executable/DLL or script attachment
		// from a suspicious/dynamic-DNS or untrusted named host.
		if !bareIP && !isTrustedHTTPDomain(hostName) {
			dynDNS := isDynamicDNSHost(hostName)
			riskyHost := dynDNS || isRiskyTLDHost(hostName)
			isBinaryDrop := runnableSignature(e.Extra["file_signature"]) && httpBinaryExts[ext] && httpBinaryContentTypes[ctype] && (hasDisp || riskyHost)
			isDispDrop := hasDisp && httpDispositionRiskyExts[ext]
			if isBinaryDrop || isDispDrop {
				sev := model.SeverityMedium
				if dynDNS && (runnableSignature(e.Extra["file_signature"]) || hasDisp) {
					sev = model.SeverityHigh
				}
				k := key{"untrusted_http_drop", e.NetworkSource, e.NetworkDest, sha}
				addMatch(k, sev, []string{"T1105"}, "an unencrypted HTTP executable or script download from an untrusted or dynamic-DNS host", e)
			}
		}
	}

	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.pattern != b.pattern {
			return a.pattern < b.pattern
		}
		if a.client != b.client {
			return a.client < b.client
		}
		if a.server != b.server {
			return a.server < b.server
		}
		return a.sha < b.sha
	})

	var out []model.Finding
	for _, k := range keys {
		m := groups[k]
		sort.SliceStable(m.evs, func(i, j int) bool {
			if !m.evs[i].Timestamp.Equal(m.evs[j].Timestamp) {
				return m.evs[i].Timestamp.Before(m.evs[j].Timestamp)
			}
			return m.evs[i].ID < m.evs[j].ID
		})
		e := m.evs[0]
		name := e.Extra["filename"]
		if name == "" {
			name = "(no file name)"
		}
		hostDisplay := firstNonEmptyStr(e.Extra["http_host"], k.server)
		var title string
		switch k.pattern {
		case "bare_ip_script":
			title = fmt.Sprintf("Script %s staged over HTTP from %s", name, k.server)
		case "masqueraded_image":
			title = fmt.Sprintf("Masqueraded image payload %s served over HTTP from %s", name, hostDisplay)
		default:
			title = fmt.Sprintf("Suspicious HTTP payload %s fetched from %s", name, hostDisplay)
		}
		desc := fmt.Sprintf(
			"The capture shows %s requesting %s%s over unencrypted HTTP at %s and receiving %s (%s bytes, SHA-256 %s), %d time(s). "+
				"The capture establishes that the payload reached the client on the wire; it does not show whether the file was saved "+
				"or executed on the endpoint. Corroborate with host process creation and filesystem artifacts. Times are the capturing machine's clock.",
			k.client, hostDisplay, e.Extra["uri"], e.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"),
			m.why, firstNonEmptyStr(e.Extra["response_size"], e.Extra["bytes"]), k.sha, len(m.evs))
		out = append(out, newFinding(e.CaseID, r.ID(), title, m.sev, model.ConfidenceMedium, desc, m.tech, capEvents(m.evs)))
	}
	return out
}
