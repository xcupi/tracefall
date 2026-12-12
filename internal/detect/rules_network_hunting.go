package detect

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

func networkWave1Rules() []Rule {
	return []Rule{
		networkDNSTunnelingOrDGARule{},
		networkC2BeaconingPeriodicRule{},
		networkSuspiciousTLSCertOrJA3Rule{},
		networkDataExfiltrationAsymmetryRule{},
		networkIDSHighSeverityAlertRule{},
		networkKerberosWireRoastingRule{},
	}
}

// ---------- Shared Network Helpers ----------

func isPrivateOrLocalIP(s string) bool {
	s = strings.TrimSpace(strings.Trim(s, "[]"))
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return true // non-IP / unresolved treated conservatively as non-external
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	ent := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// ---------- Rule 1: network-dns-tunneling-or-dga ----------

type networkDNSTunnelingOrDGARule struct{}

func (networkDNSTunnelingOrDGARule) ID() string { return "network-dns-tunneling-or-dga" }

func (networkDNSTunnelingOrDGARule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDNSQuery}}
}

var benignDNSSuffixes = []string{
	".in-addr.arpa", ".ip6.arpa", ".arpa", ".local", ".localdomain",
	".microsoft.com", ".windowsupdate.com", ".office.com", ".office365.com", ".live.com",
	".amazonaws.com", ".cloudfront.net", ".googleapis.com", ".gstatic.com", ".googleusercontent.com",
	".akamaiedge.net", ".akadns.net", ".fastly.net", ".cloudflare.com", ".apple.com", ".icloud.com",
}

func isBenignDNSQuery(q string) bool {
	q = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q)), ".")
	if q == "" || !strings.Contains(q, ".") {
		return true
	}
	if strings.HasPrefix(q, "_acme-challenge.") || strings.HasPrefix(q, "_dmarc.") ||
		strings.Contains(q, "._domainkey.") || strings.HasPrefix(q, "_spf.") ||
		strings.HasPrefix(q, "_ldap.") || strings.HasPrefix(q, "_kerberos.") ||
		strings.HasPrefix(q, "_gc.") || strings.HasPrefix(q, "_msdcs.") {
		return true
	}
	for _, suf := range benignDNSSuffixes {
		if strings.HasSuffix(q, suf) {
			return true
		}
	}
	return false
}

func splitDNSBaseAndSub(q string) (base, sub string) {
	q = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q)), ".")
	labels := strings.Split(q, ".")
	if len(labels) < 2 {
		return q, ""
	}
	baseLen := 2
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 && len(labels[len(labels)-2]) <= 3 {
		baseLen = 3
	}
	if len(labels) <= baseLen {
		return q, ""
	}
	return strings.Join(labels[len(labels)-baseLen:], "."), strings.Join(labels[:len(labels)-baseLen], ".")
}

func (r networkDNSTunnelingOrDGARule) Evaluate(events []model.Event) []model.Finding {
	type domGroup struct {
		caseID      string
		src         string
		base        string
		events      []model.Event
		uniqueSubs  map[string]bool
		txtSubs     map[string]bool
		apexTXT     int
		hexSubs     int
		totalSubLen int
		totalSubEnt float64
		maxLabelLen int
		maxLabelEnt float64
	}
	type dgaGroup struct {
		caseID        string
		src           string
		nxBaseDomains map[string]bool
		events        []model.Event
	}

	byBase := make(map[string]*domGroup)
	byDGA := make(map[string]*dgaGroup)
	var baseKeys, dgaKeys []string

	for _, e := range byType(events, model.EventDNSQuery) {
		q := strings.TrimSpace(e.Extra["dns_query"])
		if q == "" {
			q = strings.TrimSpace(e.NetworkDest)
		}
		if isBenignDNSQuery(q) {
			continue
		}
		src := orDash(e.NetworkSource)
		base, sub := splitDNSBaseAndSub(q)

		// Track DGA candidate: high-entropy NXDOMAIN across distinct base domains.
		rc := strings.ToUpper(e.Extra["rcode_name"])
		if rc == "NXDOMAIN" || e.Extra["rcode"] == "3" {
			firstLbl := strings.Split(base, ".")[0]
			if len(firstLbl) >= 10 && shannonEntropy(firstLbl) >= 3.4 {
				dk := e.CaseID + "|" + src
				dg, ok := byDGA[dk]
				if !ok {
					dg = &dgaGroup{caseID: e.CaseID, src: src, nxBaseDomains: make(map[string]bool)}
					byDGA[dk] = dg
					dgaKeys = append(dgaKeys, dk)
				}
				dg.nxBaseDomains[base] = true
				dg.events = append(dg.events, e)
			}
		}

		qt := strings.ToUpper(e.Extra["query_type"])
		if sub == "" {
			if qt == "TXT" || qt == "NULL" {
				gk := e.CaseID + "|" + src + "|" + base
				g, ok := byBase[gk]
				if !ok {
					g = &domGroup{
						caseID:     e.CaseID,
						src:        src,
						base:       base,
						uniqueSubs: make(map[string]bool),
						txtSubs:    make(map[string]bool),
					}
					byBase[gk] = g
					baseKeys = append(baseKeys, gk)
				}
				g.events = append(g.events, e)
				g.apexTXT++
			}
			continue
		}
		gk := e.CaseID + "|" + src + "|" + base
		g, ok := byBase[gk]
		if !ok {
			g = &domGroup{
				caseID:     e.CaseID,
				src:        src,
				base:       base,
				uniqueSubs: make(map[string]bool),
				txtSubs:    make(map[string]bool),
			}
			byBase[gk] = g
			baseKeys = append(baseKeys, gk)
		}
		g.events = append(g.events, e)

		if !g.uniqueSubs[sub] {
			g.uniqueSubs[sub] = true
			cleanSub := strings.ReplaceAll(sub, ".", "")
			g.totalSubLen += len(cleanSub)
			g.totalSubEnt += shannonEntropy(cleanSub)
			if len(cleanSub) >= 16 && isHexEncodedSubdomain(cleanSub) {
				g.hexSubs++
			}
		}
		for _, lbl := range strings.Split(sub, ".") {
			if len(lbl) > g.maxLabelLen {
				g.maxLabelLen = len(lbl)
				g.maxLabelEnt = shannonEntropy(lbl)
			}
		}
		if (qt == "TXT" || qt == "NULL" || qt == "CNAME") && len(sub) >= 16 {
			g.txtSubs[sub] = true
		}
	}

	sort.Strings(baseKeys)
	sort.Strings(dgaKeys)
	var findings []model.Finding

	for _, k := range baseKeys {
		g := byBase[k]
		uCount := len(g.uniqueSubs)
		avgLen := 0.0
		avgEnt := 0.0
		if uCount > 0 {
			avgLen = float64(g.totalSubLen) / float64(uCount)
			avgEnt = g.totalSubEnt / float64(uCount)
		}

		sev := ""
		conf := model.ConfidenceMedium
		reason := ""
		switch {
		case uCount >= 8 && avgLen >= 18 && avgEnt >= 3.6:
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			reason = fmt.Sprintf("%d unique high-entropy subdomains (avg len %.1f, avg entropy %.2f)", uCount, avgLen, avgEnt)
		case uCount >= 10 && g.hexSubs*10 >= uCount*8 && avgLen >= 20 && avgEnt >= 3.35:
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			reason = fmt.Sprintf("%d unique hex-encoded tunneling subdomains (avg len %.1f, avg entropy %.2f)", uCount, avgLen, avgEnt)
		case uCount >= 5 && g.maxLabelLen >= 45 && g.maxLabelEnt >= 3.5:
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			reason = fmt.Sprintf("%d unique subdomains with encoded labels up to %d chars (entropy %.2f)", uCount, g.maxLabelLen, g.maxLabelEnt)
		case len(g.txtSubs) >= 5:
			sev = model.SeverityHigh
			conf = model.ConfidenceMedium
			reason = fmt.Sprintf("%d distinct TXT/NULL/CNAME subdomain queries (>=16 chars)", len(g.txtSubs))
		case g.apexTXT >= 8:
			sev = model.SeverityMedium
			conf = model.ConfidenceMedium
			reason = fmt.Sprintf("%d repeated apex TXT/NULL queries (possible DNS C2 polling)", g.apexTXT)
		case g.maxLabelLen >= 52 && g.maxLabelEnt >= 3.8:
			sev = model.SeverityMedium
			conf = model.ConfidenceMedium
			reason = fmt.Sprintf("extremely long high-entropy DNS label (%d chars, entropy %.2f)", g.maxLabelLen, g.maxLabelEnt)
		}
		if sev == "" {
			continue
		}

		title := fmt.Sprintf("Potential DNS tunneling to %s from %s", g.base, g.src)
		desc := fmt.Sprintf(
			"Host %s issued %d DNS queries under base domain %q exhibiting %s. "+
				"Long high-entropy subdomains and burst TXT/NULL lookups are primary indicators of DNS C2 tunneling or exfiltration (T1071.004 / T1048.003).",
			g.src, len(g.events), g.base, reason)
		findings = append(findings, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1071.004", "T1048.003"}, capEvents(g.events)))
	}

	for _, k := range dgaKeys {
		dg := byDGA[k]
		if len(dg.nxBaseDomains) < 15 {
			continue
		}
		title := fmt.Sprintf("Potential DGA NXDOMAIN burst from %s (%d domains)", dg.src, len(dg.nxBaseDomains))
		desc := fmt.Sprintf(
			"Host %s generated NXDOMAIN lookups for %d distinct high-entropy domains. "+
				"A burst of unresolved algorithmic domain lookups is characteristic of Domain Generation Algorithm (DGA) C2 discovery (T1568.002).",
			dg.src, len(dg.nxBaseDomains))
		findings = append(findings, newFinding(dg.caseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium, desc,
			[]string{"T1568.002", "T1071.004"}, capEvents(dg.events)))
	}

	return findings
}

// ---------- Rule 2: network-c2-beaconing-periodic ----------

type networkC2BeaconingPeriodicRule struct{}

func (networkC2BeaconingPeriodicRule) ID() string { return "network-c2-beaconing-periodic" }

func (networkC2BeaconingPeriodicRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

var benignPeriodicPorts = map[int]bool{
	53: true, 67: true, 68: true, 123: true, 137: true, 138: true,
	161: true, 162: true, 5353: true, 5355: true,
}

func (r networkC2BeaconingPeriodicRule) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		caseID string
		src    string
		dst    string
		port   int
		events []model.Event
	}
	groups := make(map[string]*group)
	var keys []string

	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.Timestamp.IsZero() || e.NetworkSource == "" || e.NetworkDest == "" {
			continue
		}
		if benignPeriodicPorts[e.NetworkDestPort] {
			continue
		}
		// Skip parsed SMTP mail relays (multi-email bursts are handled by SMTP exfil rules).
		if strings.EqualFold(e.Extra["application"], "smtp") || e.NetworkDestPort == 25 || e.NetworkDestPort == 587 {
			continue
		}
		// Skip loopback/multicast and internal AD infrastructure ports.
		if isLoopbackOrMulticast(e.NetworkDest) {
			continue
		}
		if isPrivateOrLocalIP(e.NetworkDest) && (e.NetworkDestPort == 88 || e.NetworkDestPort == 389 || e.NetworkDestPort == 636 || e.NetworkDestPort == 3268) {
			continue
		}
		// Skip PCAP aggregated conversation summaries (multiple connections collapsed into 1 row).
		if c, _ := strconv.Atoi(e.Extra["connections"]); c > 1 {
			continue
		}

		gk := fmt.Sprintf("%s|%s|%s|%d", e.CaseID, e.NetworkSource, e.NetworkDest, e.NetworkDestPort)
		g, ok := groups[gk]
		if !ok {
			g = &group{caseID: e.CaseID, src: e.NetworkSource, dst: e.NetworkDest, port: e.NetworkDestPort}
			groups[gk] = g
			keys = append(keys, gk)
		}
		g.events = append(g.events, e)
	}

	sort.Strings(keys)
	var findings []model.Finding

	for _, k := range keys {
		g := groups[k]
		if len(g.events) < 10 {
			continue
		}
		sort.SliceStable(g.events, func(i, j int) bool { return g.events[i].Timestamp.Before(g.events[j].Timestamp) })
		span := g.events[len(g.events)-1].Timestamp.Sub(g.events[0].Timestamp)
		if span < 10*time.Minute {
			continue
		}

		var deltas []float64
		for i := 1; i < len(g.events); i++ {
			dt := g.events[i].Timestamp.Sub(g.events[i-1].Timestamp).Seconds()
			if dt >= 0.5 {
				deltas = append(deltas, dt)
			}
		}
		if len(deltas) < 9 {
			continue
		}

		sorted := append([]float64(nil), deltas...)
		sort.Float64s(sorted)
		median := sorted[len(sorted)/2]
		if median < 5.0 || median > 3600.0 {
			continue
		}

		mean := 0.0
		for _, d := range deltas {
			mean += d
		}
		mean /= float64(len(deltas))
		if mean <= 0 {
			continue
		}
		varSq := 0.0
		for _, d := range deltas {
			diff := d - mean
			varSq += diff * diff
		}
		cv := math.Sqrt(varSq/float64(len(deltas))) / mean
		if cv > 0.15 {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if !isPrivateOrLocalIP(g.dst) {
			sev = model.SeverityHigh
		}
		if cv <= 0.08 && len(g.events) >= 15 {
			conf = model.ConfidenceHigh
		}

		title := fmt.Sprintf("Periodic C2 beaconing pattern from %s to %s:%d (every ~%.0fs)", g.src, g.dst, g.port, median)
		desc := fmt.Sprintf(
			"Observed %d connections from %s to %s:%d over %s with median inter-arrival interval %.1fs and low jitter (CV=%.3f). "+
				"Regular periodic outbound intervals are characteristic of automated C2 beaconing (T1071); verify whether a legitimate polling service accounts for this endpoint.",
			len(g.events), g.src, g.dst, g.port, span.Round(time.Second), median, cv)
		findings = append(findings, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1071", "T1573"}, capEvents(g.events)))
	}
	return findings
}

func isLoopbackOrMulticast(s string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(strings.Trim(s, "[]")))
	if err != nil {
		return false
	}
	return addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified()
}

// ---------- Rule 3: network-suspicious-tls-cert-or-ja3 ----------

type networkSuspiciousTLSCertOrJA3Rule struct{}

func (networkSuspiciousTLSCertOrJA3Rule) ID() string { return "network-suspicious-tls-cert-or-ja3" }

func (networkSuspiciousTLSCertOrJA3Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventTLSHandshake}}
}

var (
	knownOffensiveJA3 = map[string]string{
		"72a589da586844d7f0818ce684948eea": "Cobalt Strike (WinINet/Default)",
		"a0e9f5d64349fb13191bc781f81f42e1": "Cobalt Strike / Java C2",
		"e35df3e00ca4ef31d42b34bebaa2f86e": "Metasploit / Meterpreter",
		"6734f37431670b3ab4292b8f60f29984": "Trickbot TLS client",
		"51c64c77e60f3980eea90869b68c58a8": "Dridex TLS client",
	}
	knownOffensiveJA3S = map[string]string{
		"ae4edc6faf64d08308082ad26be60767": "Cobalt Strike Team Server",
		"fd4bc6cea4877646ccd62f0792ec0b62": "Cobalt Strike Team Server (Java)",
	}
	suspiciousCertSubstrings = []string{
		"major cobalt strike", "cobalt strike", "metasploit", "sliver", "covenant", "havoc",
	}
)

func (r networkSuspiciousTLSCertOrJA3Rule) Evaluate(events []model.Event) []model.Finding {
	seen := make(map[string]bool)
	var findings []model.Finding

	for _, e := range byType(events, model.EventTLSHandshake) {
		ja3 := strings.ToLower(strings.TrimSpace(e.Extra["ja3"]))
		ja3s := strings.ToLower(strings.TrimSpace(e.Extra["ja3s"]))
		subj := e.Extra["cert_subject"]
		subjLow := strings.ToLower(subj)
		selfSigned := e.Extra["cert_self_signed"] == "true"
		sni := strings.TrimSpace(e.Extra["tls_server_name"])
		externalDst := e.NetworkDest != "" && !isPrivateOrLocalIP(e.NetworkDest)

		var (
			reasonKey string
			reason    string
			sev       string
			conf      string
		)

		if label, ok := knownOffensiveJA3[ja3]; ok {
			// Windows SChannel shares JA3 a0e9f5d64349fb13191bc781f81f42e1 with
			// some Java/C2 clients; suppress first-party Microsoft SNIs unless
			// corroborated by an offensive JA3S or certificate subject.
			if ja3 == "a0e9f5d64349fb13191bc781f81f42e1" && isFirstPartyMicrosoftSNI(sni) {
				// fall through to JA3S/cert checks
			} else {
				reasonKey = "ja3:" + ja3
				reason = fmt.Sprintf("known offensive TLS client JA3 fingerprint %s (%s)", ja3, label)
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
			}
		} else if label, ok := knownOffensiveJA3S[ja3s]; ok {
			// Standard Windows/Azure TLS 1.2 ServerHello cipher/extension tuples
			// share JA3S ae4edc6faf64d08308082ad26be60767 with default Team Server
			// stacks; suppress first-party Microsoft SNIs unless corroborated by
			// an offensive certificate subject.
			if ja3s == "ae4edc6faf64d08308082ad26be60767" && isFirstPartyMicrosoftSNI(sni) {
				// fall through to cert checks
			} else {
				reasonKey = "ja3s:" + ja3s
				reason = fmt.Sprintf("known offensive TLS server JA3S fingerprint %s (%s)", ja3s, label)
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
			}
		} else if tok := matchedCertToken(subjLow); tok != "" {
			reasonKey = "cert_cn:" + tok
			reason = fmt.Sprintf("known offensive framework certificate subject %q", subj)
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
		} else if selfSigned && externalDst {
			reasonKey = "self_signed_ext"
			sev, conf = model.SeverityMedium, model.ConfidenceMedium
			reason = fmt.Sprintf("self-signed X.509 certificate (%q) from external IP %s", orDash(subj), e.NetworkDest)
			if sni == "" {
				sev, conf = model.SeverityHigh, model.ConfidenceMedium
				reason += " with no SNI (bare-IP TLS)"
			}
		} else if externalDst && e.Extra["cert_not_after"] != "" && !e.Timestamp.IsZero() {
			if na, err := time.Parse(time.RFC3339, e.Extra["cert_not_after"]); err == nil {
				if e.Timestamp.After(na.Add(24 * time.Hour)) {
					reasonKey = "expired_cert"
					sev, conf = model.SeverityMedium, model.ConfidenceLow
					reason = fmt.Sprintf("expired X.509 certificate (expired %s, subject %q) on external host %s", na.Format("2006-01-02"), orDash(subj), e.NetworkDest)
				}
			}
		}

		if reason == "" {
			continue
		}
		dk := fmt.Sprintf("%s|%s|%s|%d|%s", e.CaseID, e.NetworkSource, e.NetworkDest, e.NetworkDestPort, reasonKey)
		if seen[dk] {
			continue
		}
		seen[dk] = true

		title := fmt.Sprintf("Suspicious TLS handshake to %s:%d (%s)", orDash(e.NetworkDest), e.NetworkDestPort, reasonKey)
		desc := fmt.Sprintf(
			"TLS handshake from %s to %s:%d (SNI: %s, JA3: %s, JA4: %s) matched %s. "+
				"Anomalous TLS fingerprints and default/self-signed external certificates frequently indicate C2 infrastructure (T1573.002).",
			orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort, orDash(sni), orDash(ja3), orDash(e.Extra["ja4"]), reason)
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
			[]string{"T1573.002", "T1587.003"}, []model.Event{e}))
	}
	return findings
}

func matchedCertToken(subjLow string) string {
	for _, tok := range suspiciousCertSubstrings {
		if strings.Contains(subjLow, tok) {
			return tok
		}
	}
	return ""
}

// ---------- Rule 4: network-data-exfiltration-asymmetry ----------

type networkDataExfiltrationAsymmetryRule struct{}

func (networkDataExfiltrationAsymmetryRule) ID() string { return "network-data-exfiltration-asymmetry" }

func (networkDataExfiltrationAsymmetryRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

const (
	exfilMinOutboundBytes           = 10 * 1024 * 1024 // 10 MiB
	exfilHighOutboundBytes          = 50 * 1024 * 1024 // 50 MiB
	internalStagingMinOutboundBytes = 20 * 1024 * 1024 // 20 MiB
)

var internalStagingExcludedPorts = map[int]bool{
	445:  true, // SMB
	139:  true, // NetBIOS-SSN
	2049: true, // NFS
	3260: true, // iSCSI
	1433: true, // MSSQL
	3306: true, // MySQL
	5432: true, // PostgreSQL
	9200: true, // Elasticsearch
	22:   true, // SSH/SCP/SFTP
	443:  true, // HTTPS
}

func isPrivateNonLoopbackIP(s string) bool {
	s = strings.TrimSpace(strings.Trim(s, "[]"))
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return addr.IsPrivate() && !addr.IsLoopback()
}

func (r networkDataExfiltrationAsymmetryRule) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		caseID   string
		src      string
		dst      string
		port     int
		internal bool
		outBytes int64
		inBytes  int64
		events   []model.Event
	}
	groups := make(map[string]*group)
	var keys []string

	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.NetworkDest == "" {
			continue
		}
		isInternal := isPrivateOrLocalIP(e.NetworkDest)
		if isInternal {
			if !isPrivateNonLoopbackIP(e.NetworkDest) || e.NetworkDestPort == 0 || internalStagingExcludedPorts[e.NetworkDestPort] {
				continue
			}
		}
		outB, err1 := strconv.ParseInt(e.Extra["bytes_to_server"], 10, 64)
		if err1 != nil || outB <= 0 {
			continue
		}
		inB, _ := strconv.ParseInt(e.Extra["bytes_to_client"], 10, 64)

		gk := fmt.Sprintf("%s|%s|%s|%d", e.CaseID, e.NetworkSource, e.NetworkDest, e.NetworkDestPort)
		g, ok := groups[gk]
		if !ok {
			g = &group{caseID: e.CaseID, src: e.NetworkSource, dst: e.NetworkDest, port: e.NetworkDestPort, internal: isInternal}
			groups[gk] = g
			keys = append(keys, gk)
		}
		g.outBytes += outB
		g.inBytes += inB
		g.events = append(g.events, e)
	}

	sort.Strings(keys)
	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		denom := g.inBytes
		if denom < 1 {
			denom = 1
		}
		ratio := float64(g.outBytes) / float64(denom)
		outMiB := float64(g.outBytes) / (1024 * 1024)
		inMiB := float64(g.inBytes) / (1024 * 1024)

		if g.internal {
			if g.outBytes < internalStagingMinOutboundBytes || g.inBytes >= g.outBytes/100 {
				continue
			}
			sev := model.SeverityMedium
			conf := model.ConfidenceMedium
			if g.outBytes >= exfilHighOutboundBytes || g.inBytes == 0 {
				sev = model.SeverityHigh
				conf = model.ConfidenceHigh
			}
			title := fmt.Sprintf("Asymmetric one-way internal bulk transfer from %s to %s:%d (%.1f MiB sent)", g.src, g.dst, g.port, outMiB)
			desc := fmt.Sprintf(
				"Host %s transmitted %.2f MiB one-way outbound to internal destination %s:%d while receiving %.2f MiB (outbound/inbound ratio %.1fx across %d flow(s)). "+
					"Large unframed one-way bulk transfers to non-storage internal ports indicate raw-TCP staging or archive exfiltration (T1074.002 / T1041).",
				g.src, outMiB, g.dst, g.port, inMiB, ratio, len(g.events))
			findings = append(findings, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
				[]string{"T1074.002", "T1041"}, capEvents(g.events)))
			continue
		}

		if g.outBytes < exfilMinOutboundBytes {
			continue
		}
		if ratio < 5.0 {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if g.outBytes >= exfilHighOutboundBytes || ratio >= 20.0 || (g.port != 80 && g.port != 443) {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		title := fmt.Sprintf("Asymmetric outbound data transfer from %s to external %s:%d (%.1f MiB sent)", g.src, g.dst, g.port, outMiB)
		desc := fmt.Sprintf(
			"Host %s transmitted %.2f MiB outbound to external destination %s:%d while receiving %.2f MiB (outbound/inbound ratio %.1fx across %d flow(s)). "+
				"Large one-way outbound volume to an external endpoint is a primary indicator of data exfiltration (T1041 / T1048).",
			g.src, outMiB, g.dst, g.port, inMiB, ratio, len(g.events))
		findings = append(findings, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1041", "T1048"}, capEvents(g.events)))
	}
	return findings
}

// ---------- Rule 5: network-ids-high-severity-alert ----------

type networkIDSHighSeverityAlertRule struct{}

func (networkIDSHighSeverityAlertRule) ID() string { return "network-ids-high-severity-alert" }

func (networkIDSHighSeverityAlertRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkAlert}}
}

func (r networkIDSHighSeverityAlertRule) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		caseID   string
		sig      string
		src      string
		dst      string
		sev      string
		conf     string
		category string
		provider string
		events   []model.Event
	}
	groups := make(map[string]*group)
	var keys []string

	for _, e := range byType(events, model.EventNetworkAlert) {
		sevRaw := strings.ToLower(e.Extra["alert_severity"])
		if sevRaw != "high" && sevRaw != "critical" && sevRaw != "medium" {
			continue
		}
		sig := strings.TrimSpace(e.Extra["alert_signature"])
		if sig == "" {
			sig = "Network IDS Alert"
		}
		gk := fmt.Sprintf("%s|%s|%s|%s", e.CaseID, strings.ToLower(sig), e.NetworkSource, e.NetworkDest)
		g, ok := groups[gk]
		if !ok {
			sev := model.SeverityMedium
			conf := model.ConfidenceMedium
			if sevRaw == "high" || sevRaw == "critical" {
				sev = model.SeverityHigh
				conf = model.ConfidenceHigh
			}
			g = &group{
				caseID:   e.CaseID,
				sig:      sig,
				src:      e.NetworkSource,
				dst:      e.NetworkDest,
				sev:      sev,
				conf:     conf,
				category: e.Extra["alert_category"],
				provider: e.Provider,
			}
			groups[gk] = g
			keys = append(keys, gk)
		}
		g.events = append(g.events, e)
	}

	sort.Strings(keys)
	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		title := fmt.Sprintf("%s alert: %s (%s -> %s)", orDash(g.provider), g.sig, orDash(g.src), orDash(g.dst))
		desc := fmt.Sprintf(
			"Network IDS/NSM sensor (%s) triggered %d alert(s) for signature %q (category: %s) between %s and %s.",
			orDash(g.provider), len(g.events), g.sig, orDash(g.category), orDash(g.src), orDash(g.dst))
		findings = append(findings, newFinding(g.caseID, r.ID(), title, g.sev, g.conf, desc,
			[]string{"T1190", "T1071", "T1046"}, capEvents(g.events)))
	}
	return findings
}

// ---------- Rule 6: network-kerberos-wire-roasting ----------

type networkKerberosWireRoastingRule struct{}

func (networkKerberosWireRoastingRule) ID() string { return "network-kerberos-wire-roasting" }

func (networkKerberosWireRoastingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkKerberos}}
}

func (r networkKerberosWireRoastingRule) Evaluate(events []model.Event) []model.Finding {
	type tgsGroup struct {
		caseID string
		src    string
		client string
		spns   map[string]bool
		events []model.Event
	}
	type asFailGroup struct {
		caseID string
		src    string
		events []model.Event
	}

	tgsBySrc := make(map[string]*tgsGroup)
	asBySrc := make(map[string]*asFailGroup)
	var tgsKeys, asKeys []string

	for _, e := range byType(events, model.EventNetworkKerberos) {
		reqType := strings.ToUpper(e.Extra["krb_request_type"])
		cipherLow := strings.ToLower(e.Extra["krb_cipher"])
		weak := e.Extra["krb_weak_encryption"] == "true" ||
			strings.Contains(cipherLow, "rc4") ||
			strings.Contains(cipherLow, "arcfour") ||
			cipherLow == "23" || cipherLow == "0x17"

		svc := strings.TrimSpace(e.Extra["krb_service"])
		svcLow := strings.ToLower(svc)

		if strings.Contains(reqType, "TGS") && weak && svc != "" && !strings.HasPrefix(svcLow, "krbtgt/") && !strings.HasSuffix(svc, "$") {
			gk := e.CaseID + "|" + e.NetworkSource
			g, ok := tgsBySrc[gk]
			if !ok {
				g = &tgsGroup{caseID: e.CaseID, src: e.NetworkSource, client: e.Extra["krb_client"], spns: make(map[string]bool)}
				tgsBySrc[gk] = g
				tgsKeys = append(tgsKeys, gk)
			}
			g.spns[svc] = true
			g.events = append(g.events, e)
		}

		if strings.Contains(reqType, "AS") {
			suc := strings.ToLower(e.Extra["krb_success"])
			errMsg := strings.ToUpper(e.Extra["krb_error_msg"])
			if suc == "false" || suc == "f" || strings.Contains(errMsg, "PREAUTH") || strings.Contains(errMsg, "PRINCIPAL_UNKNOWN") {
				ak := e.CaseID + "|" + e.NetworkSource
				ag, ok := asBySrc[ak]
				if !ok {
					ag = &asFailGroup{caseID: e.CaseID, src: e.NetworkSource}
					asBySrc[ak] = ag
					asKeys = append(asKeys, ak)
				}
				ag.events = append(ag.events, e)
			}
		}
	}

	sort.Strings(tgsKeys)
	sort.Strings(asKeys)
	var findings []model.Finding

	for _, k := range tgsKeys {
		g := tgsBySrc[k]
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if len(g.spns) >= 3 {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		spnList := make([]string, 0, len(g.spns))
		for s := range g.spns {
			spnList = append(spnList, s)
		}
		sort.Strings(spnList)
		title := fmt.Sprintf("Kerberos wire RC4 TGS ticket request(s) from %s (%d SPN(s))", orDash(g.src), len(spnList))
		desc := fmt.Sprintf(
			"Host %s (principal %s) requested Kerberos TGS service tickets using weak RC4 encryption (etype 23) for %d service(s): %s. "+
				"Requesting RC4-encrypted TGS tickets across service SPNs is a primary network indicator of Kerberoasting (T1558.003).",
			orDash(g.src), orDash(g.client), len(spnList), strings.Join(spnList, ", "))
		findings = append(findings, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1558.003"}, capEvents(g.events)))
	}

	for _, k := range asKeys {
		ag := asBySrc[k]
		if len(ag.events) < 10 {
			continue
		}
		title := fmt.Sprintf("Kerberos AS-REQ authentication failure burst from %s (%d failures)", orDash(ag.src), len(ag.events))
		desc := fmt.Sprintf(
			"Host %s generated %d failed Kerberos AS-REQ exchanges on the wire, consistent with Kerberos user enumeration, password spraying, or AS-REP roasting probes (T1558.004 / T1110).",
			orDash(ag.src), len(ag.events))
		findings = append(findings, newFinding(ag.caseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium, desc,
			[]string{"T1558.004", "T1110"}, capEvents(ag.events)))
	}

	return findings
}
