package detect

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func networkWave3Rules() []Rule {
	return []Rule{
		networkProxyTunnelOrSuspiciousDownloadRule{},
	}
}

// ---------- Rule: network-proxy-tunnel-or-suspicious-download ----------

type networkProxyTunnelOrSuspiciousDownloadRule struct{}

func (networkProxyTunnelOrSuspiciousDownloadRule) ID() string {
	return "network-proxy-tunnel-or-suspicious-download"
}

func (networkProxyTunnelOrSuspiciousDownloadRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}, Within: []string{model.ArtifactSquidLog}}
}

var proxySuspiciousMIMEs = []string{
	"application/x-dosexec",
	"application/x-msdownload",
	"application/x-executable",
	"application/x-sh",
	"application/x-msi",
	"application/hta",
	"application/x-7z-compressed",
}

func isSuspiciousProxyMIME(mime string) bool {
	low := strings.ToLower(strings.TrimSpace(mime))
	for _, m := range proxySuspiciousMIMEs {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func (r networkProxyTunnelOrSuspiciousDownloadRule) Evaluate(events []model.Event) []model.Finding {
	seen := make(map[string]bool)
	type deniedGroup struct {
		caseID string
		src    string
		events []model.Event
	}
	deniedBySrc := make(map[string]*deniedGroup)
	var deniedKeys []string
	var findings []model.Finding

	for _, e := range byType(events, model.EventWebRequest) {
		if e.ArtifactType != model.ArtifactSquidLog && e.Extra["proxy"] != "squid" {
			continue
		}
		method := strings.ToUpper(e.Extra["method"])
		action := strings.ToUpper(e.Extra["proxy_action"])
		status := strings.TrimSpace(e.Extra["status"])
		host := strings.TrimSpace(e.Extra["http_host"])
		if host == "" {
			host = strings.TrimSpace(e.NetworkDest)
		}
		uri := strings.TrimSpace(e.Extra["uri"])
		mime := strings.TrimSpace(e.Extra["content_type"])

		// 1. Track burst of TCP_DENIED / 403 / 407 proxy denials.
		if strings.Contains(action, "DENIED") || status == "403" || status == "407" {
			dk := e.CaseID + "|" + e.NetworkSource
			dg, ok := deniedBySrc[dk]
			if !ok {
				dg = &deniedGroup{caseID: e.CaseID, src: e.NetworkSource}
				deniedBySrc[dk] = dg
				deniedKeys = append(deniedKeys, dk)
			}
			dg.events = append(dg.events, e)
			continue
		}

		// 2. CONNECT tunnel to bare IP or non-443 port (e.g. 22, 3389, 4444, 8443).
		if method == "CONNECT" && strings.HasPrefix(status, "2") {
			bareIP := ipLiteral(host) && !isPrivateOrLocalIP(host)
			nonStdPort := e.NetworkDestPort != 0 && e.NetworkDestPort != 443
			if bareIP || nonStdPort {
				key := fmt.Sprintf("connect|%s|%s|%s|%d", e.CaseID, e.NetworkSource, host, e.NetworkDestPort)
				if !seen[key] {
					seen[key] = true
					sev, conf := model.SeverityMedium, model.ConfidenceMedium
					reason := fmt.Sprintf("CONNECT tunnel to non-standard port %d (%s)", e.NetworkDestPort, host)
					if bareIP {
						sev, conf = model.SeverityHigh, model.ConfidenceHigh
						reason = fmt.Sprintf("CONNECT tunnel directly to external bare IP %s:%d", host, e.NetworkDestPort)
					}
					title := fmt.Sprintf("Suspicious Squid proxy %s from %s", reason, orDash(e.NetworkSource))
					desc := fmt.Sprintf(
						"Client %s (user: %s) established an HTTP proxy %s (status %s, bytes %s). "+
							"Tunneling directly to raw external IPs or non-HTTPS ports via corporate web proxies is commonly used to bypass egress controls for C2 or SSH/RDP tunneling (T1090 / T1071.001).",
						orDash(e.NetworkSource), orDash(e.User), reason, orDash(status), orDash(e.Extra["bytes"]))
					findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
						[]string{"T1090", "T1071.001"}, []model.Event{e}))
				}
			}
			continue
		}

		// 3. Suspicious executable/script/archive download over proxy.
		if (method == "GET" || method == "POST") && strings.HasPrefix(status, "2") {
			cleanURI := uri
			if q := strings.IndexAny(cleanURI, "?#"); q >= 0 {
				cleanURI = cleanURI[:q]
			}
			ext := strings.ToLower(path.Ext(cleanURI))
			suspExt := riskyTransferExts[ext] && ext != ".zip" // avoid noisy benign .zip unless from bare IP or exec MIME
			if ext == ".zip" && ipLiteral(host) {
				suspExt = true
			}
			suspMIME := isSuspiciousProxyMIME(mime)
			if suspExt || suspMIME {
				key := fmt.Sprintf("dl|%s|%s|%s|%s", e.CaseID, e.NetworkSource, host, cleanURI)
				if !seen[key] {
					seen[key] = true
					sev, conf := model.SeverityMedium, model.ConfidenceMedium
					if ipLiteral(host) && !isPrivateOrLocalIP(host) {
						sev, conf = model.SeverityHigh, model.ConfidenceHigh
					}
					title := fmt.Sprintf("Suspicious payload download via proxy (%s%s) by %s", host, cleanURI, orDash(e.NetworkSource))
					desc := fmt.Sprintf(
						"Client %s (user: %s) downloaded %s%s through Squid proxy (status %s, MIME %s, bytes %s). "+
							"Direct executable, script, or archive retrieval through a proxy—especially from bare IP addresses—indicates tool staging or initial delivery (T1105).",
						orDash(e.NetworkSource), orDash(e.User), host, cleanURI, orDash(status), orDash(mime), orDash(e.Extra["bytes"]))
					findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
						[]string{"T1105", "T1071.001"}, []model.Event{e}))
				}
			}
		}
	}

	sort.Strings(deniedKeys)
	for _, k := range deniedKeys {
		dg := deniedBySrc[k]
		if len(dg.events) < 10 {
			continue
		}
		title := fmt.Sprintf("Burst of %d denied Squid proxy requests from %s", len(dg.events), orDash(dg.src))
		desc := fmt.Sprintf(
			"Client %s generated %d proxy-denied requests (TCP_DENIED / 403 / 407), consistent with blocked C2 beaconing, proxy credential probing, or automated egress scanning (T1090).",
			orDash(dg.src), len(dg.events))
		findings = append(findings, newFinding(dg.caseID, r.ID(), title, model.SeverityMedium, model.ConfidenceMedium, desc,
			[]string{"T1090"}, capEvents(dg.events)))
	}

	return findings
}
