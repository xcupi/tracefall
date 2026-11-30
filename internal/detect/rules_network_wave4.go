package detect

import (
	"fmt"
	"strings"

	"tracefall/internal/model"
)

func networkWave4Rules() []Rule {
	return []Rule{
		networkEncryptedDNSDoHOrDoTRule{},
	}
}

// ---------- Rule: network-encrypted-dns-doh-or-dot ----------

type networkEncryptedDNSDoHOrDoTRule struct{}

func (networkEncryptedDNSDoHOrDoTRule) ID() string { return "network-encrypted-dns-doh-or-dot" }

func (networkEncryptedDNSDoHOrDoTRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventTLSHandshake, model.EventNetworkConnection, model.EventWebRequest}}
}

var (
	knownDoHHosts = map[string]bool{
		"dns.google":                 true,
		"dns.google.com":             true,
		"cloudflare-dns.com":         true,
		"mozilla.cloudflare-dns.com": true,
		"chrome.cloudflare-dns.com":  true,
		"dns.quad9.net":              true,
		"dns9.quad9.net":             true,
		"doh.opendns.com":            true,
		"dns.nextdns.io":             true,
		"doh.cleanbrowsing.org":      true,
		"dns.adguard.com":            true,
		"dns.adguard-dns.com":        true,
		"dns.alidns.com":             true,
		"doh.pub":                    true,
		"doh.dns.sb":                 true,
	}
	knownPublicDoHIPs = map[string]bool{
		"1.1.1.1":         true,
		"1.0.0.1":         true,
		"8.8.8.8":         true,
		"8.8.4.4":         true,
		"9.9.9.9":         true,
		"149.112.112.112": true,
		"208.67.222.222":  true,
		"208.67.220.220":  true,
	}
)

func (r networkEncryptedDNSDoHOrDoTRule) Evaluate(events []model.Event) []model.Finding {
	seen := make(map[string]bool)
	var findings []model.Finding

	emit := func(e model.Event, mode, target, sev, conf, detail string) {
		dk := fmt.Sprintf("%s|%s|%s|%s", e.CaseID, e.NetworkSource, strings.ToLower(target), mode)
		if seen[dk] {
			return
		}
		seen[dk] = true
		title := fmt.Sprintf("Encrypted DNS (%s) activity from %s to %s", strings.ToUpper(mode), orDash(e.NetworkSource), orDash(target))
		desc := fmt.Sprintf(
			"Host %s communicated with %s using %s (%s). "+
				"DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) encrypt name resolution and bypass enterprise DNS logging and filtering; verify whether this resolver is authorized (T1071.004 / T1572).",
			orDash(e.NetworkSource), orDash(target), strings.ToUpper(mode), detail)
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
			[]string{"T1071.004", "T1572"}, []model.Event{e}))
	}

	for _, e := range events {
		switch e.EventType {
		case model.EventWebRequest:
			uriLow := strings.ToLower(strings.TrimSpace(e.Extra["uri"]))
			mimeLow := strings.ToLower(strings.TrimSpace(e.Extra["content_type"]))
			hostLow := strings.ToLower(strings.TrimSpace(e.Extra["http_host"]))
			if hostLow == "" {
				hostLow = strings.ToLower(strings.TrimSpace(e.NetworkDest))
			}

			// Explicit RFC 8484 DoH path or MIME type (from decrypted TLS, proxy, or Zeek/Suricata)
			if strings.Contains(uriLow, "/dns-query") || strings.Contains(mimeLow, "application/dns-message") || strings.Contains(mimeLow, "application/dns-json") {
				sev, conf := model.SeverityHigh, model.ConfidenceHigh
				emit(e, "doh", hostLow, sev, conf, fmt.Sprintf("explicit RFC 8484 DoH request (%s, MIME %s)", orDash(e.Extra["uri"]), orDash(e.Extra["content_type"])))
				continue
			}
			if knownDoHHosts[hostLow] {
				emit(e, "doh", hostLow, model.SeverityMedium, model.ConfidenceMedium, "web/proxy request to known public DoH endpoint")
			}

		case model.EventTLSHandshake:
			sni := strings.ToLower(strings.TrimSpace(e.Extra["tls_server_name"]))
			dst := strings.TrimSpace(e.NetworkDest)
			transport := e.Extra["tls_transport"]
			if transport == "" {
				transport = "tcp"
			}

			if e.NetworkDestPort == 853 {
				sev, conf := model.SeverityMedium, model.ConfidenceMedium
				detail := fmt.Sprintf("port 853 %s handshake (SNI: %s)", transport, orDash(sni))
				if sni == "" || e.Extra["cert_self_signed"] == "true" {
					sev, conf = model.SeverityHigh, model.ConfidenceMedium
					detail += ", bare-IP or self-signed certificate"
				}
				target := sni
				if target == "" {
					target = dst
				}
				emit(e, "dot", target, sev, conf, detail)
				continue
			}

			if knownDoHHosts[sni] {
				sev, conf := model.SeverityMedium, model.ConfidenceMedium
				emit(e, "doh", sni, sev, conf, fmt.Sprintf("%s handshake to known public DoH SNI %q", strings.ToUpper(transport), sni))
				continue
			}
			if e.NetworkDestPort == 443 && knownPublicDoHIPs[dst] && sni == "" {
				emit(e, "doh", dst, model.SeverityMedium, model.ConfidenceMedium, fmt.Sprintf("bare-IP %s handshake to known public DoH resolver %s:443", strings.ToUpper(transport), dst))
			}

		case model.EventNetworkConnection:
			dst := strings.TrimSpace(e.NetworkDest)
			if e.NetworkDestPort == 853 && dst != "" && !isPrivateOrLocalIP(dst) {
				emit(e, "dot", dst, model.SeverityLow, model.ConfidenceMedium, fmt.Sprintf("outbound connection to external port 853 (%s)", orDash(e.Extra["protocol"])))
			}
		}
	}
	return findings
}
