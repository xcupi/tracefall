package detect

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

// Wave 5 enterprise DFIR detection rules covering:
// - SMB2 wire-level password spraying & subsequent credential compromise (T1110.003)
// - WinRM HTTP/HTTPS (/wsman) remote management sessions & offensive clients (T1021.006)

func dfirGapWave5Rules() []Rule {
	return []Rule{
		networkSMBPasswordSprayRule{},
		networkWinRMRemoteSessionRule{},
	}
}

// ---------- 1. Network SMB2 Password Spray / Credential Compromise ----------

type networkSMBPasswordSprayRule struct{}

func (networkSMBPasswordSprayRule) ID() string { return "network-smb-password-spray" }

func (networkSMBPasswordSprayRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

func isSMB2SessionSetupCommand(e model.Event) bool {
	cmd := strings.ToUpper(strings.TrimSpace(firstNonEmptyStr(
		e.Extra["smb_command"], e.Extra["smb_op"], e.Extra["smb2_command"],
	)))
	if cmd == "" {
		return true
	}
	return strings.Contains(cmd, "SESSION_SETUP") || cmd == "1" || cmd == "0X0001" || cmd == "0X1"
}

func classifySMB2AuthStatus(ntstatus, statusName string) (kind string, label string) {
	code := strings.ToLower(strings.TrimSpace(ntstatus))
	name := strings.ToUpper(strings.TrimSpace(statusName))

	switch {
	case name == "STATUS_LOGON_FAILURE" || code == "0xc000006d":
		return "failure", "STATUS_LOGON_FAILURE"
	case name == "STATUS_ACCESS_DENIED" || code == "0xc0000022":
		return "failure", "STATUS_ACCESS_DENIED"
	case name == "STATUS_ACCOUNT_LOCKED_OUT" || code == "0xc0000234":
		return "failure", "STATUS_ACCOUNT_LOCKED_OUT"
	case name == "STATUS_SUCCESS" || code == "0x00000000" || code == "0x0":
		return "success", "STATUS_SUCCESS"
	default:
		return "", ""
	}
}

func (r networkSMBPasswordSprayRule) Evaluate(events []model.Event) []model.Finding {
	type authObs struct {
		ev    model.Event
		kind  string
		label string
		host  string
		user  string
	}
	type group struct {
		caseID string
		srcIP  string
		obs    []authObs
	}

	groups := make(map[string]*group)
	var keys []string

	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.ArtifactType != model.ArtifactNetworkCapture {
			continue
		}
		ntstatus := strings.TrimSpace(e.Extra["smb_ntstatus"])
		statusName := strings.TrimSpace(e.Extra["smb_status_name"])
		if ntstatus == "" && statusName == "" {
			continue
		}
		if !isSMB2SessionSetupCommand(e) {
			continue
		}
		kind, label := classifySMB2AuthStatus(ntstatus, statusName)
		if kind == "" {
			continue
		}
		srcIP := strings.TrimSpace(e.NetworkSource)
		if srcIP == "" {
			continue
		}

		dstHost := strings.TrimSpace(e.NetworkDest)
		user := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(
			e.User, e.Extra["ntlm_user"], e.Extra["smb_user"], e.Extra["username"], e.Extra["account"],
		)))

		gk := e.CaseID + "|" + srcIP
		g, ok := groups[gk]
		if !ok {
			g = &group{caseID: e.CaseID, srcIP: srcIP}
			groups[gk] = g
			keys = append(keys, gk)
		}
		g.obs = append(g.obs, authObs{
			ev:    e,
			kind:  kind,
			label: label,
			host:  dstHost,
			user:  user,
		})
	}

	sort.Strings(keys)
	var out []model.Finding

	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.obs, func(i, j int) bool {
			ti, tj := g.obs[i].ev.Timestamp, g.obs[j].ev.Timestamp
			if !ti.IsZero() && !tj.IsZero() && !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return false
		})

		failCount := 0
		failHosts := make(map[string]bool)
		failUsers := make(map[string]bool)
		failStatuses := make(map[string]bool)
		successCount := 0
		successHosts := make(map[string]bool)
		successUsers := make(map[string]bool)
		var supporting []model.Event

		for _, o := range g.obs {
			if o.kind == "failure" {
				failCount++
				failStatuses[o.label] = true
				if o.host != "" {
					failHosts[o.host] = true
				}
				if o.user != "" {
					failUsers[o.user] = true
				}
				supporting = append(supporting, o.ev)
			} else if o.kind == "success" && failCount > 0 {
				successCount++
				if o.host != "" {
					successHosts[o.host] = true
				}
				if o.user != "" {
					successUsers[o.user] = true
				}
				supporting = append(supporting, o.ev)
			}
		}

		if failCount < 5 && len(failUsers) < 3 && len(failHosts) < 3 {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		techniques := []string{"T1110.003"}
		if successCount > 0 {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			techniques = []string{"T1110.003", "T1078"}
			if failCount >= 10 && len(failHosts) >= 2 {
				sev = model.SeverityCritical
			}
		}

		var details []string
		details = append(details, fmt.Sprintf("%d SMB2 SESSION_SETUP failure(s) (%s)", failCount, strings.Join(sortedKeys(failStatuses), ", ")))
		if len(failHosts) > 0 {
			details = append(details, fmt.Sprintf("%d target host(s) [%s]", len(failHosts), strings.Join(sortedKeys(failHosts), ", ")))
		}
		if len(failUsers) > 0 {
			details = append(details, fmt.Sprintf("%d target account(s) [%s]", len(failUsers), strings.Join(sortedKeys(failUsers), ", ")))
		}

		title := fmt.Sprintf("SMB2 password spraying activity from %s (%d auth failures)", g.srcIP, failCount)
		successNote := ""
		if successCount > 0 {
			title = fmt.Sprintf("SMB2 password spraying from %s followed by authentication success (%d failures, %d successes)", g.srcIP, failCount, successCount)
			var succParts []string
			if len(successUsers) > 0 {
				succParts = append(succParts, "accounts: "+strings.Join(sortedKeys(successUsers), ", "))
			}
			if len(successHosts) > 0 {
				succParts = append(succParts, "hosts: "+strings.Join(sortedKeys(successHosts), ", "))
			}
			if len(succParts) > 0 {
				successNote = fmt.Sprintf(" Corroborated by %d subsequent STATUS_SUCCESS response(s) (%s), indicating likely credential compromise.", successCount, strings.Join(succParts, "; "))
			} else {
				successNote = fmt.Sprintf(" Corroborated by %d subsequent STATUS_SUCCESS response(s), indicating likely credential compromise.", successCount)
			}
		}

		desc := fmt.Sprintf(
			"Packet capture recorded %s originating from %s (%s).%s Repeated SMB2 SESSION_SETUP authentication failures across accounts or hosts indicate network-level password spraying or credential stuffing (T1110.003).",
			strings.Join(details, " across "), g.srcIP, formatEventsSpan(supporting), successNote,
		)

		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc, techniques, capEvents(supporting)))
	}

	return out
}

// ---------- 2. Network WinRM Remote Session (/wsman on 5985/5986) ----------

type networkWinRMRemoteSessionRule struct{}

func (networkWinRMRemoteSessionRule) ID() string { return "network-winrm-remote-session" }

func (networkWinRMRemoteSessionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

var offensiveWinRMClientUAs = []string{
	"ruby winrm",
	"evil-winrm",
	"python-winrm",
	"pywinrm",
	"go-winrm",
}

func matchedOffensiveWinRMUA(ua string) string {
	low := strings.ToLower(strings.TrimSpace(ua))
	if low == "" {
		return ""
	}
	for _, sig := range offensiveWinRMClientUAs {
		if strings.Contains(low, sig) {
			return sig
		}
	}
	return ""
}

func isPrivilegedWinRMUser(raw string) bool {
	u := strings.ToLower(strings.TrimSpace(raw))
	if u == "" {
		return false
	}
	if idx := strings.LastIndexAny(u, `\/`); idx >= 0 {
		u = u[idx+1:]
	}
	if idx := strings.IndexByte(u, '@'); idx >= 0 {
		u = u[:idx]
	}
	u = strings.TrimSpace(u)
	switch u {
	case "administrator", "admin", "domain admin", "domain admins", "domain_admin", "domain-admin":
		return true
	}
	return strings.Contains(u, "domain admin")
}

func (r networkWinRMRemoteSessionRule) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		caseID        string
		srcIP         string
		dstIP         string
		dstPort       int
		userAgents    map[string]bool
		offensiveUAs  map[string]bool
		ntlmUsers     map[string]bool
		privNTLMUsers map[string]bool
		uris          map[string]bool
		events        []model.Event
	}

	groups := make(map[string]*group)
	var keys []string

	for _, e := range byType(events, model.EventWebRequest) {
		if e.ArtifactType != model.ArtifactNetworkCapture {
			continue
		}
		dstPort := e.NetworkDestPort
		if dstPort == 0 {
			if p, err := strconv.Atoi(strings.TrimSpace(e.Extra["server_port"])); err == nil {
				dstPort = p
			}
		}
		if dstPort != 5985 && dstPort != 5986 {
			continue
		}
		uri := strings.TrimSpace(firstNonEmptyStr(e.Extra["http_uri"], e.Extra["uri"]))
		if !strings.Contains(strings.ToLower(uri), "/wsman") {
			continue
		}

		srcIP := strings.TrimSpace(e.NetworkSource)
		dstIP := strings.TrimSpace(e.NetworkDest)
		gk := fmt.Sprintf("%s|%s|%s|%d", e.CaseID, srcIP, dstIP, dstPort)
		g, ok := groups[gk]
		if !ok {
			g = &group{
				caseID:        e.CaseID,
				srcIP:         srcIP,
				dstIP:         dstIP,
				dstPort:       dstPort,
				userAgents:    make(map[string]bool),
				offensiveUAs:  make(map[string]bool),
				ntlmUsers:     make(map[string]bool),
				privNTLMUsers: make(map[string]bool),
				uris:          make(map[string]bool),
			}
			groups[gk] = g
			keys = append(keys, gk)
		}

		g.uris[uri] = true
		if ua := strings.TrimSpace(e.Extra["user_agent"]); ua != "" {
			g.userAgents[ua] = true
			if sig := matchedOffensiveWinRMUA(ua); sig != "" {
				g.offensiveUAs[sig] = true
			}
		}
		ntlmUser := strings.TrimSpace(firstNonEmptyStr(e.Extra["ntlm_user"], e.User))
		if ntlmUser != "" {
			if dom := strings.TrimSpace(e.Extra["ntlm_domain"]); dom != "" && !strings.Contains(ntlmUser, `\`) && !strings.Contains(ntlmUser, "@") {
				g.ntlmUsers[dom+`\`+ntlmUser] = true
			} else {
				g.ntlmUsers[ntlmUser] = true
			}
			if dstPort == 5985 && isPrivilegedWinRMUser(ntlmUser) {
				g.privNTLMUsers[ntlmUser] = true
			}
		}
		g.events = append(g.events, e)
	}

	sort.Strings(keys)
	var out []model.Finding

	for _, k := range keys {
		g := groups[k]
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium

		var escalationReasons []string
		if len(g.offensiveUAs) > 0 {
			escalationReasons = append(escalationReasons, fmt.Sprintf("non-native WinRM client (%s)", strings.Join(sortedKeys(g.offensiveUAs), ", ")))
		}
		if len(g.privNTLMUsers) > 0 {
			escalationReasons = append(escalationReasons, fmt.Sprintf("privileged NTLM account (%s) over plaintext HTTP :5985", strings.Join(sortedKeys(g.privNTLMUsers), ", ")))
		}
		if len(escalationReasons) > 0 {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		scheme := "HTTP"
		if g.dstPort == 5986 {
			scheme = "HTTPS"
		}
		title := fmt.Sprintf("WinRM remote management session (%s:%d) from %s to %s", scheme, g.dstPort, orDash(g.srcIP), orDash(g.dstIP))
		if len(escalationReasons) > 0 {
			title = fmt.Sprintf("Suspicious WinRM remote session (%s:%d) from %s to %s", scheme, g.dstPort, orDash(g.srcIP), orDash(g.dstIP))
		}

		var meta []string
		if len(g.userAgents) > 0 {
			meta = append(meta, "User-Agent: "+strings.Join(sortedKeys(g.userAgents), ", "))
		}
		if len(g.ntlmUsers) > 0 {
			meta = append(meta, "NTLM user(s): "+strings.Join(sortedKeys(g.ntlmUsers), ", "))
		}
		metaNote := ""
		if len(meta) > 0 {
			metaNote = " (" + strings.Join(meta, "; ") + ")"
		}
		escNote := ""
		if len(escalationReasons) > 0 {
			escNote = fmt.Sprintf(" Escalation indicators: %s.", strings.Join(escalationReasons, "; "))
		}

		desc := fmt.Sprintf(
			"Packet capture recorded %d WinRM /wsman request(s) from %s to %s:%d (%s)%s.%s Remote WinRM sessions are commonly leveraged for lateral movement and interactive command execution (T1021.006).",
			len(g.events), orDash(g.srcIP), orDash(g.dstIP), g.dstPort, formatEventsSpan(g.events), metaNote, escNote,
		)

		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc, []string{"T1021.006"}, capEvents(g.events)))
	}

	return out
}
