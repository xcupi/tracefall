package registry

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/regf"
)

const (
	maxFirewallRules = 2000
	maxSMBShares     = 500
	defaultRDPPort   = 3389
)

var (
	reXMLAuthKind        = regexp.MustCompile(`(?is)<\s*auth_kind\s*>([^<]+)<\s*/\s*auth_kind\s*>`)
	reXMLSinglePassHash  = regexp.MustCompile(`(?is)<\s*single_password_hash\s*>([^<]+)<\s*/\s*single_password_hash\s*>`)
	reXMLPort            = regexp.MustCompile(`(?is)<\s*port\s*>([^<]+)<\s*/\s*port\s*>`)
	reXMLCallbackAutoCon = regexp.MustCompile(`(?is)<\s*callback_auto_connect\s*>([^<]+)<\s*/\s*callback_auto_connect\s*>`)
	reXMLInternetID      = regexp.MustCompile(`(?is)<\s*(?:internet_id|id)\s*>([^<]+)<\s*/\s*(?:internet_id|id)\s*>`)
	reXMLServer          = regexp.MustCompile(`(?is)<\s*(?:server|callback_host|host)\s*>([^<]+)<\s*/\s*(?:server|callback_host|host)\s*>`)
)

// securityConfigEvents extracts high-signal Windows security configuration
// artifacts from SYSTEM and SOFTWARE hives:
//   - SYSTEM: Windows Firewall rules (FirewallPolicy\FirewallRules)
//   - SYSTEM: RDP-Tcp PortNumber with is_nonstandard_port flag
//   - SOFTWARE: Remote Utilities Host XML settings (Security, General, InternetId)
func (p Parser) securityConfigEvents(h *regf.Hive, hiveType HiveType, host string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence

	collect := func(e []model.Event, r []model.RawEvidence) {
		events = append(events, e...)
		raws = append(raws, r...)
	}

	switch hiveType {
	case HiveSystem:
		collect(p.firewallRuleEvents(h, hiveType, host))
		collect(p.rdpPortConfigEvents(h, hiveType, host))
		collect(p.smbShareConfigEvents(h, hiveType, host))
	case HiveSoftware:
		collect(p.remoteUtilitiesConfigEvents(h, hiveType, host))
	}
	return events, raws
}

func controlSetsForSecurityConfig(h *regf.Hive) []string {
	if cs, _ := selectedControlSet(h); cs != "" {
		return []string{cs}
	}
	children, err := h.ChildKeys("")
	if err != nil {
		return nil
	}
	var out []string
	for _, k := range children {
		if strings.HasPrefix(strings.ToLower(k.Name), "controlset") {
			out = append(out, k.Name)
		}
	}
	sort.Strings(out)
	return out
}

// ---------------- Windows Firewall Rules ----------------

func (p Parser) firewallRuleEvents(h *regf.Hive, hiveType HiveType, host string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence

	for _, cs := range controlSetsForSecurityConfig(h) {
		relKey := cs + `\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`
		k, err := h.OpenKey(relKey)
		if err != nil {
			continue
		}
		keyPath := rootedPath(hiveType, k.Path)
		vals := append([]regf.Value(nil), k.Values...)
		sort.Slice(vals, func(i, j int) bool { return vals[i].Name < vals[j].Name })

		for _, v := range vals {
			if len(events) >= maxFirewallRules {
				break
			}
			rawVal := strings.TrimSpace(v.String())
			if rawVal == "" {
				continue
			}
			fields := parseFirewallRuleValue(rawVal)
			if len(fields) == 0 {
				continue
			}

			ruleName := fields["name"]
			if ruleName == "" {
				ruleName = v.Name
			}
			lport := fields["lport"]
			rport := fields["rport"]
			port := lport
			if port == "" {
				port = rport
			}
			protoNum := fields["protocol"]
			proto := normalizeFirewallProtocol(protoNum)
			fwAction := fields["action"]
			dir := fields["dir"]
			app := fields["app"]

			extra := map[string]string{
				"registry_hive":    string(hiveType),
				"registry_key":     keyPath,
				"action":           "registry_firewall_rule",
				"rule_id":          v.Name,
				"rule_name":        truncate(ruleName, 512),
				"firewall_action":  fwAction,
				"direction":        dir,
				"protocol":         proto,
				"evidence_meaning": "Windows Firewall rule configured in the SYSTEM registry hive under FirewallPolicy\\FirewallRules.",
			}
			if protoNum != "" {
				extra["protocol_num"] = protoNum
			}
			if port != "" {
				extra["port"] = port
			}
			if lport != "" {
				extra["local_ports"] = lport
			}
			if rport != "" {
				extra["remote_ports"] = rport
			}
			if active := fields["active"]; active != "" {
				extra["active"] = active
			}
			if profile := fields["profile"]; profile != "" {
				extra["profile"] = profile
			}
			if app != "" {
				extra["app"] = truncate(app, 512)
			}
			if !k.LastWrite.IsZero() {
				extra["registry_last_write"] = k.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
			}

			ref := "fwrule:" + keyPath + `\` + v.Name
			ev := model.Event{
				Timestamp:       k.LastWrite.UTC(),
				Host:            host,
				EventType:       model.EventFirewallChange,
				Provider:        "Windows-Firewall-Registry",
				FilePath:        app,
				RegistryPath:    keyPath,
				ArtifactType:    model.ArtifactRegistryHive,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      1.0,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"key":        keyPath,
				"value_name": v.Name,
				"raw":        rawVal,
				"parsed":     fields,
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		}
	}
	return events, raws
}

func parseFirewallRuleValue(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, "|") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			if existing, exists := out[k]; exists {
				out[k] = existing + "," + v
			} else {
				out[k] = v
			}
		}
	}
	return out
}

func normalizeFirewallProtocol(raw string) string {
	switch strings.TrimSpace(raw) {
	case "6":
		return "TCP"
	case "17":
		return "UDP"
	case "1":
		return "ICMP"
	case "58":
		return "ICMPv6"
	case "47":
		return "GRE"
	default:
		return strings.ToUpper(strings.TrimSpace(raw))
	}
}

// ---------------- RDP PortNumber ----------------

func (p Parser) rdpPortConfigEvents(h *regf.Hive, hiveType HiveType, host string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence

	for _, cs := range controlSetsForSecurityConfig(h) {
		relKey := cs + `\Control\Terminal Server\WinStations\RDP-Tcp`
		k, err := h.OpenKey(relKey)
		if err != nil {
			continue
		}
		for _, v := range k.Values {
			if !strings.EqualFold(v.Name, "PortNumber") {
				continue
			}
			port, ok := readRegistryDWORD(v)
			if !ok {
				continue
			}
			keyPath := rootedPath(hiveType, k.Path)
			isNonStandard := port != defaultRDPPort
			extra := map[string]string{
				"registry_hive":       string(hiveType),
				"registry_key":        keyPath,
				"category":            "rdp_config",
				"rdp_port":            strconv.FormatUint(uint64(port), 10),
				"port":                strconv.FormatUint(uint64(port), 10),
				"is_nonstandard_port": strconv.FormatBool(isNonStandard),
				"evidence_meaning":    "Configured Windows Terminal Server RDP-Tcp listening port in the SYSTEM registry hive.",
			}
			if !k.LastWrite.IsZero() {
				extra["registry_last_write"] = k.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
			}

			ref := "rdpport:" + keyPath + `\PortNumber`
			ev := model.Event{
				Timestamp:       k.LastWrite.UTC(),
				Host:            host,
				EventType:       model.EventRegistryKeyLastWrite,
				Provider:        "Windows-RDP-Registry",
				RegistryPath:    keyPath + `\PortNumber`,
				NetworkDestPort: int(port),
				ArtifactType:    model.ArtifactRegistryHive,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      1.0,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"key":                 keyPath,
				"value_name":          v.Name,
				"port":                port,
				"is_nonstandard_port": isNonStandard,
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		}
	}
	return events, raws
}

func readRegistryDWORD(v regf.Value) (uint32, bool) {
	if len(v.Data) == 4 {
		switch v.Type {
		case regf.RegDWord:
			return binary.LittleEndian.Uint32(v.Data), true
		case 5: // REG_DWORD_BIG_ENDIAN
			return binary.BigEndian.Uint32(v.Data), true
		}
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(v.String()), 0, 32); err == nil {
		return uint32(n), true
	}
	return 0, false
}

// ---------------- Remote Utilities Host XML Settings ----------------

func (p Parser) remoteUtilitiesConfigEvents(h *regf.Hive, hiveType HiveType, host string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence

	basePaths := []string{
		`Usoris\Remote Utilities Host\Host\Parameters`,
		`Wow6432Node\Usoris\Remote Utilities Host\Host\Parameters`,
	}
	sections := []string{"Security", "General", "InternetId"}

	for _, base := range basePaths {
		parentKey, err := h.OpenKey(base)
		if err != nil {
			continue
		}

		emitXML := func(section, fullKeyPath, xmlText string, lastWrite regf.Key) {
			xmlText = strings.TrimSpace(xmlText)
			if xmlText == "" {
				return
			}
			authKind := extractXMLTag(reXMLAuthKind, xmlText)
			passHash := extractXMLTag(reXMLSinglePassHash, xmlText)
			port := extractXMLTag(reXMLPort, xmlText)
			callbackAuto := extractXMLTag(reXMLCallbackAutoCon, xmlText)
			internetID := extractXMLTag(reXMLInternetID, xmlText)
			server := extractXMLTag(reXMLServer, xmlText)

			if authKind == "" && passHash == "" && port == "" && callbackAuto == "" && internetID == "" && server == "" {
				return
			}

			extra := map[string]string{
				"registry_hive":    string(hiveType),
				"registry_key":     fullKeyPath,
				"rmm_tool":         "remote_utilities",
				"rmm_action":       "host_config",
				"config_section":   section,
				"evidence_meaning": "Remote Utilities Host XML configuration stored in the SOFTWARE registry hive.",
			}
			if authKind != "" {
				extra["auth_kind"] = authKind
			}
			if passHash != "" {
				extra["single_password_hash"] = truncate(passHash, 256)
				extra["single_password_hash_present"] = "true"
			}
			if port != "" {
				extra["port"] = port
			}
			if callbackAuto != "" {
				extra["callback_auto_connect"] = callbackAuto
			}
			if internetID != "" {
				extra["internet_id"] = internetID
			}
			if server != "" {
				extra["callback_server"] = server
			}
			if !lastWrite.LastWrite.IsZero() {
				extra["registry_last_write"] = lastWrite.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
			}

			portInt, _ := strconv.Atoi(port)
			ref := fmt.Sprintf("rutcfg:%s:%s", fullKeyPath, section)
			ev := model.Event{
				Timestamp:       lastWrite.LastWrite.UTC(),
				Host:            host,
				EventType:       model.EventRMMSession,
				Provider:        "RemoteUtilities-Registry",
				RegistryPath:    fullKeyPath,
				NetworkDest:     server,
				NetworkDestPort: portInt,
				ArtifactType:    model.ArtifactRegistryHive,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      1.0,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"key":                   fullKeyPath,
				"section":               section,
				"auth_kind":             authKind,
				"single_password_hash":  passHash,
				"port":                  port,
				"callback_auto_connect": callbackAuto,
				"internet_id":           internetID,
				"callback_server":       server,
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		}

		// Pattern A: Security / General / InternetId stored as direct values under Parameters.
		for _, v := range parentKey.Values {
			for _, sec := range sections {
				if strings.EqualFold(v.Name, sec) {
					emitXML(sec, rootedPath(hiveType, parentKey.Path)+`\`+v.Name, v.String(), parentKey)
				}
			}
		}

		// Pattern B: Security / General / InternetId stored as subkeys under Parameters.
		for _, sec := range sections {
			sub, serr := h.OpenKey(base + `\` + sec)
			if serr != nil {
				continue
			}
			var xmlBuf strings.Builder
			for _, v := range sub.Values {
				if s := strings.TrimSpace(v.String()); s != "" {
					if xmlBuf.Len() > 0 {
						xmlBuf.WriteByte('\n')
					}
					xmlBuf.WriteString(s)
				}
			}
			emitXML(sec, rootedPath(hiveType, sub.Path), xmlBuf.String(), sub)
		}
	}

	return events, raws
}

func extractXMLTag(re *regexp.Regexp, xmlText string) string {
	if m := re.FindStringSubmatch(xmlText); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ---------------- SMB Shares (LanmanServer\Shares) ----------------

func (p Parser) smbShareConfigEvents(h *regf.Hive, hiveType HiveType, host string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence

	for _, cs := range controlSetsForSecurityConfig(h) {
		relKey := cs + `\Services\LanmanServer\Shares`
		k, err := h.OpenKey(relKey)
		if err != nil {
			continue
		}
		keyPath := rootedPath(hiveType, k.Path)
		vals := append([]regf.Value(nil), k.Values...)
		sort.Slice(vals, func(i, j int) bool { return vals[i].Name < vals[j].Name })

		for _, v := range vals {
			if len(events) >= maxSMBShares {
				break
			}
			shareName := strings.TrimSpace(v.Name)
			if shareName == "" {
				continue
			}
			lines := v.Strings()
			if len(lines) == 0 {
				if single := strings.TrimSpace(v.String()); single != "" {
					lines = []string{single}
				}
			}
			if len(lines) == 0 {
				continue
			}
			fields := make(map[string]string, len(lines))
			for _, ln := range lines {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				fk, fv, ok := strings.Cut(ln, "=")
				if !ok {
					continue
				}
				fk = strings.ToLower(strings.TrimSpace(fk))
				fv = strings.TrimSpace(fv)
				if fk != "" {
					fields[fk] = fv
				}
			}
			sharePath := fields["path"]
			if sharePath == "" && fields["type"] == "" && fields["remark"] == "" {
				continue
			}

			extra := map[string]string{
				"registry_hive":    string(hiveType),
				"registry_key":     keyPath,
				"category":         "smb_share_config",
				"share_name":       shareName,
				"evidence_meaning": "Configured Windows SMB share definition recorded in SYSTEM\\Services\\LanmanServer\\Shares.",
			}
			if sharePath != "" {
				extra["share_path"] = sharePath
			}
			if remark := fields["remark"]; remark != "" {
				extra["share_remark"] = remark
			}
			if stype := fields["type"]; stype != "" {
				extra["share_type"] = stype
			}
			if perms := fields["permissions"]; perms != "" {
				extra["share_permissions"] = perms
			}
			if maxUses := fields["maxuses"]; maxUses != "" {
				extra["max_uses"] = maxUses
			}
			if !k.LastWrite.IsZero() {
				extra["registry_last_write"] = k.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
			}

			ref := "smbshare:" + keyPath + `\` + shareName
			ev := model.Event{
				Timestamp:       k.LastWrite.UTC(),
				Host:            host,
				EventType:       model.EventSMBShareConfig,
				Provider:        "Windows-LanmanServer-Registry",
				RegistryPath:    keyPath + `\` + shareName,
				FilePath:        sharePath,
				ArtifactType:    model.ArtifactRegistryHive,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      1.0,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"key":        keyPath,
				"share_name": shareName,
				"fields":     fields,
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		}
	}
	return events, raws
}
