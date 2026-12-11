package detect

// Wave 16 enterprise DFIR detection rules covering:
//   1. HTTP/2 Rapid Reset DoS bursts (CVE-2023-44487, T1499.003)
//   2. WMI fileless custom class property payload storage (T1546.003 / T1027)
//   3. Privileged Active Directory group membership on non-built-in accounts in NTDS.dit (T1098)

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func dfirGapWave16Rules() []Rule {
	return []Rule{
		http2RapidResetDoSRule{},
		wmiFilelessClassStorageRule{},
		ntdsPrivilegedAccountRule{},
	}
}

// ---------- Rule 1: HTTP/2 Rapid Reset DoS (CVE-2023-44487 / T1499.003) ----------

type http2RapidResetDoSRule struct{}

func (http2RapidResetDoSRule) ID() string { return "http2-rapid-reset-dos" }

func (http2RapidResetDoSRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkHTTP2}}
}

func (r http2RapidResetDoSRule) Evaluate(events []model.Event) []model.Finding {
	type flowKey struct {
		src  string
		dst  string
		port int
	}
	type flowAgg struct {
		total      int
		resets     int
		cancels    int
		sample     []model.Event
		authority  string
		path       string
		serverHdr  string
	}
	flows := map[flowKey]*flowAgg{}
	for _, e := range byType(events, model.EventNetworkHTTP2) {
		k := flowKey{src: e.NetworkSource, dst: e.NetworkDest, port: e.NetworkDestPort}
		agg := flows[k]
		if agg == nil {
			agg = &flowAgg{}
			flows[k] = agg
		}
		agg.total++
		if agg.authority == "" {
			agg.authority = e.Extra["authority"]
		}
		if agg.path == "" {
			agg.path = e.Extra["path"]
		}
		if agg.serverHdr == "" {
			agg.serverHdr = e.Extra["server_header"]
		}
		if strings.EqualFold(e.Extra["http2_reset"], "true") {
			agg.resets++
			if strings.EqualFold(e.Extra["http2_reset_error"], "CANCEL") || e.Extra["http2_reset_error_code"] == "8" {
				agg.cancels++
			}
			if len(agg.sample) < 10 {
				agg.sample = append(agg.sample, e)
			}
		}
	}

	keys := make([]flowKey, 0, len(flows))
	for k := range flows {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].src != keys[j].src {
			return keys[i].src < keys[j].src
		}
		if keys[i].dst != keys[j].dst {
			return keys[i].dst < keys[j].dst
		}
		return keys[i].port < keys[j].port
	})

	var out []model.Finding
	for _, k := range keys {
		agg := flows[k]
		if agg.resets < 20 || len(agg.sample) == 0 {
			continue
		}
		ratio := agg.resets * 100 / agg.total
		if agg.resets < 50 && ratio < 70 {
			continue
		}
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if agg.resets >= 100 || (agg.cancels >= 50 && ratio >= 75) {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		target := fmt.Sprintf("%s:%d", k.dst, k.port)
		if agg.authority != "" {
			target = fmt.Sprintf("%s (%s)", agg.authority, target)
		}
		title := fmt.Sprintf("HTTP/2 Rapid Reset stream flood against %s (%d RST_STREAM frames)", target, agg.resets)
		desc := fmt.Sprintf(
			"Source %s sent %d HTTP/2 streams to %s with %d stream resets (%d%% reset ratio, %d CANCEL/0x8 frames), matching HTTP/2 Rapid Reset application-layer DoS (CVE-2023-44487). Sample path=%q server=%q.",
			k.src, agg.total, target, agg.resets, ratio, agg.cancels, agg.path, agg.serverHdr,
		)
		out = append(out, newFinding(
			agg.sample[0].CaseID, r.ID(), title,
			sev, conf, desc,
			[]string{"T1499.003"}, agg.sample,
		))
	}
	return out
}

// ---------- Rule 2: WMI Fileless Custom Class Payload Storage (T1546.003 / T1027) ----------

type wmiFilelessClassStorageRule struct{}

func (wmiFilelessClassStorageRule) ID() string { return "wmi-fileless-class-storage" }

func (wmiFilelessClassStorageRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWMISnapshot}}
}

func (r wmiFilelessClassStorageRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventWMISnapshot) {
		if !strings.EqualFold(e.Extra["wmi_fileless_storage"], "true") {
			continue
		}
		cls := e.Extra["wmi_class"]
		prop := e.Extra["wmi_property_name"]
		enc := e.Extra["wmi_payload_encoding"]
		decoded := e.Extra["wmi_decoded_payload"]
		if decoded == "" {
			decoded = e.CommandLine
		}
		title := fmt.Sprintf("WMI fileless custom class payload stored in %s.%s", cls, prop)
		desc := fmt.Sprintf(
			"Offline WMI repository snapshot contains non-standard static class %q with default string property %q holding a %s execution/staging payload: %q. Storing payloads directly in custom WMI class properties avoids creating files on disk and bypasses standard EventConsumer-only monitoring.",
			cls, prop, enc, decoded,
		)
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1546.003", "T1027"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- Rule 3: NTDS Privileged Group Membership on Non-Built-In Account (T1098) ----------

type ntdsPrivilegedAccountRule struct{}

func (ntdsPrivilegedAccountRule) ID() string { return "ntds-privileged-account-anomaly" }

func (ntdsPrivilegedAccountRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventADAccountRecord}}
}

func (r ntdsPrivilegedAccountRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventADAccountRecord) {
		if !strings.EqualFold(e.Extra["is_privileged_group_member"], "true") {
			continue
		}
		if strings.EqualFold(e.Extra["account_disabled"], "true") || strings.EqualFold(e.Extra["is_computer"], "true") {
			continue
		}
		sam := strings.TrimSpace(e.Extra["sam_account_name"])
		low := strings.ToLower(sam)
		if low == "" || low == "administrator" || low == "krbtgt" || low == "guest" || low == "defaultaccount" {
			continue
		}
		// Skip AD group objects themselves (whose sAMAccountName equals the group name).
		if strings.EqualFold(e.Extra["uac_raw"], "0x00000000") {
			continue
		}
		groups := e.Extra["ad_groups"]
		title := fmt.Sprintf("Non-built-in Active Directory account %s holds privileged group membership", sam)
		desc := fmt.Sprintf(
			"Offline NTDS.dit audit identified enabled non-built-in user account %q (CN=%q, when_changed=%q) as a member of privileged Active Directory groups: %s. Review for unauthorized privilege escalation or GPO/ACL group injection.",
			sam, e.Extra["cn"], e.Extra["when_changed"], groups,
		)
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityMedium, model.ConfidenceHigh, desc,
			[]string{"T1098"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}
