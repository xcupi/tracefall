package detect

// Wave 14 enterprise DFIR detection rules covering Windows SECURITY hive
// cached domain administrator exposure / LSA AutoLogon secrets and Linux
// live-response anomalous SUID/SGID privilege-escalation binaries.

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func dfirGapWave14Rules() []Rule {
	return []Rule{
		cachedDomainAdminCredentialRule{},
		linuxAnomalousSUIDBinaryRule{},
	}
}

// ---------- Rule 1: Privileged Cached Domain Credential / LSA AutoLogon ----------

type cachedDomainAdminCredentialRule struct{}

func (cachedDomainAdminCredentialRule) ID() string { return "cached-domain-admin-credential" }

func (cachedDomainAdminCredentialRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventCachedDomainLogon,
		model.EventLSASecretInventory,
	}}
}

func (r cachedDomainAdminCredentialRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	// 1. Privileged cached domain logons (Tier-0 exposure: RID 500 or Domain/Enterprise/Schema Admins).
	// Grouped per (host, domain\account) so multiple NL$* slots for the same
	// account consolidate into a single high-signal finding listing all slots.
	// SECURITY INVARIANT: Never embed DCC2 hash strings in findings, titles, or descriptions.
	type cacheKey struct {
		host   string
		target string
	}
	type cacheGroup struct {
		target     string
		host       string
		why        string
		slots      []string
		seenSlot   map[string]bool
		hashStatus string
		events     []model.Event
	}
	groups := make(map[cacheKey]*cacheGroup)

	for _, e := range byType(events, model.EventCachedDomainLogon) {
		rid := strings.TrimSpace(e.Extra["user_rid"])
		acct := strings.TrimSpace(firstNonEmptyStr(e.Extra["account_name"], e.User))
		dom := strings.TrimSpace(firstNonEmptyStr(e.Extra["dns_domain_name"], e.Extra["domain_name"], e.Extra["policy_dns_domain"], e.Extra["policy_primary_domain"]))
		privGroups := strings.TrimSpace(e.Extra["privileged_groups"])

		isBuiltInAdmin := rid == "500" || strings.EqualFold(acct, "administrator")
		isTier0Group := containsTier0Group(privGroups)
		if !isBuiltInAdmin && !isTier0Group {
			continue
		}

		slot := firstNonEmptyStr(e.Extra["cache_slot"], "NL$?")
		why := "built-in Domain Administrator (RID 500)"
		if isTier0Group && !isBuiltInAdmin {
			why = fmt.Sprintf("member of privileged Active Directory group(s): %s", privGroups)
		} else if isTier0Group {
			why = fmt.Sprintf("built-in Domain Administrator (RID 500) in %s", privGroups)
		}

		target := acct
		if dom != "" && !strings.Contains(acct, `\`) && !strings.Contains(acct, "@") {
			target = dom + `\` + acct
		}
		k := cacheKey{host: strings.ToLower(strings.TrimSpace(e.Host)), target: strings.ToLower(target)}
		g := groups[k]
		if g == nil {
			g = &cacheGroup{
				target:     target,
				host:       e.Host,
				why:        why,
				seenSlot:   make(map[string]bool),
				hashStatus: firstNonEmptyStr(e.Extra["dcc2_hash_status"], "recorded"),
			}
			groups[k] = g
		}
		if !g.seenSlot[slot] {
			g.seenSlot[slot] = true
			g.slots = append(g.slots, slot)
		}
		g.events = append(g.events, e)
	}

	keys := make([]cacheKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		return keys[i].target < keys[j].target
	})

	for _, k := range keys {
		g := groups[k]
		sort.Strings(g.slots)
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		first := g.events[0]
		last := g.events[len(g.events)-1]
		slotList := strings.Join(g.slots, ", ")
		title := fmt.Sprintf("Privileged domain credential cached on endpoint (%s, %s)", orUnknown(g.target), slotList)
		desc := fmt.Sprintf(
			"Windows SECURITY hive caches domain logon credentials for %s (%s) on host %s across %d cache slot(s) (%s; "+
				"latest cached %s, hash status: %s). Caching Tier-0 domain administrator credentials on "+
				"workstations or member servers exposes offline DCC2 credential material to credential dumping (T1003.005) "+
				"and lateral compromise (T1078.002). Verify whether interactive administrative logon to this host was authorized.",
			orUnknown(g.target), g.why, orUnknown(g.host), len(g.slots), slotList,
			fmtTime(last.Timestamp), g.hashStatus,
		)
		out = append(out, newFinding(
			first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1003.005", "T1078.002"}, capEvents(g.events),
		))
	}

	// 2. Populated LSA AutoLogon DefaultPassword secret.
	for _, e := range byType(events, model.EventLSASecretInventory) {
		if e.Extra["lsa_secret_kind"] != "autologon_password" {
			continue
		}
		if e.Extra["secret_populated"] != "true" {
			continue
		}
		title := fmt.Sprintf("Windows AutoLogon DefaultPassword LSA secret configured on %s", orUnknown(e.Host))
		desc := fmt.Sprintf(
			"SECURITY\\Policy\\Secrets\\DefaultPassword on host %s contains a non-empty AutoLogon credential "+
				"(key last written %s). Stored AutoLogon LSA secrets allow any local administrator or SYSTEM process "+
				"to recover plaintext logon credentials (T1552.002).",
			orUnknown(e.Host), fmtTime(e.Timestamp),
		)
		out = append(out, newFinding(
			e.CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1552.002"}, []model.Event{e},
		))
	}

	return out
}

func containsTier0Group(privGroups string) bool {
	if privGroups == "" {
		return false
	}
	low := strings.ToLower(privGroups)
	for _, tok := range []string{"domain admins", "enterprise admins", "schema admins", "(512)", "(518)", "(519)"} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// ---------- Rule 2: Linux Anomalous SUID/SGID Binary ----------

type linuxAnomalousSUIDBinaryRule struct{}

func (linuxAnomalousSUIDBinaryRule) ID() string { return "linux-anomalous-suid-binary" }

func (linuxAnomalousSUIDBinaryRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLinuxLiveMetadata}}
}

func (r linuxAnomalousSUIDBinaryRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventLinuxLiveMetadata) {
		if e.Extra["live_kind"] != "suid_binary" {
			continue
		}
		anomaly := strings.TrimSpace(e.Extra["suid_anomaly"])
		if anomaly == "" {
			continue
		}
		reason := "SUID/SGID binary located in a user-writable or non-standard directory"
		if anomaly == "shell_or_gtfobin_suid" {
			reason = "shell, scripting interpreter, or privilege-escalation utility configured with the SUID/SGID bit"
		}
		title := fmt.Sprintf("Anomalous Linux SUID/SGID binary on %s: %s", orUnknown(e.Host), orUnknown(e.FilePath))
		desc := fmt.Sprintf(
			"Linux live-response SUID/SGID inventory (%s) on host %s identified %s (%s). "+
				"Adversaries plant SUID copies of shells, interpreters, or custom binaries in writable paths to establish "+
				"persistent local root privilege escalation (T1548.001).",
			firstNonEmptyStr(e.Extra["source_file"], "suid inventory"), orUnknown(e.Host), orUnknown(e.FilePath), reason,
		)
		out = append(out, newFinding(
			e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1548.001"}, []model.Event{e},
		))
	}
	return out
}
