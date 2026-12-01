package correlate

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

// Apple Wave 4 (A13b) correlation chain types and local event type constants
// matching internal/model and web/static/app.js byte-for-byte.
const (
	corrMacOSDeliveryToPersist = "macos_delivery_to_persistence_chain"
	corrMacOSTCCToExfil        = "macos_tcc_tamper_to_exfil_chain"
	corrMacOSMemoryToDisk      = "macos_memory_to_disk_chain"
	corrIOSSysdiagnoseExploit  = "ios_sysdiagnose_exploit_chain"

	corrEventMacOSLaunchdEntry    = "macos_launchd_entry"
	corrEventMacOSTCCGrant        = "macos_tcc_grant"
	corrEventMacOSQuarantineEvent = "macos_quarantine_event"
	corrEventMacOSUserAccount     = "macos_user_account"
	corrEventMacOSUnifiedLogEntry = "macos_unified_log_entry"
	corrEventMacOSFSEventsEntry   = "macos_fsevents_entry"
	corrEventMacOSInstallALFEntry = "macos_install_alf_entry"
	corrEventMacOSKnowledgeCEntry = "macos_knowledgec_entry"
	corrEventMacOSBiomeEntry      = "macos_biome_entry"
	corrEventMacOSSafariVisit     = "macos_safari_visit"
	corrEventMacOSSafariDownload  = "macos_safari_download"
	corrEventIOSBackupEntry       = "ios_backup_entry"
	corrEventAppleSysdiagnose     = "apple_sysdiagnose_entry"
	corrEventAppleDMGMetadata     = "apple_dmg_metadata"

	// macOS memory event types (generic + Volatility 3 mac.* native).
	corrEventMemoryMalfind    = "memory_malfind"
	corrEventMemoryKernelMod  = "memory_kernel_module"
	corrEventMemoryProcess    = "memory_process"
	corrEventMemoryNetConn    = "memory_network_connection"
	corrEventMemoryMacMalfind = "memory_mac_malfind"
	corrEventMemoryMacKHook   = "memory_mac_kernel_hook"
	corrEventMemoryMacFHook   = "memory_mac_filter_hook"
	corrEventMemoryMacKext    = "memory_mac_kext"
	corrEventMemoryMacFHandle = "memory_mac_file_handle"
	corrEventMemoryMacEnvar   = "memory_mac_envvar"

	maxAppleChainsPerType = 50
	maxAppleChainEventIDs = 25
	appleCorrSnippetMax   = 180

	appleDeliveryLeadWindow   = 5 * time.Minute
	appleDeliveryFollowWindow = 6 * time.Hour

	appleTCCLeadWindow   = 15 * time.Minute
	appleTCCFollowWindow = 6 * time.Hour

	appleSysdiagLeadWindow   = 30 * time.Minute
	appleSysdiagFollowWindow = 2 * time.Hour
)

// BuildAppleCorrelationChains constructs four deterministic, bounded macOS and
// iOS cross-artifact correlation chains:
//
//  1. macos_delivery_to_persistence_chain
//  2. macos_tcc_tamper_to_exfil_chain
//  3. macos_memory_to_disk_chain
//  4. ios_sysdiagnose_exploit_chain
//
// Every emitted chain enforces host isolation (never linking conflicting
// non-empty hosts), handles undated static snapshots safely without printing
// year 0001, redacts secrets in previews via cmdsem.Redact, caps chains at 50
// per type and EventIDs at 25 per chain (preserving primary anchor and target),
// and never mutates the input slice.
func BuildAppleCorrelationChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	if len(events) == 0 {
		return nil
	}
	singleHost := countDistinctAppleHosts(events, reg) <= 1
	var out []model.Correlation
	out = append(out, buildMacOSDeliveryToPersistenceChains(caseID, events, reg, singleHost)...)
	out = append(out, buildMacOSTCCTamperToExfilChains(caseID, events, reg, singleHost)...)
	out = append(out, buildMacOSMemoryToDiskChains(caseID, events, reg, singleHost)...)
	out = append(out, buildIOSSysdiagnoseExploitChains(caseID, events, reg, singleHost)...)
	return out
}

// ---------- Shared Apple correlation helpers ----------

type appleCorrGroup struct {
	key       string
	title     string
	desc      string
	events    []model.Event
	seenIDs   map[string]bool
	pinnedIDs map[string]bool
	firstSeen time.Time
	lastSeen  time.Time
}

func newAppleCorrGroup(key string) *appleCorrGroup {
	return &appleCorrGroup{
		key:       key,
		seenIDs:   map[string]bool{},
		pinnedIDs: map[string]bool{},
	}
}

func (g *appleCorrGroup) add(pinned bool, evs ...model.Event) {
	for _, ev := range evs {
		if ev.ID == "" {
			continue
		}
		if pinned {
			g.pinnedIDs[ev.ID] = true
		}
		if g.seenIDs[ev.ID] {
			continue
		}
		g.seenIDs[ev.ID] = true
		g.events = append(g.events, ev)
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

func sortAppleCorrEvents(evs []model.Event) []model.Event {
	out := make([]model.Event, len(evs))
	copy(out, evs)
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := out[i], out[j]
		if ai.Timestamp.IsZero() != aj.Timestamp.IsZero() {
			return !ai.Timestamp.IsZero()
		}
		if !ai.Timestamp.Equal(aj.Timestamp) {
			return ai.Timestamp.Before(aj.Timestamp)
		}
		return ai.ID < aj.ID
	})
	return out
}

func finalizeAppleCorrGroups(caseID, corrType string, groups map[string]*appleCorrGroup) []model.Correlation {
	if len(groups) == 0 {
		return nil
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]model.Correlation, 0, len(keys))
	for _, k := range keys {
		if len(out) >= maxAppleChainsPerType {
			break
		}
		g := groups[k]
		if len(g.events) < 2 {
			continue
		}
		sortedEvs := sortAppleCorrEvents(g.events)
		selected := sortedEvs
		if len(sortedEvs) > maxAppleChainEventIDs {
			selected = make([]model.Event, 0, maxAppleChainEventIDs)
			used := make(map[string]bool, maxAppleChainEventIDs)
			for _, ev := range sortedEvs {
				if g.pinnedIDs[ev.ID] && len(selected) < maxAppleChainEventIDs {
					selected = append(selected, ev)
					used[ev.ID] = true
				}
			}
			for _, ev := range sortedEvs {
				if len(selected) >= maxAppleChainEventIDs {
					break
				}
				if used[ev.ID] {
					continue
				}
				selected = append(selected, ev)
				used[ev.ID] = true
			}
			selected = sortAppleCorrEvents(selected)
		}

		ids := make([]string, 0, len(selected))
		var firstSeen, lastSeen time.Time
		for _, ev := range selected {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				if firstSeen.IsZero() || ev.Timestamp.Before(firstSeen) {
					firstSeen = ev.Timestamp
				}
				if lastSeen.IsZero() || ev.Timestamp.After(lastSeen) {
					lastSeen = ev.Timestamp
				}
			}
		}
		if !g.firstSeen.IsZero() {
			firstSeen = g.firstSeen
		}
		if !g.lastSeen.IsZero() {
			lastSeen = g.lastSeen
		}

		out = append(out, model.Correlation{
			CaseID:      caseID,
			Type:        corrType,
			Title:       g.title,
			Description: g.desc,
			EventIDs:    ids,
			FirstSeen:   firstSeen,
			LastSeen:    lastSeen,
		})
	}
	return out
}

var (
	corrAppleURLUserInfoRe  = regexp.MustCompile(`(?i)(https?://)([^/\s@]+)@`)
	corrAppleURLQuerySecRe  = regexp.MustCompile(`(?i)([?&](?:token|access_token|id_token|password|passwd|secret|api_key|key|auth|sig)=)([^&\s]+)`)
	corrApplePassphraseRe   = regexp.MustCompile(`(?i)(--?(?:passphrase|password|passwd|token|secret)(?:=|\s+))("[^"]*"|'[^']*'|\S+)`)
	corrAppleZipPassRe      = regexp.MustCompile(`(\bzip\b[^|;&\n]*?\s-P\s+)("[^"]*"|'[^']*'|\S+)`)
	corrAppleCGNATPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	corrAppleSensitiveTCCSv = map[string]bool{
		"ktccservicesystempolicyallfiles":   true,
		"ktccservicescreencapture":          true,
		"ktccserviceaccessibility":          true,
		"ktccservicepostevent":              true,
		"ktccservicelistenevent":            true,
		"ktccserviceappleevents":            true,
		"ktccserviceendpointsecurityclient": true,
	}
	corrAppleDeliveryExts = map[string]bool{
		".dmg":         true,
		".pkg":         true,
		".mpkg":        true,
		".zip":         true,
		".app":         true,
		".sh":          true,
		".command":     true,
		".iso":         true,
		".scpt":        true,
		".applescript": true,
	}
	corrAppleLauncherBundles = map[string]bool{
		"com.apple.installer":        true,
		"com.apple.diskimagemounter": true,
		"com.apple.terminal":         true,
		"com.googlecode.iterm2":      true,
		"com.apple.scripteditor2":    true,
		"com.apple.archiveutility":   true,
		"osascript":                  true,
		"com.apple.osascript":        true,
	}
	corrAppleInteractiveShells = map[string]bool{
		"/bin/zsh":               true,
		"/bin/bash":              true,
		"/bin/sh":                true,
		"/bin/tcsh":              true,
		"/bin/ksh":               true,
		"/usr/local/bin/zsh":     true,
		"/opt/homebrew/bin/zsh":  true,
		"/usr/local/bin/bash":    true,
		"/opt/homebrew/bin/bash": true,
	}
)

func redactAppleCorrSnippet(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = corrAppleURLUserInfoRe.ReplaceAllString(s, "${1}<redacted>@")
	s = corrAppleURLQuerySecRe.ReplaceAllString(s, "${1}<redacted>")
	s = corrApplePassphraseRe.ReplaceAllString(s, "${1}<redacted>")
	s = corrAppleZipPassRe.ReplaceAllString(s, "${1}<redacted>")
	s = cmdsem.Redact(s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateCorr(s, maxLen)
}

func appleHostKey(host string, reg *hostid.Registry) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if k := canonicalHostKey(h, reg); k != "" {
		return k
	}
	return shortHost(h)
}

func appleHostDisplay(a, b model.Event, reg *hostid.Registry) string {
	raw := strings.TrimSpace(firstNonEmptyStr(a.Host, b.Host))
	if raw == "" {
		return "unknown-host"
	}
	if reg != nil {
		if id := reg.ByName(raw); id != nil && strings.TrimSpace(id.Name) != "" {
			return strings.TrimSpace(id.Name)
		}
	}
	return raw
}

func countDistinctAppleHosts(events []model.Event, reg *hostid.Registry) int {
	seen := map[string]bool{}
	for _, e := range events {
		if k := appleHostKey(e.Host, reg); k != "" {
			seen[k] = true
		}
	}
	return len(seen)
}

func appleUserNorm(e model.Event) string {
	u := firstNonEmptyStr(e.User, e.Extra["user_name"], e.Extra["username"])
	u = strings.ToLower(strings.TrimSpace(u))
	if idx := strings.LastIndexAny(u, `\/`); idx >= 0 {
		u = u[idx+1:]
	}
	return u
}

func appleHostsCompatible(a, b model.Event, reg *hostid.Registry, singleHost bool) (bool, string) {
	ha := appleHostKey(a.Host, reg)
	hb := appleHostKey(b.Host, reg)
	if ha != "" && hb != "" {
		if ha != hb {
			return false, ""
		}
		return true, fmt.Sprintf("host %s", appleHostDisplay(a, b, reg))
	}
	if ha == "" && hb == "" {
		if a.CollectionID != "" && a.CollectionID == b.CollectionID {
			return true, fmt.Sprintf("acquisition %s", a.CollectionID)
		}
		ua, ub := appleUserNorm(a), appleUserNorm(b)
		if ua != "" && ua == ub {
			return true, fmt.Sprintf("user %s (host unrecorded)", ua)
		}
		return true, "unrecorded host"
	}
	// Exactly one host is empty: tolerate if user matches, same collection, or single-host case.
	ua, ub := appleUserNorm(a), appleUserNorm(b)
	if ua != "" && ua == ub {
		return true, fmt.Sprintf("user %s (single/partial host %s)", ua, appleHostDisplay(a, b, reg))
	}
	if a.CollectionID != "" && a.CollectionID == b.CollectionID {
		return true, fmt.Sprintf("acquisition %s (host %s)", a.CollectionID, appleHostDisplay(a, b, reg))
	}
	if singleHost {
		return true, fmt.Sprintf("single-host case (%s)", appleHostDisplay(a, b, reg))
	}
	return false, ""
}

func appleUsersCompatible(a, b model.Event, allowSystemTarget bool) bool {
	ua, ub := appleUserNorm(a), appleUserNorm(b)
	if ua == "" || ub == "" || ua == ub {
		return true
	}
	if allowSystemTarget && (ub == "root" || ub == "system" || ua == "root" || ua == "system") {
		return true
	}
	return false
}

func applePublicRemoteIP(candidates ...string) string {
	for _, raw := range candidates {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		// Strip host:port if present.
		if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
			s = host
		}
		norm := canonicalIP(s)
		if norm == "" {
			continue
		}
		addr, err := netip.ParseAddr(norm)
		if err != nil {
			continue
		}
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
			addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}
		if corrAppleCGNATPrefix.Contains(addr) {
			continue
		}
		return norm
	}
	return ""
}

func appleTimeWindowMatch(anchor, target time.Time, lead, follow time.Duration, allowUndatedAnchor, allowUndatedTarget bool) (bool, string) {
	if !anchor.IsZero() && !target.IsZero() {
		ok, delta := withinAsymmetricWindow(anchor, target, lead, follow)
		if !ok {
			return false, ""
		}
		return true, fmt.Sprintf("delta %s", formatSignedDelta(delta))
	}
	if target.IsZero() && allowUndatedTarget {
		if anchor.IsZero() && !allowUndatedAnchor {
			return false, ""
		}
		return true, "undated static snapshot"
	}
	if anchor.IsZero() && allowUndatedAnchor {
		return true, "undated anchor snapshot"
	}
	return false, ""
}

// ---------- Chain 1: macos_delivery_to_persistence_chain ----------

func appleDeliveryDownloadExt(e model.Event) string {
	if ext := strings.ToLower(strings.TrimSpace(e.Extra["download_ext"])); ext != "" {
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		return ext
	}
	for _, cand := range []string{e.Extra["download_filename"], e.Extra["download_path"], e.FilePath} {
		s := strings.TrimRight(strings.TrimSpace(cand), "/")
		if s != "" {
			if ext := strings.ToLower(path.Ext(s)); ext != "" {
				return ext
			}
		}
	}
	for _, rawURL := range []string{e.Extra["url"], e.Extra["data_url"], e.Extra["origin_url"]} {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Path != "" {
			p := strings.TrimRight(u.Path, "/")
			if ext := strings.ToLower(path.Ext(p)); ext != "" {
				return ext
			}
		}
	}
	return ""
}

func isMacOSDeliveryAnchor(e model.Event) (filename, ext string, ok bool) {
	if e.EventType != corrEventMacOSSafariDownload && e.EventType != corrEventMacOSQuarantineEvent {
		return "", "", false
	}
	ext = appleDeliveryDownloadExt(e)
	if !corrAppleDeliveryExts[ext] {
		return "", "", false
	}
	filename = firstNonEmptyStr(
		e.Extra["download_filename"],
		corrBaseName(e.Extra["download_path"]),
		corrBaseName(e.FilePath),
		"payload"+ext,
	)
	return filename, ext, true
}

func isMacOSNonAppleLaunchdTarget(e model.Event) (label string, isSystemScope bool, ok bool) {
	if e.EventType != corrEventMacOSLaunchdEntry {
		return "", false, false
	}
	kind := strings.ToLower(strings.TrimSpace(e.Extra["kind"]))
	switch kind {
	case "", "launch_agent", "launch_daemon", "system_extension", "login_item":
	default:
		return "", false, false
	}
	if corrIsTrue(e.Extra["is_apple_vendor"]) {
		return "", false, false
	}
	lbl := strings.TrimSpace(firstNonEmptyStr(e.Extra["label"], e.Extra["program"], e.ProcessPath, e.FilePath))
	prog := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["program"], e.ProcessPath)))
	// If is_apple_vendor is omitted (empty), avoid treating stock com.apple.* under /System/ or /usr/ as non-Apple.
	if strings.TrimSpace(e.Extra["is_apple_vendor"]) == "" &&
		strings.HasPrefix(strings.ToLower(lbl), "com.apple.") &&
		(strings.HasPrefix(prog, "/system/") || strings.HasPrefix(prog, "/usr/")) {
		return "", false, false
	}
	scope := strings.ToLower(strings.TrimSpace(e.Extra["scope"]))
	isSystemScope = scope == "system" || kind == "launch_daemon" || kind == "system_extension"
	if lbl == "" {
		lbl = kind
	}
	return lbl, isSystemScope, true
}

func isMacOSHiddenUserTarget(e model.Event) (username string, ok bool) {
	if e.EventType != corrEventMacOSUserAccount {
		return "", false
	}
	if corrIsTrue(e.Extra["is_system_account"]) {
		return "", false
	}
	u := strings.TrimSpace(firstNonEmptyStr(e.Extra["username"], e.User))
	uLow := strings.ToLower(u)
	if uLow == "" || strings.HasPrefix(uLow, "_") || uLow == "root" || uLow == "daemon" || uLow == "nobody" {
		return "", false
	}
	if corrIsTrue(e.Extra["is_hidden"]) {
		return u, true
	}
	if uidVal, err := strconv.Atoi(strings.TrimSpace(e.Extra["uid"])); err == nil && uidVal >= 0 && uidVal < 500 {
		shell := strings.ToLower(strings.TrimSpace(e.Extra["shell"]))
		if corrAppleInteractiveShells[shell] {
			return u, true
		}
	}
	return "", false
}

func isMacOSDeliveryMidLink(e model.Event) (label string, allowUndated bool, ok bool) {
	switch e.EventType {
	case corrEventMacOSFSEventsEntry:
		p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(firstNonEmptyStr(e.Extra["path"], e.FilePath)), `\`, "/"))
		base := corrBaseName(p)
		switch base {
		case "", ".ds_store", ".localized", ".fseventsd", ".spotlight-v100", "fseventsd-uuid":
			return "", false, false
		}
		if strings.Contains(p, "/tmp/") || strings.Contains(p, "/private/tmp/") ||
			strings.Contains(p, "/var/tmp/") || strings.Contains(p, "/users/shared/") ||
			strings.Contains(p, "/library/launchagents") || strings.Contains(p, "/library/launchdaemons") {
			return "FSEvents:" + base, true, true
		}
	case corrEventMacOSUnifiedLogEntry:
		dom := strings.ToLower(strings.TrimSpace(e.Extra["security_domain"]))
		if dom == "gatekeeper_xprotect" || dom == "auth_sudo" {
			return "UnifiedLog:" + dom, false, true
		}
		hay := strings.ToLower(strings.Join([]string{e.Extra["subsystem"], e.Extra["process_name"], e.Extra["message"]}, " "))
		for _, tok := range []string{"gatekeeper", "xprotect", "syspolicyd", "quarantine", "installer", "sudo"} {
			if strings.Contains(hay, tok) {
				return "UnifiedLog:" + tok, false, true
			}
		}
	case corrEventMacOSInstallALFEntry:
		if strings.EqualFold(strings.TrimSpace(e.Extra["record_kind"]), "install_log") {
			return "install.log:" + firstNonEmptyStr(e.Extra["package_name"], e.Extra["package_id"], "pkg"), true, true
		}
	case corrEventMacOSKnowledgeCEntry, corrEventMacOSBiomeEntry:
		if e.EventType == corrEventMacOSBiomeEntry && strings.EqualFold(strings.TrimSpace(e.Extra["record_state"]), "deleted") {
			return "", false, false
		}
		bundle := strings.TrimSpace(firstNonEmptyStr(e.Extra["bundle_id"], e.Extra["value_string"]))
		if corrAppleLauncherBundles[strings.ToLower(bundle)] {
			return bundle, false, true
		}
	}
	return "", false, false
}

func buildMacOSDeliveryToPersistenceChains(caseID string, events []model.Event, reg *hostid.Registry, singleHost bool) []model.Correlation {
	type dlAnchor struct {
		ev       model.Event
		filename string
		ext      string
	}
	type persistTarget struct {
		ev          model.Event
		label       string
		kindDesc    string
		ignoreUser  bool
		systemScope bool
	}
	type midItem struct {
		ev           model.Event
		label        string
		allowUndated bool
	}

	var anchors []dlAnchor
	var targets []persistTarget
	var mids []midItem

	for _, e := range events {
		if fn, ext, ok := isMacOSDeliveryAnchor(e); ok {
			anchors = append(anchors, dlAnchor{ev: e, filename: fn, ext: ext})
			continue
		}
		if lbl, sysScope, ok := isMacOSNonAppleLaunchdTarget(e); ok {
			kind := firstNonEmptyStr(e.Extra["kind"], "launchd")
			targets = append(targets, persistTarget{
				ev:          e,
				label:       lbl,
				kindDesc:    kind,
				systemScope: sysScope,
			})
			continue
		}
		if u, ok := isMacOSHiddenUserTarget(e); ok {
			targets = append(targets, persistTarget{
				ev:         e,
				label:      u,
				kindDesc:   "hidden_user",
				ignoreUser: true,
			})
			continue
		}
		if lbl, allowUndated, ok := isMacOSDeliveryMidLink(e); ok {
			mids = append(mids, midItem{ev: e, label: lbl, allowUndated: allowUndated})
		}
	}

	if len(anchors) == 0 || len(targets) == 0 {
		return nil
	}

	sort.SliceStable(anchors, func(i, j int) bool {
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].ev.Timestamp.IsZero() != targets[j].ev.Timestamp.IsZero() {
			return !targets[i].ev.Timestamp.IsZero()
		}
		if !targets[i].ev.Timestamp.Equal(targets[j].ev.Timestamp) {
			return targets[i].ev.Timestamp.Before(targets[j].ev.Timestamp)
		}
		return targets[i].ev.ID < targets[j].ev.ID
	})

	groups := map[string]*appleCorrGroup{}
	for _, anc := range anchors {
		var matchedTargets []persistTarget
		var hostBasis, timingBasis string
		for _, tgt := range targets {
			hOK, hBasis := appleHostsCompatible(anc.ev, tgt.ev, reg, singleHost)
			if !hOK {
				continue
			}
			if !tgt.ignoreUser && !appleUsersCompatible(anc.ev, tgt.ev, tgt.systemScope) {
				continue
			}
			tOK, tBasis := appleTimeWindowMatch(
				anc.ev.Timestamp, tgt.ev.Timestamp,
				appleDeliveryLeadWindow, appleDeliveryFollowWindow,
				true, true,
			)
			if !tOK {
				continue
			}
			matchedTargets = append(matchedTargets, tgt)
			if hostBasis == "" {
				hostBasis = hBasis
				timingBasis = tBasis
			}
		}
		if len(matchedTargets) == 0 {
			continue
		}

		hostKey := appleHostKey(firstNonEmptyStr(anc.ev.Host, matchedTargets[0].ev.Host), reg)
		primaryTgt := matchedTargets[0]
		// Deduplicate Safari Downloads.plist and QuarantineEventsV2 records
		// describing the same downloaded filename on the same host within ±5m.
		fnKey := strings.ToLower(strings.TrimSpace(anc.filename))
		dedupKey := hostKey + "\x00" + fnKey + "\x00" + strings.ToLower(strings.TrimSpace(primaryTgt.label))
		if fnKey != "" {
			if existing, ok := groups[dedupKey]; ok &&
				(anc.ev.Timestamp.IsZero() || existing.firstSeen.IsZero() || absDur(anc.ev.Timestamp.Sub(existing.firstSeen)) <= 5*time.Minute) {
				existing.add(true, anc.ev)
				for _, tgt := range matchedTargets {
					existing.add(false, tgt.ev)
				}
				continue
			}
		}
		gKey := dedupKey
		if fnKey == "" {
			gKey = hostKey + "\x00" + anc.ev.ID
		}
		g := newAppleCorrGroup(gKey)
		g.add(true, anc.ev, primaryTgt.ev)
		for _, tgt := range matchedTargets[1:] {
			g.add(false, tgt.ev)
		}

		var midLabels []string
		seenMid := map[string]bool{}
		for _, mid := range mids {
			if ok, _ := appleHostsCompatible(anc.ev, mid.ev, reg, singleHost); !ok {
				continue
			}
			if !appleUsersCompatible(anc.ev, mid.ev, true) {
				continue
			}
			if ok, _ := appleTimeWindowMatch(
				anc.ev.Timestamp, mid.ev.Timestamp,
				appleDeliveryLeadWindow, appleDeliveryFollowWindow,
				true, mid.allowUndated,
			); !ok {
				continue
			}
			g.add(false, mid.ev)
			if !seenMid[mid.label] && len(midLabels) < 4 {
				seenMid[mid.label] = true
				midLabels = append(midLabels, mid.label)
			}
		}

		fnDisp := redactAppleCorrSnippet(anc.filename, 64)
		tgtDisp := redactAppleCorrSnippet(primaryTgt.label, 64)
		midNote := ""
		if len(midLabels) > 0 {
			midNote = fmt.Sprintf(" Corroborating intermediate artifacts: [%s].", redactAppleCorrSnippet(strings.Join(midLabels, ", "), 120))
		}
		whenNote := ""
		if !anc.ev.Timestamp.IsZero() {
			whenNote = " at " + fmtCorrTime(anc.ev.Timestamp)
		}

		g.title = fmt.Sprintf("macOS payload delivery (%s) to %s persistence (%s)", truncateCorr(fnDisp, 36), primaryTgt.kindDesc, truncateCorr(tgtDisp, 36))
		g.desc = fmt.Sprintf(
			"Payload download %q (%s, source=%s)%s linked via %s (%s) to %d persistence artifact(s), starting with %s %q.%s "+
				"Download of a macOS disk image, installer, archive, or script correlated with non-Apple launchd or hidden local account persistence indicates end-to-end initial-access installation.",
			fnDisp,
			anc.ext,
			anc.ev.EventType,
			whenNote,
			hostBasis,
			timingBasis,
			len(matchedTargets),
			primaryTgt.kindDesc,
			tgtDisp,
			midNote,
		)
		groups[gKey] = g
	}

	return finalizeAppleCorrGroups(caseID, corrMacOSDeliveryToPersist, groups)
}

// ---------- Chain 2: macos_tcc_tamper_to_exfil_chain ----------

var (
	corrAppleExfilCmdRe = regexp.MustCompile(`(?i)\b(?:curl|scp|rsync)\b|\bhdiutil\b[^;\n]*\bcreate\b[^;\n]*(?:-encryption|-stdinpass|--?passphrase)|\bzip\b[^;\n]*(?-i:\s-[a-zA-Z]*e[a-zA-Z]*(?:\s|$)|\s--encrypt(?:\s|$)|\s-P\s+)|\bsecurity\b[^;\n]*\b(?:dump-keychain|find-generic-password|find-internet-password)\b`)
	corrAppleMidCmdRe   = regexp.MustCompile(`(?i)\b(?:keychain|security|sqlite3|tcc\.db|tar|zip|hdiutil|openssl|curl|scp|rsync|pbpaste|screencapture|osascript)\b`)
)

func isMacOSTCCSensitiveAnchor(e model.Event) (service, client string, injected bool, ok bool) {
	if e.EventType != corrEventMacOSTCCGrant {
		return "", "", false, false
	}
	status := strings.ToLower(strings.TrimSpace(e.Extra["auth_status"]))
	authVal := strings.TrimSpace(e.Extra["auth_value"])
	allowed := status == "allowed" || (status == "" && authVal == "2")
	if !allowed {
		return "", "", false, false
	}

	service = strings.TrimSpace(e.Extra["service"])
	if !corrAppleSensitiveTCCSv[strings.ToLower(service)] {
		return "", "", false, false
	}

	client = strings.TrimSpace(firstNonEmptyStr(e.Extra["client"], e.ProcessPath, e.ProcessName))
	injected = strings.TrimSpace(e.Extra["auth_reason"]) == "0" || strings.EqualFold(strings.TrimSpace(e.Extra["has_csreq"]), "false")
	isApple := corrIsTrue(e.Extra["is_apple_vendor"]) || strings.HasPrefix(strings.ToLower(client), "com.apple.")
	if isApple && !injected {
		return "", "", false, false
	}
	if client == "" {
		client = "unknown-client"
	}
	return service, client, injected, true
}

func isMacOSTCCExfilTarget(e model.Event) (kind, detail string, allowUndated bool, ok bool) {
	switch e.EventType {
	case model.EventNetworkConnection:
		if ip := applePublicRemoteIP(e.NetworkDest, e.Extra["remote_ip"], e.Extra["dst_ip"]); ip != "" {
			port := ""
			if e.NetworkDestPort > 0 {
				port = fmt.Sprintf(":%d", e.NetworkDestPort)
			} else if p := strings.TrimSpace(e.Extra["remote_port"]); p != "" {
				port = ":" + p
			}
			return "network_connection", ip + port, false, true
		}
	case corrEventAppleSysdiagnose:
		if strings.EqualFold(strings.TrimSpace(e.Extra["record_kind"]), "sysdiagnose_netstat") {
			if ip := applePublicRemoteIP(e.Extra["remote_ip"], e.NetworkDest); ip != "" {
				port := strings.TrimSpace(e.Extra["remote_port"])
				if port != "" {
					ip += ":" + port
				}
				return "sysdiagnose_netstat", ip, true, true
			}
		}
	case model.EventBashHistoryCommand:
		cmd := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["command_line"]))
		if cmd != "" && corrAppleExfilCmdRe.MatchString(cmd) {
			return "exfil_or_archive_command", redactAppleCorrSnippet(cmd, 120), true, true
		}
	}
	return "", "", false, false
}

func isMacOSTCCMidLink(e model.Event) (label string, allowUndated bool, ok bool) {
	switch e.EventType {
	case model.EventBashHistoryCommand, model.EventProcessCreate:
		cmd := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["command_line"]))
		if cmd != "" && corrAppleMidCmdRe.MatchString(cmd) {
			return redactAppleCorrSnippet(cmd, 64), e.EventType == model.EventBashHistoryCommand, true
		}
	case corrEventMacOSKnowledgeCEntry, corrEventMacOSBiomeEntry:
		if e.EventType == corrEventMacOSBiomeEntry && strings.EqualFold(strings.TrimSpace(e.Extra["record_state"]), "deleted") {
			return "", false, false
		}
		bundle := strings.TrimSpace(firstNonEmptyStr(e.Extra["bundle_id"], e.Extra["value_string"]))
		if corrAppleLauncherBundles[strings.ToLower(bundle)] {
			return bundle, false, true
		}
	}
	return "", false, false
}

func buildMacOSTCCTamperToExfilChains(caseID string, events []model.Event, reg *hostid.Registry, singleHost bool) []model.Correlation {
	type tccAnchor struct {
		ev       model.Event
		service  string
		client   string
		injected bool
	}
	type exfilTarget struct {
		ev           model.Event
		kind         string
		detail       string
		allowUndated bool
	}
	type midItem struct {
		ev           model.Event
		label        string
		allowUndated bool
	}

	var anchors []tccAnchor
	var targets []exfilTarget
	var mids []midItem

	for _, e := range events {
		if svc, cli, inj, ok := isMacOSTCCSensitiveAnchor(e); ok {
			anchors = append(anchors, tccAnchor{ev: e, service: svc, client: cli, injected: inj})
			continue
		}
		if kind, det, allowU, ok := isMacOSTCCExfilTarget(e); ok {
			targets = append(targets, exfilTarget{ev: e, kind: kind, detail: det, allowUndated: allowU})
			continue
		}
		if lbl, allowU, ok := isMacOSTCCMidLink(e); ok {
			mids = append(mids, midItem{ev: e, label: lbl, allowUndated: allowU})
		}
	}

	if len(anchors) == 0 || len(targets) == 0 {
		return nil
	}

	sort.SliceStable(anchors, func(i, j int) bool {
		if anchors[i].ev.Timestamp.IsZero() != anchors[j].ev.Timestamp.IsZero() {
			return !anchors[i].ev.Timestamp.IsZero()
		}
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].ev.Timestamp.IsZero() != targets[j].ev.Timestamp.IsZero() {
			return !targets[i].ev.Timestamp.IsZero()
		}
		if !targets[i].ev.Timestamp.Equal(targets[j].ev.Timestamp) {
			return targets[i].ev.Timestamp.Before(targets[j].ev.Timestamp)
		}
		return targets[i].ev.ID < targets[j].ev.ID
	})

	groups := map[string]*appleCorrGroup{}
	for _, anc := range anchors {
		var matchedTargets []exfilTarget
		var hostBasis, timingBasis string
		for _, tgt := range targets {
			hOK, hBasis := appleHostsCompatible(anc.ev, tgt.ev, reg, singleHost)
			if !hOK {
				continue
			}
			if !appleUsersCompatible(anc.ev, tgt.ev, true) {
				continue
			}
			tOK, tBasis := appleTimeWindowMatch(
				anc.ev.Timestamp, tgt.ev.Timestamp,
				appleTCCLeadWindow, appleTCCFollowWindow,
				true, tgt.allowUndated,
			)
			if !tOK {
				continue
			}
			matchedTargets = append(matchedTargets, tgt)
			if hostBasis == "" {
				hostBasis = hBasis
				timingBasis = tBasis
			}
		}
		if len(matchedTargets) == 0 {
			continue
		}

		hostKey := appleHostKey(firstNonEmptyStr(anc.ev.Host, matchedTargets[0].ev.Host), reg)
		gKey := hostKey + "\x00" + anc.ev.ID
		g := newAppleCorrGroup(gKey)
		g.add(true, anc.ev, matchedTargets[0].ev)
		for _, tgt := range matchedTargets[1:] {
			g.add(false, tgt.ev)
		}

		var midLabels []string
		seenMid := map[string]bool{}
		for _, mid := range mids {
			if ok, _ := appleHostsCompatible(anc.ev, mid.ev, reg, singleHost); !ok {
				continue
			}
			if !appleUsersCompatible(anc.ev, mid.ev, true) {
				continue
			}
			if ok, _ := appleTimeWindowMatch(
				anc.ev.Timestamp, mid.ev.Timestamp,
				appleTCCLeadWindow, appleTCCFollowWindow,
				true, mid.allowUndated,
			); !ok {
				continue
			}
			g.add(false, mid.ev)
			if !seenMid[mid.label] && len(midLabels) < 4 {
				seenMid[mid.label] = true
				midLabels = append(midLabels, mid.label)
			}
		}

		primaryTgt := matchedTargets[0]
		cliDisp := redactAppleCorrSnippet(anc.client, 56)
		tgtDisp := redactAppleCorrSnippet(primaryTgt.detail, 96)
		injNote := ""
		if anc.injected {
			injNote = " (direct-injected/unsigned TCC record)"
		}
		midNote := ""
		if len(midLabels) > 0 {
			midNote = fmt.Sprintf(" Intermediate staging/access activity: [%s].", redactAppleCorrSnippet(strings.Join(midLabels, "; "), 140))
		}
		whenNote := ""
		if !anc.ev.Timestamp.IsZero() {
			whenNote = " at " + fmtCorrTime(anc.ev.Timestamp)
		}

		g.title = fmt.Sprintf("macOS TCC grant (%s -> %s) to %s", truncateCorr(anc.service, 34), truncateCorr(cliDisp, 30), primaryTgt.kind)
		g.desc = fmt.Sprintf(
			"Sensitive TCC grant %s for %q%s%s linked via %s (%s) to %d exfiltration/staging target(s), starting with %s (%q).%s "+
				"Granting sensitive macOS privacy permissions followed by credential access, encrypted staging, or public-IP outbound communication indicates privacy-bypass collection and exfiltration.",
			anc.service,
			cliDisp,
			injNote,
			whenNote,
			hostBasis,
			timingBasis,
			len(matchedTargets),
			primaryTgt.kind,
			tgtDisp,
			midNote,
		)
		groups[gKey] = g
	}

	return finalizeAppleCorrGroups(caseID, corrMacOSTCCToExfil, groups)
}

// ---------- Chain 3: macos_memory_to_disk_chain ----------

func isMacOSMemoryAnomalyAnchor(e model.Event) (label string, ok bool) {
	osVal := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["os"], e.Extra["memory_os"])))
	plugin := strings.ToLower(strings.TrimSpace(e.Extra["plugin"]))

	// Reject explicitly non-macOS memory events.
	if osVal == "windows" || osVal == "linux" || strings.HasPrefix(plugin, "windows.") || strings.HasPrefix(plugin, "linux.") {
		return "", false
	}

	isMacOS := strings.HasPrefix(osVal, "mac") || osVal == "darwin" || strings.HasPrefix(plugin, "mac.")
	hasAnomaly := strings.TrimSpace(e.Extra["anomaly"]) != "" || corrIsTrue(e.Extra["suspicious"])

	switch e.EventType {
	case corrEventMemoryMacMalfind, corrEventMemoryMacKHook, corrEventMemoryMacFHook,
		corrEventMemoryMacFHandle, corrEventMemoryMacEnvar:
		lbl := firstNonEmptyStr(e.Extra["plugin"], e.Extra["anomaly"], e.ProcessName, e.EventType)
		return lbl, true
	case corrEventMemoryMacKext:
		if !corrIsTrue(e.Extra["is_apple_vendor"]) || hasAnomaly {
			lbl := firstNonEmptyStr(e.Extra["kext_name"], e.Extra["module_name"], e.EventType)
			return lbl, true
		}
		return "", false
	case corrEventMemoryMalfind, corrEventMemoryKernelMod, corrEventMemoryProcess, corrEventMemoryNetConn, model.EventMemoryInjection:
		if isMacOS || hasAnomaly {
			lbl := firstNonEmptyStr(e.Extra["plugin"], e.Extra["anomaly"], e.ProcessName, e.EventType)
			return lbl, true
		}
		return "", false
	default:
		return "", false
	}
}

func isMacOSStandardALFAppPath(raw string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.Trim(strings.TrimSpace(raw), `"'`), `\`, "/"))
	if norm == "" || strings.Contains(norm, "..") {
		return false
	}
	return strings.HasPrefix(norm, "/applications/") ||
		strings.HasPrefix(norm, "/system/") ||
		strings.HasPrefix(norm, "/library/apple/")
}

func isMacOSMemoryDiskTarget(e model.Event) (kind, detail string, ok bool) {
	switch e.EventType {
	case corrEventMacOSLaunchdEntry:
		if dyld := strings.TrimSpace(e.Extra["dyld_insert_libraries"]); dyld != "" {
			return "launchd_dyld_insert", firstNonEmptyStr(e.Extra["label"], dyld), true
		}
		if lbl, _, match := isMacOSNonAppleLaunchdTarget(e); match {
			return firstNonEmptyStr(e.Extra["kind"], "launchd"), lbl, true
		}
	case corrEventMacOSTCCGrant:
		status := strings.ToLower(strings.TrimSpace(e.Extra["auth_status"]))
		authVal := strings.TrimSpace(e.Extra["auth_value"])
		allowed := status == "allowed" || (status == "" && authVal == "2")
		injected := strings.TrimSpace(e.Extra["auth_reason"]) == "0" || strings.EqualFold(strings.TrimSpace(e.Extra["has_csreq"]), "false")
		if allowed && injected {
			cli := firstNonEmptyStr(e.Extra["client"], e.Extra["service"], "tcc_grant")
			return "injected_tcc_grant", cli, true
		}
	case corrEventMacOSInstallALFEntry:
		if !strings.EqualFold(strings.TrimSpace(e.Extra["record_kind"]), "alf_exception") {
			return "", "", false
		}
		alfState := strings.ToLower(strings.TrimSpace(e.Extra["alf_state"]))
		if alfState != "" && alfState != "0" && alfState != "allow" {
			return "", "", false
		}
		if corrIsTrue(e.Extra["is_apple_vendor"]) {
			return "", "", false
		}
		appPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["app_path"], e.FilePath))
		if isMacOSStandardALFAppPath(appPath) {
			return "", "", false
		}
		return "alf_exception", firstNonEmptyStr(appPath, e.Extra["bundle_id"], "non-standard-binary"), true
	}
	return "", "", false
}

func buildMacOSMemoryToDiskChains(caseID string, events []model.Event, reg *hostid.Registry, singleHost bool) []model.Correlation {
	type memAnchor struct {
		ev    model.Event
		label string
	}
	type diskTarget struct {
		ev     model.Event
		kind   string
		detail string
	}

	var anchors []memAnchor
	var targets []diskTarget

	for _, e := range events {
		if lbl, ok := isMacOSMemoryAnomalyAnchor(e); ok {
			anchors = append(anchors, memAnchor{ev: e, label: lbl})
			continue
		}
		if kind, det, ok := isMacOSMemoryDiskTarget(e); ok {
			targets = append(targets, diskTarget{ev: e, kind: kind, detail: det})
		}
	}

	if len(anchors) == 0 || len(targets) == 0 {
		return nil
	}

	sort.SliceStable(anchors, func(i, j int) bool {
		if anchors[i].ev.Timestamp.IsZero() != anchors[j].ev.Timestamp.IsZero() {
			return !anchors[i].ev.Timestamp.IsZero()
		}
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].ev.Timestamp.IsZero() != targets[j].ev.Timestamp.IsZero() {
			return !targets[i].ev.Timestamp.IsZero()
		}
		if !targets[i].ev.Timestamp.Equal(targets[j].ev.Timestamp) {
			return targets[i].ev.Timestamp.Before(targets[j].ev.Timestamp)
		}
		return targets[i].ev.ID < targets[j].ev.ID
	})

	groups := map[string]*appleCorrGroup{}
	for _, anc := range anchors {
		var matchedTargets []diskTarget
		var hostBasis string
		for _, tgt := range targets {
			hOK, hBasis := appleHostsCompatible(anc.ev, tgt.ev, reg, singleHost)
			if !hOK {
				continue
			}
			matchedTargets = append(matchedTargets, tgt)
			if hostBasis == "" {
				hostBasis = hBasis
			}
		}
		if len(matchedTargets) == 0 {
			continue
		}

		hostKey := appleHostKey(firstNonEmptyStr(anc.ev.Host, matchedTargets[0].ev.Host), reg)
		gKey := hostKey + "\x00" + anc.ev.ID
		g := newAppleCorrGroup(gKey)
		g.add(true, anc.ev, matchedTargets[0].ev)
		for _, tgt := range matchedTargets[1:] {
			g.add(false, tgt.ev)
		}

		primaryTgt := matchedTargets[0]
		memDisp := redactAppleCorrSnippet(anc.label, 64)
		tgtDisp := redactAppleCorrSnippet(primaryTgt.detail, 80)
		timingNote := "undated memory/disk snapshot correlation"
		if !anc.ev.Timestamp.IsZero() && !primaryTgt.ev.Timestamp.IsZero() {
			timingNote = fmt.Sprintf("memory at %s, disk artifact at %s", fmtCorrTime(anc.ev.Timestamp), fmtCorrTime(primaryTgt.ev.Timestamp))
		} else if !anc.ev.Timestamp.IsZero() {
			timingNote = fmt.Sprintf("memory at %s linked to undated disk snapshot", fmtCorrTime(anc.ev.Timestamp))
		}

		g.title = fmt.Sprintf("macOS memory anomaly (%s) correlated with on-disk %s (%s)", truncateCorr(memDisp, 36), primaryTgt.kind, truncateCorr(tgtDisp, 32))
		g.desc = fmt.Sprintf(
			"macOS memory anomaly %q (type=%s) linked via %s (%s) to %d on-disk persistence/tampering artifact(s), starting with %s %q. "+
				"Correlating volatile macOS memory anomalies with non-Apple launchd entries, DYLD_INSERT_LIBRARIES, injected TCC grants, or non-standard ALF firewall exceptions links runtime execution to persistent disk footholds.",
			memDisp,
			anc.ev.EventType,
			hostBasis,
			timingNote,
			len(matchedTargets),
			primaryTgt.kind,
			tgtDisp,
		)
		groups[gKey] = g
	}

	return finalizeAppleCorrGroups(caseID, corrMacOSMemoryToDisk, groups)
}

// ---------- Chain 4: ios_sysdiagnose_exploit_chain ----------

func isIOSSysdiagnoseExploitAnchor(e model.Event) (procName string, ok bool) {
	if e.EventType != corrEventAppleSysdiagnose {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(e.Extra["record_kind"]), "ips_crash") {
		return "", false
	}
	if !corrIsTrue(e.Extra["is_memory_corruption"]) || !corrIsTrue(e.Extra["is_high_risk_target"]) {
		return "", false
	}
	procName = strings.TrimSpace(firstNonEmptyStr(
		e.Extra["proc_name"],
		e.Extra["app_name"],
		e.ProcessName,
		corrBaseName(e.Extra["proc_path"]),
		corrBaseName(e.ProcessPath),
		"unknown-process",
	))
	return procName, true
}

func isIOSSysdiagnoseExploitTarget(e model.Event) (kind, detail string, allowUndated bool, ok bool) {
	switch e.EventType {
	case corrEventAppleSysdiagnose:
		rk := strings.ToLower(strings.TrimSpace(e.Extra["record_kind"]))
		switch rk {
		case "sysdiagnose_netstat":
			if ip := applePublicRemoteIP(e.Extra["remote_ip"], e.NetworkDest); ip != "" {
				if p := strings.TrimSpace(e.Extra["remote_port"]); p != "" {
					ip += ":" + p
				}
				return "sysdiagnose_netstat", ip, true, true
			}
		case "sysdiagnose_ps":
			if corrIsTrue(e.Extra["suspicious_path"]) {
				det := firstNonEmptyStr(e.Extra["proc_path"], e.Extra["command_line"], e.Extra["proc_name"], e.ProcessName, "suspicious-proc")
				return "sysdiagnose_ps", redactAppleCorrSnippet(det, 100), true, true
			}
		}
	case model.EventNetworkConnection:
		if ip := applePublicRemoteIP(e.NetworkDest, e.Extra["remote_ip"], e.Extra["dst_ip"]); ip != "" {
			if e.NetworkDestPort > 0 {
				ip = fmt.Sprintf("%s:%d", ip, e.NetworkDestPort)
			} else if p := strings.TrimSpace(e.Extra["remote_port"]); p != "" {
				ip += ":" + p
			}
			return "network_connection", ip, false, true
		}
	}
	return "", "", false, false
}

func buildIOSSysdiagnoseExploitChains(caseID string, events []model.Event, reg *hostid.Registry, singleHost bool) []model.Correlation {
	type crashAnchor struct {
		ev   model.Event
		proc string
	}
	type exploitTarget struct {
		ev           model.Event
		kind         string
		detail       string
		allowUndated bool
	}

	var anchors []crashAnchor
	var targets []exploitTarget

	for _, e := range events {
		if proc, ok := isIOSSysdiagnoseExploitAnchor(e); ok {
			anchors = append(anchors, crashAnchor{ev: e, proc: proc})
			continue
		}
		if kind, det, allowU, ok := isIOSSysdiagnoseExploitTarget(e); ok {
			targets = append(targets, exploitTarget{ev: e, kind: kind, detail: det, allowUndated: allowU})
		}
	}

	if len(anchors) == 0 || len(targets) == 0 {
		return nil
	}

	sort.SliceStable(anchors, func(i, j int) bool {
		if anchors[i].ev.Timestamp.IsZero() != anchors[j].ev.Timestamp.IsZero() {
			return !anchors[i].ev.Timestamp.IsZero()
		}
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].ev.Timestamp.IsZero() != targets[j].ev.Timestamp.IsZero() {
			return !targets[i].ev.Timestamp.IsZero()
		}
		if !targets[i].ev.Timestamp.Equal(targets[j].ev.Timestamp) {
			return targets[i].ev.Timestamp.Before(targets[j].ev.Timestamp)
		}
		return targets[i].ev.ID < targets[j].ev.ID
	})

	groups := map[string]*appleCorrGroup{}
	for _, anc := range anchors {
		var matchedTargets []exploitTarget
		var hostBasis, timingBasis string
		for _, tgt := range targets {
			hOK, hBasis := appleHostsCompatible(anc.ev, tgt.ev, reg, singleHost)
			if !hOK {
				continue
			}
			tOK, tBasis := appleTimeWindowMatch(
				anc.ev.Timestamp, tgt.ev.Timestamp,
				appleSysdiagLeadWindow, appleSysdiagFollowWindow,
				true, tgt.allowUndated,
			)
			if !tOK {
				continue
			}
			matchedTargets = append(matchedTargets, tgt)
			if hostBasis == "" {
				hostBasis = hBasis
				timingBasis = tBasis
			}
		}
		if len(matchedTargets) == 0 {
			continue
		}

		hostKey := appleHostKey(firstNonEmptyStr(anc.ev.Host, matchedTargets[0].ev.Host), reg)
		gKey := hostKey + "\x00" + anc.ev.ID
		g := newAppleCorrGroup(gKey)
		g.add(true, anc.ev, matchedTargets[0].ev)
		for _, tgt := range matchedTargets[1:] {
			g.add(false, tgt.ev)
		}

		primaryTgt := matchedTargets[0]
		procDisp := redactAppleCorrSnippet(anc.proc, 56)
		tgtDisp := redactAppleCorrSnippet(primaryTgt.detail, 96)
		whenNote := ""
		if !anc.ev.Timestamp.IsZero() {
			whenNote = " at " + fmtCorrTime(anc.ev.Timestamp)
		}

		g.title = fmt.Sprintf("Apple .ips exploit crash (%s) linked to %s (%s)", truncateCorr(procDisp, 36), primaryTgt.kind, truncateCorr(tgtDisp, 36))
		g.desc = fmt.Sprintf(
			"High-risk memory-corruption crash of %q%s linked via %s (%s) to %d suspicious post-crash indicator(s), starting with %s (%q). "+
				"Memory-corruption crashes in exposed Apple targets correlated with public-IP outbound sockets or processes executing from suspicious paths strongly corroborate mobile/endpoint exploit activity.",
			procDisp,
			whenNote,
			hostBasis,
			timingBasis,
			len(matchedTargets),
			primaryTgt.kind,
			tgtDisp,
		)
		groups[gKey] = g
	}

	return finalizeAppleCorrGroups(caseID, corrIOSSysdiagnoseExploit, groups)
}
