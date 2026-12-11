package detect

import (
	"fmt"
	"net"
	"path"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// Wave 7 enterprise DFIR detection rules covering:
//  1. Orphaned, policy-backed, or suspicious Service Worker browser extensions
//     (correlating Chromium manifest.json, Service Worker Database, Extension
//     Settings LevelDB, ScriptCache JS triage, Enterprise Policies, and PreferenceMACs).
//  2. HTTP POST/PUT multipart/form-data server-side webshell/script uploads.
//  3. HTTP POST/PUT multipart/form-data archive or credential-store exfiltration.

func dfirGapWave7Rules() []Rule {
	return []Rule{
		browserExtensionOrphanedOrSuspiciousSWRule{},
		networkHTTPMultipartWebshellUploadRule{},
		networkHTTPMultipartArchiveExfilRule{},
	}
}

// ---------- 1. Browser Extension Orphaned / Policy-Backed / Suspicious Service Worker ----------

var wave7BuiltinChromiumExtIDs = map[string]bool{
	"ahfgeienlihckogmohjhadlkjgocpleb": true, // Chrome Web Store
	"mhjfbmdgcfjbbpaeojofohoefgiehjai": true, // Chrome PDF Viewer
	"nkeimhogjdpnpccoofpliimaahmaaome": true, // Google Hangouts / Cast
	"fignfifoniblkonapihmkfakmlgkbkcf": true, // Google Network Speech
	"nmmhkkegccagdldgiimedpiccmgmieda": true, // Chrome Web Store Payments
	"pkedcjkdefgpdelpbcmbmeomcjbeemfm": true, // Chrome Media Router
	"ghbmnnjooekpmoecnnnilnnbdlolhkhi": true, // Google Docs Offline
	"neajdppkdcdipfabeoofebfddakdcjhd": true, // Google Network Speech
}

type browserExtensionOrphanedOrSuspiciousSWRule struct{}

func (browserExtensionOrphanedOrSuspiciousSWRule) ID() string {
	return "browser-extension-orphaned-or-suspicious-sw"
}

func (browserExtensionOrphanedOrSuspiciousSWRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventBrowserExtension,
		model.EventRegistryPersistence,
	}}
}

func (r browserExtensionOrphanedOrSuspiciousSWRule) Evaluate(events []model.Event) []model.Finding {
	type extBundle struct {
		extID             string
		hasInstalled      bool
		installedSideload bool
		swDBEvents        []model.Event
		settingsEvents    []model.Event
		policy3rdParty    []model.Event
		policyForce       []model.Event
		prefMACEvents     []model.Event
		linkedSWScripts   []model.Event
		scriptURLs        map[string]bool
		resourceIDs       map[string]bool
		storesSeen        map[string]bool
		sensitiveKeys     bool
		highEntropyVals   bool
		nonStoreForceURL  string
		policyValNames    map[string]bool
	}
	type scopeData struct {
		caseID             string
		host               string
		installedManifests int
		bundles            map[string]*extBundle
		swScriptsByResID   map[string][]model.Event
		allSWScripts       []model.Event
	}

	scopes := make(map[string]*scopeData)
	var scopeKeys []string

	getScope := func(e model.Event) *scopeData {
		ck := strings.TrimSpace(e.CollectionID)
		if ck == "" {
			ck = strings.ToLower(strings.TrimSpace(e.Host))
		}
		sk := e.CaseID + "|" + ck
		sc, ok := scopes[sk]
		if !ok {
			sc = &scopeData{
				caseID:           e.CaseID,
				host:             strings.TrimSpace(e.Host),
				bundles:          make(map[string]*extBundle),
				swScriptsByResID: make(map[string][]model.Event),
			}
			scopes[sk] = sc
			scopeKeys = append(scopeKeys, sk)
		}
		if sc.host == "" && strings.TrimSpace(e.Host) != "" {
			sc.host = strings.TrimSpace(e.Host)
		}
		return sc
	}
	getBundle := func(sc *scopeData, extID string) *extBundle {
		id := strings.ToLower(strings.TrimSpace(extID))
		b, ok := sc.bundles[id]
		if !ok {
			b = &extBundle{
				extID:          id,
				scriptURLs:     make(map[string]bool),
				resourceIDs:    make(map[string]bool),
				storesSeen:     make(map[string]bool),
				policyValNames: make(map[string]bool),
			}
			sc.bundles[id] = b
		}
		return b
	}

	// Pass 1: partition browser extension and browser policy registry events per collection scope.
	for _, e := range byType(events, model.EventBrowserExtension) {
		sc := getScope(e)
		srcKind := strings.ToLower(strings.TrimSpace(e.Extra["source_kind"]))
		extID := strings.ToLower(strings.TrimSpace(e.Extra["extension_id"]))

		switch srcKind {
		case "manifest_json", "preferences":
			if extID != "" {
				if srcKind == "manifest_json" {
					sc.installedManifests++
				}
				b := getBundle(sc, extID)
				b.hasInstalled = true
				if strings.EqualFold(e.Extra["is_sideloaded"], "true") {
					b.installedSideload = true
				}
			}
		case "service_worker_db":
			if extID == "" {
				continue
			}
			b := getBundle(sc, extID)
			b.swDBEvents = append(b.swDBEvents, e)
			b.storesSeen["service_worker_db"] = true
			if u := strings.TrimSpace(e.Extra["script_url"]); u != "" {
				b.scriptURLs[u] = true
			}
			for _, rid := range splitCSVTokens(e.Extra["resource_id"]) {
				b.resourceIDs[rid] = true
			}
		case "local_extension_settings", "managed_extension_settings", "sync_extension_settings":
			if extID == "" {
				continue
			}
			b := getBundle(sc, extID)
			b.settingsEvents = append(b.settingsEvents, e)
			b.storesSeen[srcKind] = true
			if strings.EqualFold(e.Extra["has_sensitive_keys"], "true") {
				b.sensitiveKeys = true
			}
			if strings.EqualFold(e.Extra["has_high_entropy_values"], "true") {
				b.highEntropyVals = true
			}
		case "service_worker_script":
			sc.allSWScripts = append(sc.allSWScripts, e)
			if rid := strings.TrimSpace(e.Extra["resource_id"]); rid != "" {
				sc.swScriptsByResID[rid] = append(sc.swScriptsByResID[rid], e)
			}
		}
	}

	for _, e := range byType(events, model.EventRegistryPersistence) {
		pt := strings.ToLower(strings.TrimSpace(e.Extra["registry_persistence_type"]))
		extID := strings.ToLower(strings.TrimSpace(e.Extra["extension_id"]))
		switch pt {
		case "browser_extension_3rdparty_policy":
			if extID == "" {
				continue
			}
			sc := getScope(e)
			b := getBundle(sc, extID)
			b.policy3rdParty = append(b.policy3rdParty, e)
			b.storesSeen["3rdparty_policy"] = true
			for _, vn := range splitCSVTokens(e.Extra["policy_value_names"]) {
				b.policyValNames[vn] = true
			}
		case "browser_extension_policy":
			if extID == "" {
				continue
			}
			sc := getScope(e)
			b := getBundle(sc, extID)
			b.policyForce = append(b.policyForce, e)
			b.storesSeen["enterprise_policy"] = true
			if upd := strings.TrimSpace(e.Extra["update_url"]); upd != "" && !isOfficialBrowserStoreUpdateURL(upd) {
				b.nonStoreForceURL = upd
			}
		case "browser_extension_mac":
			if extID == "" {
				continue
			}
			sc := getScope(e)
			b := getBundle(sc, extID)
			b.prefMACEvents = append(b.prefMACEvents, e)
			b.storesSeen["preference_mac"] = true
		}
	}

	sort.Strings(scopeKeys)
	var out []model.Finding

	for _, sk := range scopeKeys {
		sc := scopes[sk]
		linkedResIDs := make(map[string]bool)

		// Cross-link resource_ids from service_worker_db to service_worker_script.
		extIDs := make([]string, 0, len(sc.bundles))
		for id := range sc.bundles {
			extIDs = append(extIDs, id)
		}
		sort.Strings(extIDs)

		for _, id := range extIDs {
			b := sc.bundles[id]
			if wave7BuiltinChromiumExtIDs[id] {
				continue
			}
			for rid := range b.resourceIDs {
				if scripts := sc.swScriptsByResID[rid]; len(scripts) > 0 {
					b.linkedSWScripts = append(b.linkedSWScripts, scripts...)
					linkedResIDs[rid] = true
				}
			}

			// Evaluate linked Service Worker scripts for suspicious API/obfuscation combos.
			var suspSW []model.Event
			suspSWInds := make(map[string]bool)
			for _, swe := range b.linkedSWScripts {
				if ok, inds := isSuspiciousServiceWorkerScript(swe, !b.hasInstalled || b.installedSideload || len(b.policy3rdParty) > 0); ok {
					suspSW = append(suspSW, swe)
					for _, tok := range inds {
						suspSWInds[tok] = true
					}
				}
			}

			// Determine orphaned status: remnants exist without an installed manifest/preferences record.
			hasRemnant := len(b.swDBEvents) > 0 || len(b.settingsEvents) > 0 || len(b.policy3rdParty) > 0 || len(b.prefMACEvents) > 0
			isOrphaned := hasRemnant && !b.hasInstalled && (sc.installedManifests > 0 || len(b.storesSeen) >= 2 || len(suspSW) > 0 || len(b.policy3rdParty) > 0)

			// Suppress benign Web Store installed extensions unless they have a non-official
			// force-install update URL or are explicitly sideloaded with suspicious SW behavior.
			if b.hasInstalled && !b.installedSideload && b.nonStoreForceURL == "" {
				continue
			}

			var reasons []string
			sev := model.SeverityMedium
			conf := model.ConfidenceMedium
			techs := []string{"T1176"}

			if len(suspSW) > 0 {
				reasons = append(reasons, fmt.Sprintf("suspicious Service Worker script (%s)", strings.Join(sortedBoolKeys(suspSWInds), ", ")))
				sev = model.SeverityHigh
				conf = model.ConfidenceHigh
				if suspSWInds["cookie_api_access"] {
					techs = append(techs, "T1539")
				}
			}
			if isOrphaned {
				reasons = append(reasons, fmt.Sprintf("orphaned/uninstalled extension remnants across %d artifact stores (%s) with no installed manifest.json", len(b.storesSeen), strings.Join(sortedBoolKeys(b.storesSeen), ", ")))
				if len(b.policy3rdParty) > 0 || (b.sensitiveKeys && b.highEntropyVals) || len(suspSW) > 0 {
					sev = model.SeverityHigh
					conf = model.ConfidenceHigh
				}
			}
			if len(b.policy3rdParty) > 0 && (!b.hasInstalled || b.installedSideload || len(suspSW) > 0) {
				reasons = append(reasons, fmt.Sprintf("enterprise 3rdparty extension policy configured (%s)", orDash(strings.Join(sortedBoolKeys(b.policyValNames), ", "))))
				if len(suspSW) > 0 || isOrphaned {
					sev = model.SeverityHigh
					conf = model.ConfidenceHigh
				}
			}
			if b.nonStoreForceURL != "" {
				reasons = append(reasons, fmt.Sprintf("enterprise extension policy references non-Web-Store update URL %q", b.nonStoreForceURL))
				sev = model.SeverityHigh
				conf = model.ConfidenceHigh
			}
			if b.sensitiveKeys && b.highEntropyVals && isOrphaned {
				reasons = append(reasons, "extension LevelDB storage contains sensitive key names and high-entropy/encrypted payloads")
			}

			// Require meaningful signal: suspicious SW, non-store policy, orphaned across >=2 stores,
			// or orphaned with 3rdparty policy / sensitive+high-entropy storage.
			if len(reasons) == 0 {
				continue
			}
			if len(suspSW) == 0 && b.nonStoreForceURL == "" && len(b.policy3rdParty) == 0 && len(b.storesSeen) < 2 && !(b.sensitiveKeys && b.highEntropyVals) {
				continue
			}

			var supporting []model.Event
			supporting = append(supporting, suspSW...)
			supporting = append(supporting, b.swDBEvents...)
			supporting = append(supporting, b.policy3rdParty...)
			supporting = append(supporting, b.policyForce...)
			supporting = append(supporting, b.settingsEvents...)
			supporting = append(supporting, b.prefMACEvents...)
			if len(supporting) > 25 {
				supporting = supporting[:25]
			}

			title := fmt.Sprintf("Suspicious or orphaned browser extension artifacts: %s", id)
			if len(suspSW) > 0 && isOrphaned {
				title = fmt.Sprintf("Orphaned browser extension with suspicious Service Worker: %s", id)
			} else if len(suspSW) > 0 {
				title = fmt.Sprintf("Suspicious browser extension Service Worker script: %s", id)
			} else if b.nonStoreForceURL != "" {
				title = fmt.Sprintf("Browser extension force-installed from non-store URL: %s", id)
			}

			desc := fmt.Sprintf(
				"Browser extension %s on host %s exhibited high-signal persistence or credential-access indicators: %s (scripts=%s; resource_ids=%s). Unpacked, removed, or policy-provisioned Chromium extensions frequently leave recoverable Service Worker registrations, ScriptCache JavaScript bodies, LevelDB storage, and registry PreferenceMACs/3rdparty policies even after the extension directory is deleted (T1176, T1539).",
				id, orDash(sc.host), strings.Join(reasons, "; "),
				orDash(strings.Join(sortedBoolKeys(b.scriptURLs), ", ")),
				orDash(strings.Join(sortedBoolKeys(b.resourceIDs), ", ")),
			)
			out = append(out, newFinding(sc.caseID, r.ID(), title, sev, conf, desc, techs, supporting))
		}

		// Check unlinked Service Worker ScriptCache scripts (e.g., Database was deleted/absent,
		// but a strongly malicious cached Service Worker JS body survived).
		seenUnlinked := make(map[string]bool)
		for _, swe := range sc.allSWScripts {
			rid := strings.TrimSpace(swe.Extra["resource_id"])
			if rid != "" && linkedResIDs[rid] {
				continue
			}
			ok, inds := isSuspiciousUnlinkedServiceWorkerScript(swe)
			if !ok {
				continue
			}
			uk := rid + "|" + swe.Extra["body_sha256"]
			if seenUnlinked[uk] {
				continue
			}
			seenUnlinked[uk] = true

			techs := []string{"T1176"}
			for _, ind := range inds {
				if ind == "cookie_api_access" {
					techs = append(techs, "T1539")
					break
				}
			}
			title := fmt.Sprintf("Suspicious cached Chromium Service Worker script (resource %s)", orDash(rid))
			desc := fmt.Sprintf(
				"Chromium Service Worker ScriptCache entry %s (resource_id=%s, sha256=%s) on host %s contains high-risk extension API and obfuscation/exfiltration indicators (%s; cookie_apis=%s; storage_apis=%s; obfuscation=%s; urls=%s). Cached Service Worker scripts persist on disk even after an extension is unloaded or removed (T1176, T1539).",
				orDash(swe.FilePath), orDash(rid), orDash(swe.Extra["body_sha256"]), orDash(sc.host),
				strings.Join(inds, ", "), orDash(swe.Extra["cookie_apis"]), orDash(swe.Extra["storage_apis"]),
				orDash(swe.Extra["obfuscation_signals"]), orDash(swe.Extra["extracted_urls"]),
			)
			out = append(out, newFinding(sc.caseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, techs, []model.Event{swe}))
		}
	}

	return out
}

func isSuspiciousServiceWorkerScript(e model.Event, untrustedContext bool) (bool, []string) {
	inds := splitCSVTokens(e.Extra["script_indicators"])
	if len(inds) == 0 {
		return false, nil
	}
	set := make(map[string]bool, len(inds))
	for _, tok := range inds {
		set[tok] = true
	}
	hasCookie := set["cookie_api_access"]
	hasManaged := set["managed_storage_access"]
	hasPriv := set["privileged_browser_api"]
	hasNet := set["network_exfil_api"]
	hasObf := set["wasm_or_obfuscation"]

	if hasCookie && (hasObf || hasNet || hasManaged || hasPriv) {
		return true, inds
	}
	if untrustedContext && hasPriv && (hasObf || hasNet) {
		return true, inds
	}
	if untrustedContext && hasManaged && hasObf {
		return true, inds
	}
	if untrustedContext && hasObf && strings.TrimSpace(e.Extra["extracted_urls"]) != "" {
		return true, inds
	}
	return false, nil
}

func isSuspiciousUnlinkedServiceWorkerScript(e model.Event) (bool, []string) {
	inds := splitCSVTokens(e.Extra["script_indicators"])
	if len(inds) == 0 {
		return false, nil
	}
	set := make(map[string]bool, len(inds))
	for _, tok := range inds {
		set[tok] = true
	}
	// Higher bar when Service Worker DB was absent so normal installed store extensions
	// in ScriptCache don't create false positives.
	if set["cookie_api_access"] && set["wasm_or_obfuscation"] && (set["managed_storage_access"] || set["network_exfil_api"] || set["privileged_browser_api"]) {
		return true, inds
	}
	return false, nil
}

func isOfficialBrowserStoreUpdateURL(rawURL string) bool {
	low := strings.ToLower(strings.TrimSpace(rawURL))
	return strings.Contains(low, "clients2.google.com/service/update2/crx") ||
		strings.Contains(low, "edge.microsoft.com/extensionwebstorebase/") ||
		strings.Contains(low, "chrome.google.com/webstore")
}

// ---------- 2. HTTP Multipart Webshell / Server-Side Script Upload ----------

var wave7WebshellExts = map[string]bool{
	".aspx":  true,
	".ashx":  true,
	".asmx":  true,
	".asp":   true,
	".php":   true,
	".phtml": true,
	".php3":  true,
	".php4":  true,
	".php5":  true,
	".phar":  true,
	".jsp":   true,
	".jspx":  true,
	".cfm":   true,
	".cgi":   true,
}

var wave7WebshellMagics = map[string]bool{
	"script_aspx": true,
	"script_php":  true,
	"script_jsp":  true,
}

type networkHTTPMultipartWebshellUploadRule struct{}

func (networkHTTPMultipartWebshellUploadRule) ID() string {
	return "network-http-multipart-webshell-upload"
}

func (networkHTTPMultipartWebshellUploadRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkFileTransfer}}
}

func (r networkHTTPMultipartWebshellUploadRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventNetworkFileTransfer) {
		if !strings.EqualFold(e.Extra["transfer_direction"], "upload") ||
			!strings.EqualFold(e.Extra["transfer_mechanism"], "http_multipart") {
			continue
		}

		filename := strings.TrimSpace(firstNonEmptyStr(e.Extra["filename"], e.FilePath))
		ext := strings.ToLower(path.Ext(strings.ReplaceAll(filename, `\`, "/")))
		magic := strings.ToLower(strings.TrimSpace(e.Extra["magic_type"]))
		markers := strings.TrimSpace(e.Extra["script_markers"])

		if !wave7WebshellExts[ext] && !wave7WebshellMagics[magic] && markers == "" {
			continue
		}

		dedupKey := fmt.Sprintf("%s|%s|%s|%d|%s|%s",
			e.CaseID, e.NetworkSource, e.NetworkDest, e.NetworkDestPort,
			strings.ToLower(e.Extra["http_uri"]), strings.ToLower(filename))
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		status := strings.TrimSpace(e.Extra["http_status"])
		accepted := strings.HasPrefix(status, "2") || strings.HasPrefix(status, "3")
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if markers != "" || accepted {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		title := fmt.Sprintf("HTTP multipart server-side script/webshell upload: %s", orDash(filename))
		desc := fmt.Sprintf(
			"HTTP %s multipart/form-data upload from %s to %s:%d (%s%s) delivered server-side script file %q (magic=%s, size=%s bytes, sha256=%s, status=%s, script_markers=%s). Uploading executable server-side scripts (.aspx/.php/.jsp) over HTTP multipart forms is a primary webshell deployment vector (T1505.003).",
			orDash(e.Extra["http_method"]), orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort,
			orDash(e.Extra["http_host"]), orDash(e.Extra["http_uri"]),
			orDash(filename), orDash(magic), orDash(firstNonEmptyStr(e.Extra["payload_size"], e.Extra["byte_size"])),
			orDash(e.Extra["sha256"]), orDash(status), orDash(markers),
		)
		out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, []string{"T1505.003"}, []model.Event{e}))
	}

	return out
}

// ---------- 3. HTTP Multipart Archive / Credential-Store Exfiltration ----------

var wave7ArchiveExfilExts = map[string]bool{
	".zip":     true,
	".7z":      true,
	".rar":     true,
	".tar":     true,
	".gz":      true,
	".tgz":     true,
	".bz2":     true,
	".xz":      true,
	".cab":     true,
	".kdbx":    true,
	".db":      true,
	".sqlite":  true,
	".sqlite3": true,
	".dmp":     true,
	".bak":     true,
	".sql":     true,
}

var wave7ArchiveExfilMagics = map[string]bool{
	"zip":    true,
	"7z":     true,
	"rar":    true,
	"gzip":   true,
	"tar":    true,
	"sqlite": true,
	"kdbx":   true,
}

var wave7CredStoreExts = map[string]bool{
	".kdbx":    true,
	".sqlite":  true,
	".sqlite3": true,
	".dmp":     true,
}

type networkHTTPMultipartArchiveExfilRule struct{}

func (networkHTTPMultipartArchiveExfilRule) ID() string {
	return "network-http-multipart-archive-exfil"
}

func (networkHTTPMultipartArchiveExfilRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkFileTransfer}}
}

func (r networkHTTPMultipartArchiveExfilRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventNetworkFileTransfer) {
		if !strings.EqualFold(e.Extra["transfer_direction"], "upload") ||
			!strings.EqualFold(e.Extra["transfer_mechanism"], "http_multipart") {
			continue
		}

		filename := strings.TrimSpace(firstNonEmptyStr(e.Extra["filename"], e.FilePath))
		ext := strings.ToLower(path.Ext(strings.ReplaceAll(filename, `\`, "/")))
		magic := strings.ToLower(strings.TrimSpace(e.Extra["magic_type"]))

		if !wave7ArchiveExfilExts[ext] && !wave7ArchiveExfilMagics[magic] {
			continue
		}

		hostHdr := strings.TrimSpace(e.Extra["http_host"])
		rawIPHost := isRawIPLiteralHost(hostHdr) || (hostHdr == "" && net.ParseIP(strings.TrimSpace(e.NetworkDest)) != nil)
		nonStdPort := e.NetworkDestPort != 0 && e.NetworkDestPort != 80 && e.NetworkDestPort != 443
		ua := strings.TrimSpace(e.Extra["http_user_agent"])
		cliUA := isCLIExfilUserAgent(ua)
		credStore := wave7CredStoreExts[ext] || magic == "kdbx" || magic == "sqlite"

		// Require exfiltration context so routine browser archive uploads to standard
		// corporate web apps on port 80/443 do not generate noise.
		if !rawIPHost && !nonStdPort && !cliUA && !credStore {
			continue
		}

		dedupKey := fmt.Sprintf("%s|%s|%s|%d|%s|%s",
			e.CaseID, e.NetworkSource, e.NetworkDest, e.NetworkDestPort,
			strings.ToLower(e.Extra["http_uri"]), strings.ToLower(filename))
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		var ctx []string
		if rawIPHost {
			ctx = append(ctx, "raw IP destination")
		}
		if nonStdPort {
			ctx = append(ctx, fmt.Sprintf("non-standard port %d", e.NetworkDestPort))
		}
		if cliUA {
			ctx = append(ctx, fmt.Sprintf("automated CLI client (%s)", ua))
		}
		if credStore {
			ctx = append(ctx, "credential/database store artifact")
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if ((rawIPHost || nonStdPort) && (cliUA || credStore)) || (rawIPHost && nonStdPort) {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		title := fmt.Sprintf("HTTP multipart archive/data exfiltration: %s -> %s:%d", orDash(filename), orDash(e.NetworkDest), e.NetworkDestPort)
		desc := fmt.Sprintf(
			"HTTP %s multipart/form-data upload from %s to %s:%d (Host=%s, URI=%s, User-Agent=%s) transferred archive or data store %q (magic=%s, size=%s bytes, sha256=%s, status=%s). Suspicious exfiltration context: %s (T1560, T1048.003).",
			orDash(e.Extra["http_method"]), orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort,
			orDash(hostHdr), orDash(e.Extra["http_uri"]), orDash(ua),
			orDash(filename), orDash(magic), orDash(firstNonEmptyStr(e.Extra["payload_size"], e.Extra["byte_size"])),
			orDash(e.Extra["sha256"]), orDash(e.Extra["http_status"]), strings.Join(ctx, ", "),
		)
		out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, []string{"T1560", "T1048.003"}, []model.Event{e}))
	}

	return out
}

func isRawIPLiteralHost(hostHdr string) bool {
	h := strings.TrimSpace(hostHdr)
	if h == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	return net.ParseIP(h) != nil
}

func isCLIExfilUserAgent(ua string) bool {
	low := strings.ToLower(strings.TrimSpace(ua))
	if low == "" {
		return false
	}
	for _, tok := range []string{
		"curl/", "wget/", "python-requests", "python-urllib", "aiohttp/",
		"powershell/", "go-http-client", "libwww-perl", "httpie/",
		"bitsadmin", "certutil", "invoke-webrequest",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func splitCSVTokens(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(s, ",") {
		tok := strings.TrimSpace(part)
		if tok != "" && !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

func sortedBoolKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
