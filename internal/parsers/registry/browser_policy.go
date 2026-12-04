package registry

import (
	"encoding/json"
	"sort"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/regf"
)

type browserVendorPath struct {
	browser string
	relPath string
}

var (
	browserPolicyVendors = []browserVendorPath{
		{browser: "chrome", relPath: `Google\Chrome`},
		{browser: "edge", relPath: `Microsoft\Edge`},
		{browser: "brave", relPath: `BraveSoftware\Brave`},
	}

	extensionPolicyCategories = []struct {
		subkey   string
		category string
	}{
		{subkey: "ExtensionInstallForcelist", category: "forcelist"},
		{subkey: "ExtensionSettings", category: "extension_settings"},
		{subkey: "ExtensionInstallSources", category: "install_sources"},
		{subkey: "ExtensionInstallAllowlist", category: "allowlist"},
	}
)

// browserPolicyEvents extracts Chromium-family (Chrome, Edge, Brave) enterprise
// extension policies, 3rdparty managed storage policies, and PreferenceMACs
// extension inventories from SOFTWARE and NTUSER.DAT hives.
func (p Parser) browserPolicyEvents(h *regf.Hive, hiveType HiveType, host, user string) ([]model.Event, []model.RawEvidence) {
	switch hiveType {
	case HiveSoftware, HiveNTUser, HiveUnknown:
	default:
		return nil, nil
	}

	var events []model.Event
	var raws []model.RawEvidence
	seenRefs := map[string]bool{}

	add := func(ev model.Event, raw model.RawEvidence) {
		if seenRefs[ev.SourceReference] {
			return
		}
		seenRefs[ev.SourceReference] = true
		events = append(events, ev)
		raws = append(raws, raw)
	}

	policyPrefixes := browserPolicyPrefixesForHive(hiveType)
	macPrefixes := browserMACPrefixesForHive(hiveType)

	for _, prefix := range policyPrefixes {
		for _, vendor := range browserPolicyVendors {
			base := prefix + `\` + vendor.relPath
			p.collectThirdPartyExtensionPolicies(h, hiveType, host, user, vendor.browser, base, add)
			p.collectExtensionPolicies(h, hiveType, host, user, vendor.browser, base, add)
		}
	}

	for _, prefix := range macPrefixes {
		for _, vendor := range browserPolicyVendors {
			base := vendor.relPath
			if prefix != "" {
				base = prefix + `\` + vendor.relPath
			}
			p.collectPreferenceMACs(h, hiveType, host, user, vendor.browser, base, add)
		}
	}

	return events, raws
}

func browserPolicyPrefixesForHive(hiveType HiveType) []string {
	switch hiveType {
	case HiveSoftware:
		return []string{`Policies`, `Wow6432Node\Policies`}
	case HiveNTUser:
		return []string{`Software\Policies`}
	default:
		return []string{`Software\Policies`, `Policies`, `Wow6432Node\Policies`}
	}
}

func browserMACPrefixesForHive(hiveType HiveType) []string {
	switch hiveType {
	case HiveSoftware:
		return []string{``}
	case HiveNTUser:
		return []string{`Software`}
	default:
		return []string{`Software`, ``}
	}
}

// collectThirdPartyExtensionPolicies inspects:
//
//	<base>\3rdparty\extensions\<32-char-a-p-id>\policy
func (p Parser) collectThirdPartyExtensionPolicies(
	h *regf.Hive,
	hiveType HiveType,
	host, user, browser, base string,
	add func(model.Event, model.RawEvidence),
) {
	extRootPath := base + `\3rdparty\extensions`
	children, err := h.ChildKeys(extRootPath)
	if err != nil || len(children) == 0 {
		return
	}
	sort.Slice(children, func(i, j int) bool {
		return strings.ToLower(children[i].Name) < strings.ToLower(children[j].Name)
	})

	for _, extKey := range children {
		extID := strings.ToLower(strings.TrimSpace(extKey.Name))
		if !isChromiumExtensionID(extID) {
			continue
		}
		policyKey, err := h.OpenKey(extKey.Path + `\policy`)
		if err != nil {
			continue
		}

		vals := append([]regf.Value(nil), policyKey.Values...)
		sort.Slice(vals, func(i, j int) bool { return vals[i].Name < vals[j].Name })

		var valNames []string
		var summaryParts []string
		rawValues := map[string]string{}
		for _, v := range vals {
			name := v.Name
			if name == "" {
				name = "(Default)"
			}
			valNames = append(valNames, name)
			valStr := truncate(strings.TrimSpace(v.String()), 256)
			rawValues[name] = valStr
			summaryParts = append(summaryParts, name+"="+valStr)
		}

		// Also note nested policy subkeys if present (Chromium managed storage
		// represents JSON objects/arrays as subkeys under policy).
		if subKeys, serr := h.ChildKeys(policyKey.Path); serr == nil && len(subKeys) > 0 {
			sort.Slice(subKeys, func(i, j int) bool { return subKeys[i].Name < subKeys[j].Name })
			for _, sk := range subKeys {
				valNames = append(valNames, sk.Name)
				summaryParts = append(summaryParts, sk.Name+"=<subkey>")
			}
		}

		if len(valNames) == 0 {
			continue
		}

		keyPath := rootedPath(hiveType, policyKey.Path)
		namesJoined := truncate(strings.Join(valNames, ","), 1024)
		summary := truncate(strings.Join(summaryParts, "; "), 1024)

		extra := map[string]string{
			"registry_hive":             string(hiveType),
			"registry_hive_type":        string(hiveType),
			"registry_key":              keyPath,
			"registry_persistence_type": "browser_extension_3rdparty_policy",
			"extension_id":              extID,
			"browser":                   browser,
			"policy_value_names":        namesJoined,
			"registry_value_name":       namesJoined,
			"registry_value_data":       summary,
			"persistence_lead":          "true",
		}
		if !policyKey.LastWrite.IsZero() {
			extra["registry_last_write"] = policyKey.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
		}

		ref := "key:" + keyPath
		ev := model.Event{
			Timestamp:       policyKey.LastWrite.UTC(),
			Host:            host,
			User:            user,
			EventType:       model.EventRegistryPersistence,
			RegistryPath:    keyPath,
			ArtifactType:    model.ArtifactRegistryHive,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"hive_type":          string(hiveType),
			"key_path":           keyPath,
			"last_write":         policyKey.LastWrite.UTC(),
			"browser":            browser,
			"extension_id":       extID,
			"policy_value_names": valNames,
			"values":             rawValues,
		})
		add(ev, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}
}

// collectExtensionPolicies inspects:
//
//	<base>\{ExtensionInstallForcelist,ExtensionSettings,ExtensionInstallSources,ExtensionInstallAllowlist}
//
// as well as a direct ExtensionSettings REG_SZ JSON value on <base>.
func (p Parser) collectExtensionPolicies(
	h *regf.Hive,
	hiveType HiveType,
	host, user, browser, base string,
	add func(model.Event, model.RawEvidence),
) {
	// Pattern A: Direct REG_SZ value "ExtensionSettings" on <base> containing JSON.
	if baseKey, err := h.OpenKey(base); err == nil {
		for _, v := range baseKey.Values {
			if !strings.EqualFold(v.Name, "ExtensionSettings") {
				continue
			}
			data := strings.TrimSpace(v.String())
			if data == "" {
				continue
			}
			emitExtensionPolicyValue(hiveType, host, user, browser, "extension_settings", baseKey, v, data, add)
		}
	}

	// Pattern B: Subkeys for each extension policy category.
	for _, cat := range extensionPolicyCategories {
		subPath := base + `\` + cat.subkey
		k, err := h.OpenKey(subPath)
		if err != nil {
			continue
		}

		vals := append([]regf.Value(nil), k.Values...)
		sort.Slice(vals, func(i, j int) bool { return vals[i].Name < vals[j].Name })
		for _, v := range vals {
			data := strings.TrimSpace(v.String())
			if data == "" {
				continue
			}
			emitExtensionPolicyValue(hiveType, host, user, browser, cat.category, k, v, data, add)
		}

		// GPO/ADMX ExtensionSettings may store per-extension subkeys
		// ExtensionSettings\<32-char-id> with values like installation_mode / update_url.
		if cat.category == "extension_settings" {
			if children, cerr := h.ChildKeys(k.Path); cerr == nil && len(children) > 0 {
				sort.Slice(children, func(i, j int) bool {
					return strings.ToLower(children[i].Name) < strings.ToLower(children[j].Name)
				})
				for _, child := range children {
					if len(child.Values) == 0 {
						continue
					}
					cVals := append([]regf.Value(nil), child.Values...)
					sort.Slice(cVals, func(i, j int) bool { return cVals[i].Name < cVals[j].Name })

					var names, parts []string
					var updateURL string
					for _, cv := range cVals {
						ds := strings.TrimSpace(cv.String())
						if ds == "" {
							continue
						}
						names = append(names, cv.Name)
						parts = append(parts, cv.Name+"="+truncate(ds, 256))
						if strings.EqualFold(cv.Name, "update_url") && isHTTPURL(ds) {
							updateURL = ds
						}
					}
					if len(parts) == 0 {
						continue
					}
					childKeyPath := rootedPath(hiveType, child.Path)
					extra := map[string]string{
						"registry_hive":             string(hiveType),
						"registry_hive_type":        string(hiveType),
						"registry_key":              childKeyPath,
						"registry_persistence_type": "browser_extension_policy",
						"policy_category":           cat.category,
						"browser":                   browser,
						"registry_value_name":       truncate(strings.Join(names, ","), 512),
						"registry_value_data":       truncate(strings.Join(parts, "; "), 1024),
						"persistence_lead":          "true",
					}
					if extID := strings.ToLower(strings.TrimSpace(child.Name)); isChromiumExtensionID(extID) {
						extra["extension_id"] = extID
					}
					if updateURL != "" {
						extra["update_url"] = truncate(updateURL, 1024)
					}
					if !child.LastWrite.IsZero() {
						extra["registry_last_write"] = child.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
					}
					ref := "key:" + childKeyPath
					ev := model.Event{
						Timestamp:       child.LastWrite.UTC(),
						Host:            host,
						User:            user,
						EventType:       model.EventRegistryPersistence,
						RegistryPath:    childKeyPath,
						ArtifactType:    model.ArtifactRegistryHive,
						Parser:          parserName,
						Confidence:      1.0,
						SourceReference: ref,
						Extra:           extra,
					}
					rawJSON, _ := json.Marshal(map[string]any{
						"hive_type":       string(hiveType),
						"key_path":        childKeyPath,
						"last_write":      child.LastWrite.UTC(),
						"browser":         browser,
						"policy_category": cat.category,
						"extension_id":    extra["extension_id"],
						"update_url":      updateURL,
						"summary":         extra["registry_value_data"],
					})
					add(ev, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
				}
			}
		}
	}
}

func emitExtensionPolicyValue(
	hiveType HiveType,
	host, user, browser, category string,
	k regf.Key,
	v regf.Value,
	data string,
	add func(model.Event, model.RawEvidence),
) {
	keyPath := rootedPath(hiveType, k.Path)
	fullPath := keyPath
	if v.Name != "" {
		fullPath = keyPath + `\` + v.Name
	}

	extID, updateURL := parseExtensionPolicyData(v.Name, data)

	extra := map[string]string{
		"registry_hive":             string(hiveType),
		"registry_hive_type":        string(hiveType),
		"registry_key":              keyPath,
		"registry_persistence_type": "browser_extension_policy",
		"policy_category":           category,
		"browser":                   browser,
		"registry_value_name":       v.Name,
		"registry_value_data":       truncate(data, 1024),
		"registry_value_type":       v.TypeName(),
		"persistence_lead":          "true",
	}
	if extID != "" {
		extra["extension_id"] = extID
	}
	if updateURL != "" {
		extra["update_url"] = truncate(updateURL, 1024)
	}
	if !k.LastWrite.IsZero() {
		extra["registry_last_write"] = k.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
	}

	ref := "key:" + fullPath
	ev := model.Event{
		Timestamp:       k.LastWrite.UTC(),
		Host:            host,
		User:            user,
		EventType:       model.EventRegistryPersistence,
		RegistryPath:    fullPath,
		ArtifactType:    model.ArtifactRegistryHive,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: ref,
		Extra:           extra,
	}
	rawJSON, _ := json.Marshal(map[string]any{
		"hive_type":       string(hiveType),
		"key_path":        keyPath,
		"last_write":      k.LastWrite.UTC(),
		"browser":         browser,
		"policy_category": category,
		"value_name":      v.Name,
		"value_type":      v.TypeName(),
		"value_data":      truncate(data, 4096),
		"extension_id":    extID,
		"update_url":      updateURL,
	})
	add(ev, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
}

// collectPreferenceMACs inspects:
//
//	<base>\PreferenceMACs\<Profile>\extensions.settings
func (p Parser) collectPreferenceMACs(
	h *regf.Hive,
	hiveType HiveType,
	host, user, browser, base string,
	add func(model.Event, model.RawEvidence),
) {
	macsRoot := base + `\PreferenceMACs`
	profiles, err := h.ChildKeys(macsRoot)
	if err != nil || len(profiles) == 0 {
		return
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Name < profiles[j].Name })

	for _, prof := range profiles {
		extKey, err := h.OpenKey(prof.Path + `\extensions.settings`)
		if err != nil {
			continue
		}
		keyPath := rootedPath(hiveType, extKey.Path)
		vals := append([]regf.Value(nil), extKey.Values...)
		sort.Slice(vals, func(i, j int) bool { return vals[i].Name < vals[j].Name })

		for _, v := range vals {
			extID := strings.ToLower(strings.TrimSpace(v.Name))
			if !isChromiumExtensionID(extID) {
				continue
			}
			fullPath := keyPath + `\` + v.Name
			extra := map[string]string{
				"registry_hive":             string(hiveType),
				"registry_hive_type":        string(hiveType),
				"registry_key":              keyPath,
				"registry_persistence_type": "browser_extension_mac",
				"extension_id":              extID,
				"browser":                   browser,
				"browser_profile":           prof.Name,
				"registry_value_name":       v.Name,
				"persistence_lead":          "false",
			}
			if !extKey.LastWrite.IsZero() {
				extra["registry_last_write"] = extKey.LastWrite.UTC().Format("2006-01-02T15:04:05Z")
			}

			ref := "key:" + fullPath
			ev := model.Event{
				Timestamp:       extKey.LastWrite.UTC(),
				Host:            host,
				User:            user,
				EventType:       model.EventRegistryPersistence,
				RegistryPath:    fullPath,
				ArtifactType:    model.ArtifactRegistryHive,
				Parser:          parserName,
				Confidence:      1.0,
				SourceReference: ref,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"hive_type":       string(hiveType),
				"key_path":        keyPath,
				"last_write":      extKey.LastWrite.UTC(),
				"browser":         browser,
				"browser_profile": prof.Name,
				"extension_id":    extID,
				"value_name":      v.Name,
			})
			add(ev, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		}
	}
}

func parseExtensionPolicyData(valueName, data string) (extID, updateURL string) {
	trimmed := strings.TrimSpace(data)

	// Pattern 1: "<32-char-id>;<url>" or "<32-char-id>"
	if semi := strings.IndexByte(trimmed, ';'); semi >= 0 {
		left := strings.ToLower(strings.TrimSpace(trimmed[:semi]))
		right := strings.TrimSpace(trimmed[semi+1:])
		if isChromiumExtensionID(left) {
			extID = left
			if isHTTPURL(right) {
				updateURL = right
			}
			return extID, updateURL
		}
	}
	if len(trimmed) >= 32 {
		head := strings.ToLower(trimmed[:32])
		if isChromiumExtensionID(head) && (len(trimmed) == 32 || trimmed[32] == ';' || trimmed[32] == ' ') {
			return head, ""
		}
	}

	// Pattern 2: Value name itself is a 32-char extension ID.
	if nameID := strings.ToLower(strings.TrimSpace(valueName)); isChromiumExtensionID(nameID) {
		extID = nameID
	}

	// Pattern 3: JSON ExtensionSettings blob (single extension entry or map).
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			if u, ok := obj["update_url"].(string); ok && isHTTPURL(strings.TrimSpace(u)) {
				updateURL = strings.TrimSpace(u)
			}
			if extID == "" {
				var ids []string
				for k := range obj {
					lk := strings.ToLower(strings.TrimSpace(k))
					if isChromiumExtensionID(lk) {
						ids = append(ids, lk)
					}
				}
				sort.Strings(ids)
				if len(ids) == 1 {
					extID = ids[0]
					if sub, ok := obj[extID].(map[string]any); ok {
						if u, ok := sub["update_url"].(string); ok && isHTTPURL(strings.TrimSpace(u)) {
							updateURL = strings.TrimSpace(u)
						}
					} else {
						// Preserve case-insensitive lookup if JSON key was uppercase.
						for k, v := range obj {
							if strings.EqualFold(k, extID) {
								if sub, ok := v.(map[string]any); ok {
									if u, ok := sub["update_url"].(string); ok && isHTTPURL(strings.TrimSpace(u)) {
										updateURL = strings.TrimSpace(u)
									}
								}
							}
						}
					}
				}
			}
		}
	}

	return extID, updateURL
}

func isChromiumExtensionID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		if s[i] < 'a' || s[i] > 'p' {
			return false
		}
	}
	return true
}

func isHTTPURL(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}
