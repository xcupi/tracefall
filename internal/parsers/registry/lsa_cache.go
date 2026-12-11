package registry

// Windows SECURITY hive LSA cached domain logons (Cache\NL$1..NL$10 / DCC2)
// and LSA secret inventory metadata (Policy\Secrets\*).
//
// Like samaccount.go, this runs inside registry@1 because ingest.Discover
// assigns each REGF hive to one parser, while emitting events under their own
// ArtifactType (model.ArtifactCachedDomainLogon). It reuses the collection-
// scoped SYSTEM BootKey delivered via parsers.ParseContext so AD1, disk-image,
// and directory acquisitions never race hive extraction order.
//
// Nothing here recovers plaintext passwords. See internal/lsa.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"tracefall/internal/lsa"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/regf"
	"tracefall/internal/sam"
)

func (p Parser) lsaSecurityEvents(h *regf.Hive, absPath string, hiveType HiveType, ctx parsers.ParseContext) ([]model.Event, []model.RawEvidence) {
	if !lsa.Detect(h) {
		return nil, nil
	}

	boot := bootKeyFromContext(ctx)
	if boot.Status == sam.BootKeyNoSystemHive && ctx.BootKeyStatus == "" {
		boot = p.bootKeyBesideSAM(absPath)
	}

	res, err := lsa.Parse(h, boot)
	if err != nil {
		return nil, nil
	}

	var events []model.Event
	var raws []model.RawEvidence

	for _, cl := range res.CachedLogons {
		ev, raw := cachedLogonEvent(cl, res, hiveType)
		events = append(events, ev)
		raws = append(raws, raw)
	}
	for _, se := range res.Secrets {
		ev, raw := lsaSecretInventoryEvent(se, res, hiveType)
		events = append(events, ev)
		raws = append(raws, raw)
	}
	return events, raws
}

func cachedLogonEvent(cl lsa.CachedLogon, res lsa.Result, hiveType HiveType) (model.Event, model.RawEvidence) {
	keyPath := `HKLM\SECURITY\Cache\` + cl.Slot
	userDisplay := cl.Username
	if userDisplay == "" {
		userDisplay = fmt.Sprintf("RID:%d (%s)", cl.UserID, cl.Slot)
	}
	domainDisplay := cl.DNSDomainName
	if domainDisplay == "" {
		domainDisplay = cl.DomainName
	}
	if domainDisplay == "" {
		domainDisplay = res.Policy.DNSDomain
	}
	if domainDisplay == "" {
		domainDisplay = res.Policy.PrimaryDomain
	}

	extra := map[string]string{
		"artifact_class":   "Windows SECURITY cached domain logon (LSA / DCC2)",
		"hive_type":        string(hiveType),
		"cache_slot":       cl.Slot,
		"user_rid":         strconv.FormatUint(uint64(cl.UserID), 10),
		"primary_group_id": strconv.FormatUint(uint64(cl.PrimaryGroupID), 10),
		"group_count":      strconv.FormatUint(uint64(cl.GroupCount), 10),
		"iteration_count":  strconv.FormatUint(uint64(cl.IterationCount), 10),
		"dcc2_hash_status": string(cl.HashStatus),
		"evidence_meaning": "Cached domain logon record in SECURITY\\Cache\\" + cl.Slot + ". Windows stores up to 10 " +
			"recent interactive domain logons for offline authentication. Presence of a Domain Administrator (RID 500 " +
			"or Domain Admins RID 512 / Enterprise Admins RID 519) on a workstation indicates Tier-0 credential exposure.",
		"timestamp_meaning": "NL_RECORD.LastWrite timestamp recording when Windows last cached this domain logon",
		"timestamp_known":   strconv.FormatBool(!cl.LastWrite.IsZero()),
	}

	if cl.Username != "" {
		extra["account_name"] = cl.Username
	}
	if cl.DomainName != "" {
		extra["domain_name"] = cl.DomainName
	}
	if cl.DNSDomainName != "" {
		extra["dns_domain_name"] = cl.DNSDomainName
	}
	if cl.UPN != "" {
		extra["upn"] = cl.UPN
	}
	if cl.FullName != "" {
		extra["account_full_name"] = cl.FullName
	}
	if cl.EffectiveName != "" {
		extra["effective_name"] = cl.EffectiveName
	}
	if cl.LogonScript != "" {
		extra["logon_script"] = cl.LogonScript
	}
	if cl.ProfilePath != "" {
		extra["profile_path"] = cl.ProfilePath
	}
	if cl.HomeDirectory != "" {
		extra["home_directory"] = cl.HomeDirectory
	}
	if res.Policy.PrimaryDomain != "" {
		extra["policy_primary_domain"] = res.Policy.PrimaryDomain
	}
	if res.Policy.DNSDomain != "" {
		extra["policy_dns_domain"] = res.Policy.DNSDomain
	}
	if res.Policy.AccountDomainSID != "" {
		extra["account_domain_sid"] = res.Policy.AccountDomainSID
	}
	if len(cl.GroupRIDs) > 0 {
		rids := make([]string, len(cl.GroupRIDs))
		for i, g := range cl.GroupRIDs {
			rids[i] = strconv.FormatUint(uint64(g), 10)
		}
		extra["group_rids"] = strings.Join(rids, ",")
	}
	if len(cl.PrivilegedGroups) > 0 {
		extra["privileged_groups"] = strings.Join(cl.PrivilegedGroups, ", ")
		extra["is_privileged_domain_account"] = "true"
	} else if cl.UserID == 500 || strings.EqualFold(cl.Username, "administrator") {
		extra["is_privileged_domain_account"] = "true"
	}

	switch {
	case cl.HashStatus == sam.HashDecoded:
		extra["dcc2_hash"] = cl.DCC2Hash
		extra["dcc2_hash_format"] = cl.HashFormat
		extra["dcc2_hash_meaning"] = "Stored MS-Cache v2 (DCC2) domain cached password hash, unwrapped from SECURITY " +
			"using the SYSTEM machine boot key and NL$KM secret. It is NOT a plaintext password and Tracefall never " +
			"attempts to crack passwords from hashes."
	case cl.HashStatus.Encrypted():
		extra["dcc2_hash_present_but_encrypted"] = "true"
		extra["dcc2_hash_unavailable_reason"] = cl.HashNote
		if cl.HashFormat != "" {
			extra["dcc2_hash_format"] = cl.HashFormat
		}
	default:
		extra["dcc2_hash_unavailable_reason"] = cl.HashNote
	}

	extra["boot_key_status"] = string(res.BootKey.Status)
	if res.BootKey.Source != "" {
		extra["boot_key_source"] = res.BootKey.Source
	}
	if res.BootKey.SourceSHA256 != "" {
		extra["boot_key_source_sha256"] = res.BootKey.SourceSHA256
	}
	if res.BootKey.ControlSet > 0 {
		extra["boot_key_control_set"] = fmt.Sprintf("ControlSet%03d", res.BootKey.ControlSet)
	}
	if res.BootKey.Reason != "" {
		extra["boot_key_reason"] = res.BootKey.Reason
	}

	userField := userDisplay
	if domainDisplay != "" && cl.Username != "" {
		userField = domainDisplay + `\` + cl.Username
	}

	ev := model.Event{
		Timestamp:       cl.LastWrite,
		User:            userField,
		EventType:       model.EventCachedDomainLogon,
		RegistryPath:    keyPath,
		ArtifactType:    model.ArtifactCachedDomainLogon,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "lsa:cache:" + strings.ToLower(cl.Slot),
		Extra:           extra,
	}

	raw := map[string]any{
		"artifact":               "windows_security_cached_domain_logon",
		"hive_type":              string(hiveType),
		"key_path":               keyPath,
		"cache_slot":             cl.Slot,
		"account_name":           cl.Username,
		"domain_name":            cl.DomainName,
		"dns_domain_name":        cl.DNSDomainName,
		"upn":                    cl.UPN,
		"full_name":              cl.FullName,
		"user_rid":               cl.UserID,
		"primary_group_id":       cl.PrimaryGroupID,
		"group_rids":             cl.GroupRIDs,
		"privileged_groups":      cl.PrivilegedGroups,
		"last_write":             timeOrNil(cl.LastWrite),
		"iteration_count":        cl.IterationCount,
		"dcc2_hash_status":       string(cl.HashStatus),
		"dcc2_hash_format":       cl.HashFormat,
		"boot_key_status":        string(res.BootKey.Status),
		"boot_key_source":        res.BootKey.Source,
		"boot_key_source_sha256": res.BootKey.SourceSHA256,
	}
	if cl.HashStatus == sam.HashDecoded {
		raw["dcc2_hash"] = cl.DCC2Hash
	} else {
		raw["dcc2_hash_present_but_encrypted"] = cl.HashStatus.Encrypted()
		raw["dcc2_hash_unavailable_reason"] = cl.HashNote
	}
	rawJSON, _ := json.Marshal(raw)
	return ev, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)}
}

func lsaSecretInventoryEvent(se lsa.SecretEntry, res lsa.Result, hiveType HiveType) (model.Event, model.RawEvidence) {
	keyPath := `HKLM\SECURITY\Policy\Secrets\` + se.Name
	extra := map[string]string{
		"artifact_class":    "Windows SECURITY LSA secret metadata inventory",
		"hive_type":         string(hiveType),
		"lsa_secret_name":   se.Name,
		"lsa_secret_kind":   se.Category,
		"has_curr_val":      strconv.FormatBool(se.HasCurrVal),
		"has_old_val":       strconv.FormatBool(se.HasOldVal),
		"curr_val_bytes":    strconv.Itoa(se.CurrValBytes),
		"timestamp_meaning": "Registry key LastWrite time for SECURITY\\Policy\\Secrets\\" + se.Name,
		"timestamp_known":   strconv.FormatBool(!se.KeyLastWrite.IsZero()),
		"evidence_meaning":  "Inventory of an LSA secret key under SECURITY\\Policy\\Secrets. Tracefall records key existence, category, and last-write metadata without emitting plaintext service or AutoLogon secrets.",
	}
	if se.PopulatedKnown {
		extra["secret_populated"] = strconv.FormatBool(se.Populated)
	}
	if res.Policy.PrimaryDomain != "" {
		extra["policy_primary_domain"] = res.Policy.PrimaryDomain
	}
	if res.Policy.DNSDomain != "" {
		extra["policy_dns_domain"] = res.Policy.DNSDomain
	}

	ev := model.Event{
		Timestamp:       se.KeyLastWrite,
		EventType:       model.EventLSASecretInventory,
		RegistryPath:    keyPath,
		ArtifactType:    model.ArtifactCachedDomainLogon,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "lsa:secret:" + strings.ToLower(se.Name),
		Extra:           extra,
	}
	raw := map[string]any{
		"artifact":        "windows_security_lsa_secret_inventory",
		"key_path":        keyPath,
		"lsa_secret_name": se.Name,
		"lsa_secret_kind": se.Category,
		"key_last_write":  timeOrNil(se.KeyLastWrite),
		"has_curr_val":    se.HasCurrVal,
		"has_old_val":     se.HasOldVal,
		"curr_val_bytes":  se.CurrValBytes,
	}
	if se.PopulatedKnown {
		raw["secret_populated"] = se.Populated
	}
	rawJSON, _ := json.Marshal(raw)
	return ev, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)}
}
