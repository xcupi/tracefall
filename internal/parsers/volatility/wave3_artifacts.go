package volatility

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

const (
	maxMFTEventsPerPlugin = 500

	emptyNTHashHex = "31d6cfe0d16ae931b73c59d7e0c089c0"
	emptyLMHashHex = "aad3b435b51404eeaad3b435b51404ee"
)

var highValueMFTExts = map[string]bool{
	".exe": true,
	".dll": true,
	".sys": true,
	".ps1": true,
	".bat": true,
	".cmd": true,
	".vbs": true,
	".hta": true,
	".scr": true,
	".dmp": true,
	".7z":  true,
	".zip": true,
	".rar": true,
	".sql": true,
	".bak": true,
}

var suspiciousMFTPathFragments = []string{
	`\temp\`,
	`\tmp\`,
	`\appdata\`,
	`\programdata\`,
	`\users\public\`,
	`\perflogs\`,
	`\downloads\`,
	`\recycle.bin\`,
	`\staging\`,
	`\inetpub\`,
	`\wwwroot\`,
	`\tasks\`,
}

// ---- certificates (windows.registry.certificates)

func mapCertificates(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.registry.certificates.Certificates"
	}
	for i, r := range rows {
		keyPath := normalizePlaceholder(firstStr(r, "Certificate path", "Key path", "Key Path", "Registry Path"))
		store := normalizePlaceholder(firstStr(r, "Certificate section", "Store", "Section", "Certificate store"))
		thumbprint := normalizePlaceholder(firstStr(r, "Certificate ID", "Thumbprint", "ID", "SHA1"))
		certName := normalizePlaceholder(firstStr(r, "Certificate name", "Name", "Common Name"))
		subject := normalizePlaceholder(firstStr(r, "Subject", "Certificate name", "Name"))
		issuer := normalizePlaceholder(firstStr(r, "Issuer"))
		selfSignedRaw := normalizePlaceholder(firstStr(r, "Self-signed", "SelfSigned", "Self Signed"))

		if keyPath == "" && store == "" && thumbprint == "" && certName == "" && subject == "" {
			*skipped++
			continue
		}

		selfSigned := ""
		switch {
		case isTruthy(selfSignedRaw):
			selfSigned = "true"
		case isFalsy(selfSignedRaw):
			selfSigned = "false"
		case subject != "" && issuer != "" && strings.EqualFold(subject, issuer):
			selfSigned = "true"
		}

		extra := memoryExtra(snapshot)
		extra["store"] = clip(store, 256)
		extra["subject"] = clip(subject, 512)
		extra["issuer"] = clip(issuer, 512)
		extra["thumbprint"] = clip(thumbprint, 128)
		extra["key_path"] = clip(keyPath, maxFieldLen)
		extra["certificate_name"] = clip(certName, 512)
		extra["self_signed"] = selfSigned
		extra["memory_source"] = "windows.registry.certificates"
		extra["claim_note"] = "Certificate entry recovered from registry hives in memory at capture. Rogue root or intermediate certificates can enable TLS interception or code-signing abuse, while standard OS and enterprise roots are routine."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryCertificate,
			RegistryPath:    clip(keyPath, maxFieldLen),
			Confidence:      0.75,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- MFTScan & MFTScan ADS (windows.mftscan.MFTScan / windows.mftscan.ADS)

type mftCandidate struct {
	rowIdx        int
	row           map[string]any
	priority      int // lower = higher priority
	recordNumber  string
	fileName      string
	attributeType string
	recordType    string
	permissions   string
	inUse         string
	isADS         bool
	adsName       string
	fileSize      string
	ts            time.Time
	basis         string
}

func mapMFTScan(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.mftscan.MFTScan"
	}
	var highPri, normPri []mftCandidate
	for i, r := range rows {
		c, keep, valid := evaluateMFTRow(i, r, false, snapshot)
		if !valid {
			*skipped++
			continue
		}
		if !keep {
			continue
		}
		if c.priority == 0 {
			highPri = append(highPri, c)
		} else {
			normPri = append(normPri, c)
		}
	}
	emitMFTCandidates(highPri, normPri, plugin, "windows.mftscan", add)
}

func mapMFTScanADS(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.mftscan.ADS"
	}
	var nonZone, zoneOnly []mftCandidate
	for i, r := range rows {
		c, keep, valid := evaluateMFTRow(i, r, true, snapshot)
		if !valid {
			*skipped++
			continue
		}
		if !keep {
			continue
		}
		if strings.EqualFold(c.adsName, "Zone.Identifier") {
			zoneOnly = append(zoneOnly, c)
		} else {
			nonZone = append(nonZone, c)
		}
	}
	emitMFTCandidates(nonZone, zoneOnly, plugin, "windows.mftscan.ads", add)
}

func evaluateMFTRow(rowIdx int, r map[string]any, isADS bool, snapshot time.Time) (mftCandidate, bool, bool) {
	fileName := normalizePlaceholder(firstStr(r, "Filename", "File Name", "FileName", "Name"))
	recNum := normalizePlaceholder(firstStr(r, "Record Number", "RecordNumber", "Entry", "MFT Record"))
	attrType := normalizePlaceholder(firstStr(r, "Attribute Type", "AttributeType"))
	recType := normalizePlaceholder(firstStr(r, "Record Type", "RecordType"))
	perms := normalizePlaceholder(firstStr(r, "Permissions"))
	inUseRaw := normalizePlaceholder(firstStr(r, "InUse", "In Use", "Allocated"))
	fileSize := normalizePlaceholder(firstStr(r, "File Size", "Size", "Data Size"))
	adsName := normalizePlaceholder(firstStr(r, "ADS Filename", "ADS Name", "Stream Name", "Stream"))

	if fileName == "" && recNum == "" && adsName == "" {
		return mftCandidate{}, false, false
	}

	if isADS && adsName == "" {
		// Check if Filename carries "path:stream" syntax (ignoring drive letter C:).
		if idx := strings.LastIndexByte(fileName, ':'); idx > 1 {
			adsName = strings.TrimSpace(fileName[idx+1:])
			fileName = strings.TrimSpace(fileName[:idx])
		}
	}

	deleted := isMFTDeleted(recType, attrType, perms, inUseRaw)
	inUse := ""
	switch {
	case deleted:
		inUse = "false"
	case isTruthy(inUseRaw):
		inUse = "true"
	case isFalsy(inUseRaw):
		inUse = "false"
	}

	keep := isADS
	priority := 1
	if !isADS {
		suspPath := isSuspiciousMFTPath(fileName)
		highExt := hasHighValueMFTExt(fileName)
		if deleted {
			keep = true
			if suspPath || highExt {
				priority = 0
			}
		} else if highExt && suspPath {
			keep = true
			priority = 0
		}
	}
	if !keep {
		return mftCandidate{}, false, true
	}

	ts := snapshot
	basis := "memory_snapshot"
	if k, ok := lookupAnyField(r, "Created", "Creation Time", "Created Time"); ok {
		if t, ok := recordTime(r, "mft_created", k, &basis); ok {
			ts = t
		}
	}
	if basis == "memory_snapshot" {
		if k, ok := lookupAnyField(r, "Modified", "Modified Time", "Last Modified"); ok {
			if t, ok := recordTime(r, "mft_modified", k, &basis); ok {
				ts = t
			}
		}
	}

	return mftCandidate{
		rowIdx:        rowIdx,
		row:           r,
		priority:      priority,
		recordNumber:  recNum,
		fileName:      fileName,
		attributeType: attrType,
		recordType:    recType,
		permissions:   perms,
		inUse:         inUse,
		isADS:         isADS,
		adsName:       adsName,
		fileSize:      fileSize,
		ts:            ts,
		basis:         basis,
	}, true, true
}

func emitMFTCandidates(first, second []mftCandidate, plugin, memSource string, add func(model.Event, string)) {
	selected := make([]mftCandidate, 0, min(len(first)+len(second), maxMFTEventsPerPlugin))
	for _, c := range first {
		if len(selected) >= maxMFTEventsPerPlugin {
			break
		}
		selected = append(selected, c)
	}
	for _, c := range second {
		if len(selected) >= maxMFTEventsPerPlugin {
			break
		}
		selected = append(selected, c)
	}

	claimNote := "MFT record carved from kernel pool memory at capture. Deleted entries and staged executables/archives can survive in RAM after disk removal, but presence does not prove execution or authorship."
	if memSource == "windows.mftscan.ads" {
		claimNote = "NTFS Alternate Data Stream (ADS) recovered from MFT records in memory at capture. Non-Zone.Identifier streams can hide payloads or metadata; Zone.Identifier reflects browser Mark-of-the-Web tagging."
	}

	for _, c := range selected {
		extra := map[string]string{
			"timestamp_basis": c.basis,
			"timestamp":       c.ts.Format(time.RFC3339Nano),
			"record_number":   clip(c.recordNumber, 64),
			"file_name":       clip(c.fileName, maxFieldLen),
			"attribute_type":  clip(c.attributeType, 128),
			"record_type":     clip(c.recordType, 128),
			"permissions":     clip(c.permissions, 128),
			"in_use":          c.inUse,
			"is_ads":          strconv.FormatBool(c.isADS),
			"ads_name":        clip(c.adsName, 256),
			"file_size":       clip(c.fileSize, 64),
			"memory_source":   memSource,
			"claim_note":      claimNote,
		}
		add(model.Event{
			Timestamp:       c.ts,
			EventType:       model.EventMemoryMFTEntry,
			FilePath:        clip(c.fileName, maxFieldLen),
			Confidence:      0.65,
			SourceReference: sourceRef(plugin, c.rowIdx, 0),
			Extra:           extra,
		}, rawJSON(plugin, c.row))
	}
}

func isMFTDeleted(recType, attrType, perms, inUseRaw string) bool {
	if isFalsy(inUseRaw) {
		return true
	}
	for _, s := range []string{recType, attrType, perms, inUseRaw} {
		low := strings.ToLower(s)
		if strings.Contains(low, "deleted") || strings.Contains(low, "unallocated") || strings.Contains(low, "removed") {
			return true
		}
	}
	return false
}

func hasHighValueMFTExt(name string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), `\`, "/"))
	ext := path.Ext(norm)
	return highValueMFTExts[ext]
}

func isSuspiciousMFTPath(name string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "/", `\`))
	if norm == "" {
		return false
	}
	for _, frag := range suspiciousMFTPathFragments {
		if strings.Contains(norm, frag) {
			return true
		}
	}
	return false
}

// ---- hashdump & cachedump posture (ZERO RAW HASH LEAKAGE)

type credPostureRaw struct {
	Plugin  string         `json:"plugin"`
	Summary map[string]any `json:"summary"`
}

func isNonEmptyHash(h, emptySentinel string) bool {
	if h == "" || strings.EqualFold(h, emptySentinel) {
		return false
	}
	allZero := true
	for i := 0; i < len(h); i++ {
		if h[i] != '0' {
			allZero = false
			break
		}
	}
	return !allZero
}

// mapHashdumpPosture aggregates credential-hygiene posture counts from
// windows.registry.hashdump.Hashdump into ONE summary event. Raw LM/NTLM hash
// values are NEVER stored, logged, or emitted anywhere in Extra or RawEvidence.
func mapHashdumpPosture(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.registry.hashdump.Hashdump"
	}

	accountCount := 0
	activeNTHashCount := 0
	lmHashCount := 0
	hiddenDollarAccounts := 0
	// In-memory SHA-256 of normalized non-empty NT hash strictly for duplicate
	// group counting; discarded when this function returns.
	ntGroups := make(map[[32]byte]int)

	for _, r := range rows {
		user := normalizePlaceholder(firstStr(r, "User", "Username", "Account", "Name"))
		rid := normalizePlaceholder(firstStr(r, "rid", "RID"))
		lmHash := strings.ToLower(strings.TrimSpace(normalizePlaceholder(firstStr(r, "lmhash", "LM Hash", "lm_hash", "LMHash"))))
		ntHash := strings.ToLower(strings.TrimSpace(normalizePlaceholder(firstStr(r, "nthash", "NT Hash", "nt_hash", "NTHash", "Hash"))))

		if user == "" && rid == "" && lmHash == "" && ntHash == "" {
			*skipped++
			continue
		}
		accountCount++

		if isNonEmptyHash(lmHash, emptyLMHashHex) {
			lmHashCount++
		}
		if isNonEmptyHash(ntHash, emptyNTHashHex) {
			activeNTHashCount++
			ntGroups[sha256.Sum256([]byte(ntHash))]++
		}
		if strings.HasSuffix(user, "$") {
			hiddenDollarAccounts++
		}
	}
	if accountCount == 0 {
		return
	}

	dupGroups := 0
	dupAccounts := 0
	for _, cnt := range ntGroups {
		if cnt > 1 {
			dupGroups++
			dupAccounts += cnt
		}
	}

	extra := memoryExtra(snapshot)
	extra["cred_source"] = "hashdump"
	extra["account_count"] = strconv.Itoa(accountCount)
	extra["active_nt_hash_count"] = strconv.Itoa(activeNTHashCount)
	extra["lm_hash_count"] = strconv.Itoa(lmHashCount)
	extra["duplicate_nt_hash_groups"] = strconv.Itoa(dupGroups)
	extra["duplicate_nt_hash_accounts"] = strconv.Itoa(dupAccounts)
	extra["hidden_dollar_accounts"] = strconv.Itoa(hiddenDollarAccounts)
	extra["hashes_redacted"] = "true"
	extra["memory_source"] = "windows.registry.hashdump"
	extra["claim_note"] = "Aggregated local SAM credential posture computed in memory from hashdump rows. Raw LM/NTLM password hashes are never stored, logged, or emitted; duplicate hash groups indicate password reuse across local accounts."

	sanitizedRaw, _ := json.Marshal(credPostureRaw{
		Plugin: plugin,
		Summary: map[string]any{
			"cred_source":                "hashdump",
			"account_count":              accountCount,
			"active_nt_hash_count":       activeNTHashCount,
			"lm_hash_count":              lmHashCount,
			"duplicate_nt_hash_groups":   dupGroups,
			"duplicate_nt_hash_accounts": dupAccounts,
			"hidden_dollar_accounts":     hiddenDollarAccounts,
			"hashes_redacted":            true,
		},
	})

	add(model.Event{
		Timestamp:       snapshot,
		EventType:       model.EventMemoryCredPosture,
		Confidence:      0.9,
		SourceReference: fmt.Sprintf("%s summary", plugin),
		Extra:           extra,
	}, string(sanitizedRaw))
}

// mapCachedumpPosture aggregates LSA cached domain logon (DCC2) posture counts
// from windows.registry.cachedump.Cachedump into ONE summary event. Raw cached
// hashes are NEVER stored, logged, or emitted anywhere in Extra or RawEvidence.
func mapCachedumpPosture(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.registry.cachedump.Cachedump"
	}

	accountCount := 0
	activeHashCount := 0
	hiddenDollarAccounts := 0
	domains := map[string]bool{}

	for _, r := range rows {
		user := normalizePlaceholder(firstStr(r, "Username", "User", "Account", "Name"))
		domain := normalizePlaceholder(firstStr(r, "Domain", "Domainname", "Domain name"))
		rawHash := strings.ToLower(strings.TrimSpace(normalizePlaceholder(firstStr(r, "Hash", "DCC2", "CachedHash", "Value"))))

		if user == "" && domain == "" && rawHash == "" {
			*skipped++
			continue
		}
		accountCount++
		if isNonEmptyHash(rawHash, "") {
			activeHashCount++
		}
		if domain != "" {
			domains[strings.ToLower(domain)] = true
		}
		if strings.HasSuffix(user, "$") {
			hiddenDollarAccounts++
		}
	}
	if accountCount == 0 {
		return
	}

	extra := memoryExtra(snapshot)
	extra["cred_source"] = "cachedump"
	extra["account_count"] = strconv.Itoa(accountCount)
	extra["active_nt_hash_count"] = strconv.Itoa(activeHashCount)
	extra["lm_hash_count"] = "0"
	extra["duplicate_nt_hash_groups"] = "0"
	extra["duplicate_nt_hash_accounts"] = "0"
	extra["hidden_dollar_accounts"] = strconv.Itoa(hiddenDollarAccounts)
	extra["distinct_domain_count"] = strconv.Itoa(len(domains))
	extra["hashes_redacted"] = "true"
	extra["memory_source"] = "windows.registry.cachedump"
	extra["claim_note"] = "Aggregated LSA cached domain logon (DCC2) credential posture computed in memory from cachedump rows. Raw cached password hashes are never stored, logged, or emitted."

	sanitizedRaw, _ := json.Marshal(credPostureRaw{
		Plugin: plugin,
		Summary: map[string]any{
			"cred_source":            "cachedump",
			"account_count":          accountCount,
			"active_nt_hash_count":   activeHashCount,
			"hidden_dollar_accounts": hiddenDollarAccounts,
			"distinct_domain_count":  len(domains),
			"hashes_redacted":        true,
		},
	})

	add(model.Event{
		Timestamp:       snapshot,
		EventType:       model.EventMemoryCredPosture,
		Confidence:      0.9,
		SourceReference: fmt.Sprintf("%s summary", plugin),
		Extra:           extra,
	}, string(sanitizedRaw))
}
