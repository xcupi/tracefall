package detect

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Memory Wave 3 event type constants matching the shared ingestion/parser
// contract (M10 minidump triage, M11 memory certificate & MFT carving,
// M12 redacted credential posture auditing, and FOR518 pagefile/swap/hiberfil
// artifact indicators). Kept local so internal/detect remains decoupled.
const (
	eventMemoryCertificate    = "memory_certificate"
	eventMemoryMFTEntry       = "memory_mft_entry"
	eventMemoryCredPosture    = "memory_cred_posture"
	eventMinidumpSummary      = "minidump_summary"
	eventMinidumpModule       = "minidump_module"
	eventMinidumpMemoryRegion = "minidump_memory_region"
	eventPagefileIndicator    = "pagefile_indicator"
)

func memoryWave3Rules() []Rule {
	return []Rule{
		artifactLSASSMinidumpFound{},
		artifactMinidumpAnomalousRegion{},
		memoryRogueRootCertificate{},
		memoryDeletedMFTExecutable{},
		memoryPagefileSuspiciousArtifact{},
		memoryCredPostureAnomaly{},
	}
}

func wave3HostKey(e model.Event) string {
	h := strings.ToLower(strings.TrimSpace(e.Host))
	if h == "" {
		return "\x00" + e.CollectionID
	}
	return h
}

func wave3SourceFileDisplay(e model.Event) string {
	return firstNonEmptyStr(e.FilePath, e.Extra["source_file_path"], e.SourceReference, e.SourceFileID)
}

func wave3SourceFileKey(e model.Event) string {
	return strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.SourceFileID, e.FilePath, e.Extra["source_file_path"], e.SourceReference)))
}

func sortWave3Events(evs []model.Event) {
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
			return evs[i].Timestamp.Before(evs[j].Timestamp)
		}
		return evs[i].ID < evs[j].ID
	})
}

func isWave3True(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}

func parseWave3NonNegInt(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// ---------- Rule 1: LSASS Windows Minidump Artifact ----------

type artifactLSASSMinidumpFound struct{}

func (artifactLSASSMinidumpFound) ID() string { return "artifact-lsass-minidump-found" }

func (artifactLSASSMinidumpFound) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMinidumpSummary}}
}

func (r artifactLSASSMinidumpFound) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID    string
		host      string
		sourceKey string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMinidumpSummary {
			continue
		}
		if !isWave3True(e.Extra["lsass_signature_match"]) {
			continue
		}
		srcKey := wave3SourceFileKey(e)
		if srcKey == "" {
			srcKey = e.ID
		}
		k := key{
			caseID:    e.CaseID,
			host:      wave3HostKey(e),
			sourceKey: srcKey,
		}
		if _, exists := groups[k]; !exists {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.sourceKey < b.sourceKey
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave3Events(evs)
		first := evs[0]

		evidencePath := truncate(cmdsem.Redact(orDash(wave3SourceFileDisplay(first))), 200)
		matchedMods := truncate(cmdsem.Redact(orDash(first.Extra["lsass_matched_modules"])), 200)

		pidStr := strings.TrimSpace(first.Extra["process_id"])
		if pidStr == "" && first.PID > 0 {
			pidStr = strconv.FormatInt(first.PID, 10)
		}
		if pidStr == "" {
			pidStr = "-"
		}

		title := fmt.Sprintf("LSASS process minidump artifact detected (%s)", truncate(moduleBaseName(wave3SourceFileDisplay(first)), 80))
		if moduleBaseName(wave3SourceFileDisplay(first)) == "" {
			title = "LSASS process minidump artifact detected"
		}

		desc := fmt.Sprintf(
			"Windows minidump evidence file %s on host %s (PID %s, dump timestamp %s) matched LSASS credential subsystem modules (%s).",
			evidencePath, orDash(first.Host), truncate(pidStr, 24), fmtTime(first.Timestamp), matchedMods)

		var meta []string
		if fmtName := strings.TrimSpace(first.Extra["dump_format"]); fmtName != "" {
			meta = append(meta, "format="+truncate(fmtName, 32))
		}
		if modCnt := strings.TrimSpace(first.Extra["module_count"]); modCnt != "" {
			meta = append(meta, "modules="+truncate(modCnt, 16))
		}
		if rwxCnt := strings.TrimSpace(first.Extra["rwx_region_count"]); rwxCnt != "" && rwxCnt != "0" {
			meta = append(meta, "rwx_regions="+truncate(rwxCnt, 16))
		}
		if len(meta) > 0 {
			desc += " Dump metadata: " + strings.Join(meta, ", ") + "."
		}
		desc += " A process minidump containing LSASS authentication modules is direct evidence of LSASS memory credential dumping (T1003.001)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1003.001"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 2: Minidump Anomalous RWX Region or Suspicious Module ----------

type artifactMinidumpAnomalousRegion struct{}

func (artifactMinidumpAnomalousRegion) ID() string { return "artifact-minidump-anomalous-region" }

func (artifactMinidumpAnomalousRegion) Inputs() model.EventFilter {
	return model.EventFilter{
		Types: []string{eventMinidumpMemoryRegion, eventMinidumpModule},
	}
}

var suspiciousMinidumpPathFragments = []string{
	"/windows/temp/",
	"/appdata/local/temp/",
	"/temp/",
	"/tmp/",
	"/users/public/",
	"/perflogs/",
	"/downloads/",
	"/$recycle.bin/",
	"/recycler/",
}

func isSuspiciousMinidumpModulePath(rawPath string) bool {
	s := strings.TrimSpace(strings.Trim(rawPath, `"`))
	if s == "" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(s, `\`, "/"))
	if strings.Contains(norm, "/windows/system32/") ||
		strings.Contains(norm, "/windows/syswow64/") ||
		strings.Contains(norm, "/windows/winsxs/") ||
		strings.Contains(norm, "/program files/") ||
		strings.Contains(norm, "/program files (x86)/") {
		return false
	}
	for _, frag := range suspiciousMinidumpPathFragments {
		if strings.Contains(norm, frag) {
			return true
		}
	}
	return false
}

func classifySuspiciousMinidumpModule(e model.Event) (string, bool) {
	modName := strings.TrimSpace(e.Extra["module_name"])
	modPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["module_path"], e.FilePath))
	base := moduleBaseName(firstNonEmptyStr(modName, modPath))

	var reasons []string
	if isWave3True(e.Extra["suspicious_path"]) {
		reasons = append(reasons, "flagged suspicious module path")
	}
	if base == "odsole70.dll" {
		reasons = append(reasons, "SQL Server OLE Automation module (odsole70.dll)")
	}
	if entry, ok := lookupLOLDriver(modName); ok {
		reasons = append(reasons, fmt.Sprintf("known vulnerable LOLDriver %s (%s)", entry.Name, entry.CVE))
	} else if entry, ok := lookupLOLDriver(modPath); ok {
		reasons = append(reasons, fmt.Sprintf("known vulnerable LOLDriver %s (%s)", entry.Name, entry.CVE))
	}
	if isSuspiciousMinidumpModulePath(modPath) && !isWave3True(e.Extra["suspicious_path"]) {
		reasons = append(reasons, "loaded from temp/staging path")
	}
	if len(reasons) == 0 {
		return "", false
	}
	label := firstNonEmptyStr(modName, base, modPath, "unknown-module")
	if modPath != "" && !strings.EqualFold(label, modPath) {
		return fmt.Sprintf("%s (%s: %s)", truncate(cmdsem.Redact(label), 60), truncate(cmdsem.Redact(modPath), 120), strings.Join(reasons, ", ")), true
	}
	return fmt.Sprintf("%s (%s)", truncate(cmdsem.Redact(label), 100), strings.Join(reasons, ", ")), true
}

func (r artifactMinidumpAnomalousRegion) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID       string
		collectionID string
		host         string
		sourceKey    string
	}
	type group struct {
		rwxCount            int
		rwxSamples          map[string]bool
		unbackedExecCount   int
		unbackedExecSamples map[string]bool
		suspModules         map[string]bool
		events              []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	ensureGroup := func(e model.Event) *group {
		k := key{
			caseID:       e.CaseID,
			collectionID: e.CollectionID,
			host:         wave3HostKey(e),
			sourceKey:    wave3SourceFileKey(e),
		}
		g := groups[k]
		if g == nil {
			g = &group{
				rwxSamples:          map[string]bool{},
				unbackedExecSamples: map[string]bool{},
				suspModules:         map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		return g
	}

	for _, e := range events {
		switch e.EventType {
		case eventMinidumpMemoryRegion:
			anomaly := strings.ToLower(strings.TrimSpace(e.Extra["region_anomaly"]))
			if anomaly != "private_rwx" && anomaly != "unbacked_exec" {
				continue
			}
			szStr := strings.TrimSpace(e.Extra["region_size"])
			if anomaly == "unbacked_exec" {
				sz, err := strconv.ParseUint(szStr, 0, 64)
				if err != nil || sz < 4096 {
					continue
				}
			}
			g := ensureGroup(e)
			sample := firstNonEmptyStr(e.Extra["base_address"], "unknown-base")
			if szStr != "" {
				sample += "/" + szStr
			}
			if prot := strings.TrimSpace(e.Extra["protect"]); prot != "" {
				sample += " (" + prot + ")"
			}
			if anomaly == "private_rwx" {
				g.rwxCount++
				if len(g.rwxSamples) < 6 {
					g.rwxSamples[truncate(cmdsem.Redact(sample), 80)] = true
				}
			} else {
				g.unbackedExecCount++
				if len(g.unbackedExecSamples) < 6 {
					g.unbackedExecSamples[truncate(cmdsem.Redact(sample), 80)] = true
				}
			}
			g.events = append(g.events, e)

		case eventMinidumpModule:
			modDesc, ok := classifySuspiciousMinidumpModule(e)
			if !ok {
				continue
			}
			g := ensureGroup(e)
			if len(g.suspModules) < 8 {
				g.suspModules[modDesc] = true
			}
			g.events = append(g.events, e)
		}
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.collectionID != b.collectionID {
			return a.collectionID < b.collectionID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.sourceKey < b.sourceKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave3Events(g.events)
		first := g.events[0]

		srcDisp := truncate(cmdsem.Redact(orDash(wave3SourceFileDisplay(first))), 180)
		var parts []string
		if g.rwxCount > 0 {
			samples := sortedMapKeys(g.rwxSamples)
			parts = append(parts, fmt.Sprintf("%d private RWX memory region(s) [%s]", g.rwxCount, strings.Join(samples, ", ")))
		}
		if g.unbackedExecCount > 0 {
			samples := sortedMapKeys(g.unbackedExecSamples)
			parts = append(parts, fmt.Sprintf("%d unbacked private executable (RX) memory region(s) [%s]", g.unbackedExecCount, strings.Join(samples, ", ")))
		}
		if len(g.suspModules) > 0 {
			mods := sortedMapKeys(g.suspModules)
			parts = append(parts, fmt.Sprintf("%d suspicious loaded module(s) [%s]", len(mods), strings.Join(mods, "; ")))
		}

		title := "Minidump anomalous executable memory or suspicious loaded module"
		if g.rwxCount > 0 && g.unbackedExecCount == 0 && len(g.suspModules) == 0 {
			title = fmt.Sprintf("Minidump private RWX memory region(s) detected (%d)", g.rwxCount)
		} else if g.unbackedExecCount > 0 && g.rwxCount == 0 && len(g.suspModules) == 0 {
			title = fmt.Sprintf("Minidump unbacked private executable memory region(s) detected (%d)", g.unbackedExecCount)
		} else if g.rwxCount == 0 && g.unbackedExecCount == 0 && len(g.suspModules) > 0 {
			title = fmt.Sprintf("Minidump suspicious loaded module(s) detected (%d)", len(g.suspModules))
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if g.rwxCount > 0 || len(g.suspModules) > 0 {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		desc := fmt.Sprintf(
			"Process minidump %q on host %s (timestamp %s) contained %s. "+
				"Private PAGE_EXECUTE_READWRITE or unbacked MEM_PRIVATE PAGE_EXECUTE_READ memory regions (typical of reflective loaders transitioning RW -> RX) and modules loaded from staging/temp paths or known offensive DLLs/drivers indicate in-memory code injection or DLL hijacking (T1055, T1055.001).",
			srcDisp, orDash(first.Host), fmtTime(first.Timestamp), strings.Join(parts, " and "))

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			sev, conf, desc,
			[]string{"T1055", "T1055.001"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 3: Rogue / Interception Root CA Certificate in Memory ----------

type memoryRogueRootCertificate struct{}

func (memoryRogueRootCertificate) ID() string { return "memory-rogue-root-certificate" }

func (memoryRogueRootCertificate) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryCertificate}}
}

var trustedPublicRootCAs = []string{
	"microsoft",
	"digicert",
	"globalsign",
	"verisign",
	"thawte",
	"geotrust",
	"sectigo",
	"comodo",
	"entrust",
	"godaddy",
	"baltimore",
	"identrust",
	"isrg",
	"let's encrypt",
	"amazon",
	"google trust",
	"apple",
	"symantec",
	"quovadis",
	"starfield",
	"usertrust",
	"certum",
	"actalis",
	"buypass",
	"swisssign",
	"t-telesec",
	"affirmtrust",
	"gts root",
	"aaa certificate",
	"addtrust",
}

var suspiciousRootCertPatterns = []string{
	"burp",
	"portswigger",
	"fiddler",
	"mitmproxy",
	"charles",
	"zaproxy",
	"owasp zap",
	"localhost",
	"test",
	"rootca",
	"internal",
	"proxy",
	"intercept",
	"mitm",
	"self-signed",
	"selfsigned",
}

func isTrustedRootCertificateStore(store, keyPath string) bool {
	sLow := strings.ToLower(strings.TrimSpace(store))
	kLow := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(keyPath), "/", `\`))

	// Never treat explicitly untrusted/disallowed certificate stores as trusted roots.
	if strings.Contains(sLow, "disallowed") || strings.Contains(kLow, `\disallowed`) {
		return false
	}

	if sLow != "" {
		if strings.Contains(sLow, "root") || strings.Contains(sLow, "authroot") || strings.Contains(sLow, "trustedpublisher") {
			return true
		}
	}
	if kLow != "" {
		for _, tok := range []string{`\root\`, `\authroot\`, `\trustedpublisher\`, `\trustedroot\`} {
			if strings.Contains(kLow, tok) {
				return true
			}
		}
		for _, suffix := range []string{`\root`, `\authroot`, `\trustedpublisher`, `\trustedroot`} {
			if strings.HasSuffix(kLow, suffix) {
				return true
			}
		}
	}
	return false
}

func matchesTrustedPublicRootCA(issuer, subject, certName string) bool {
	for _, field := range []string{issuer, subject, certName} {
		low := strings.ToLower(strings.TrimSpace(field))
		if low == "" {
			continue
		}
		for _, ca := range trustedPublicRootCAs {
			if strings.Contains(low, ca) {
				return true
			}
		}
	}
	return false
}

func matchRogueCertPattern(subject, issuer, certName string) string {
	for _, field := range []string{subject, certName, issuer} {
		low := strings.ToLower(strings.TrimSpace(field))
		if low == "" {
			continue
		}
		for _, pat := range suspiciousRootCertPatterns {
			if strings.Contains(low, pat) {
				return pat
			}
		}
	}
	return ""
}

func (r memoryRogueRootCertificate) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID  string
		host    string
		certKey string
	}
	type group struct {
		store      string
		subject    string
		issuer     string
		certName   string
		thumbprint string
		keyPath    string
		selfSigned bool
		reasons    map[string]bool
		events     []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryCertificate {
			continue
		}
		store := strings.TrimSpace(e.Extra["store"])
		keyPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["key_path"], e.RegistryPath))
		if !isTrustedRootCertificateStore(store, keyPath) {
			continue
		}

		subject := strings.TrimSpace(e.Extra["subject"])
		issuer := strings.TrimSpace(e.Extra["issuer"])
		certName := strings.TrimSpace(e.Extra["certificate_name"])
		thumbprint := strings.TrimSpace(e.Extra["thumbprint"])
		selfSigned := isWave3True(e.Extra["self_signed"])

		// Enterprise anti-FP: skip well-known built-in OS and public Root CAs.
		if matchesTrustedPublicRootCA(issuer, subject, certName) {
			continue
		}

		pat := matchRogueCertPattern(subject, issuer, certName)
		hasIdentity := subject != "" || certName != "" || issuer != ""
		if !selfSigned && pat == "" && !hasIdentity {
			continue
		}

		var reasons []string
		if pat != "" {
			reasons = append(reasons, fmt.Sprintf("matches interception/proxy/custom pattern %q", pat))
		}
		if selfSigned {
			reasons = append(reasons, "self-signed certificate in trusted Root store")
		}
		if len(reasons) == 0 {
			reasons = append(reasons, "unrecognized custom Root CA outside built-in OS/public CA allowlist")
		}

		certKey := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(thumbprint, subject, certName, keyPath, e.ID)))
		k := key{
			caseID:  e.CaseID,
			host:    wave3HostKey(e),
			certKey: certKey,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				store:      firstNonEmptyStr(store, "Root"),
				subject:    subject,
				issuer:     issuer,
				certName:   certName,
				thumbprint: thumbprint,
				keyPath:    keyPath,
				reasons:    map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if selfSigned {
			g.selfSigned = true
		}
		for _, rs := range reasons {
			g.reasons[rs] = true
		}
		g.events = append(g.events, e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.certKey < b.certKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave3Events(g.events)
		first := g.events[0]

		certDisp := truncate(cmdsem.Redact(firstNonEmptyStr(g.subject, g.certName, g.issuer, g.thumbprint, "unknown-cert")), 120)
		reasons := sortedMapKeys(g.reasons)

		title := fmt.Sprintf("Untrusted or rogue Root CA certificate in memory (%s)", truncate(certDisp, 80))
		desc := fmt.Sprintf(
			"Memory registry certificate store %q on host %s at %s contained a non-standard trusted Root CA certificate %q (issuer: %q, thumbprint: %s, self_signed: %t): %s.",
			truncate(cmdsem.Redact(g.store), 60), orDash(first.Host), fmtTime(first.Timestamp),
			certDisp, truncate(cmdsem.Redact(orDash(g.issuer)), 120),
			truncate(orDash(g.thumbprint), 64), g.selfSigned, strings.Join(reasons, "; "))
		if g.keyPath != "" {
			desc += fmt.Sprintf(" Registry key: %q.", truncate(cmdsem.Redact(g.keyPath), 180))
		}
		desc += " Installing rogue or interception Root CA certificates enables TLS adversary-in-the-middle decryption and unauthorized code-signing trust (T1553.004)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1553.004"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 4: Deleted MFT Executable or Suspicious ADS in Memory ----------

type memoryDeletedMFTExecutable struct{}

func (memoryDeletedMFTExecutable) ID() string { return "memory-deleted-mft-executable" }

func (memoryDeletedMFTExecutable) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryMFTEntry}}
}

var highRiskMFTExtensions = map[string]bool{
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
}

var benignMFTNoisePathFragments = []string{
	"/windows/softwaredistribution/",
	"/winsxs/",
	"/windows/prefetch/",
	"/windows/servicing/",
	"/windows/installer/",
	"chrome/user data/",
	"edge/user data/",
	"mozilla/firefox/profiles/",
	"/cache2/entries/",
	"/code cache/",
}

var benignNTFSADSNames = map[string]bool{
	"zone.identifier":    true,
	"smartscreen":        true,
	"oecustomproperty":   true,
	"encryptable":        true,
	"afp_afpinfo":        true,
	"afp_resource":       true,
	"$data":              true,
	"wofcompresseddata":  true,
	"summaryinformation": true,
}

func isDeletedMFTEvent(e model.Event) bool {
	if strings.EqualFold(strings.TrimSpace(e.Extra["in_use"]), "false") {
		return true
	}
	rt := strings.ToLower(strings.TrimSpace(e.Extra["record_type"]))
	return strings.Contains(rt, "deleted") || strings.Contains(rt, "unallocated")
}

func isBenignMFTNoisePath(fileName string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fileName), `\`, "/"))
	for _, frag := range benignMFTNoisePathFragments {
		if strings.Contains(norm, frag) {
			return true
		}
	}
	return false
}

func mftFileExtension(fileName string) string {
	s := strings.TrimSpace(fileName)
	if s == "" {
		return ""
	}
	norm := strings.ReplaceAll(s, `\`, "/")
	base := path.Base(norm)
	// Strip any trailing :stream suffix before taking the file extension.
	if idx := strings.IndexByte(base, ':'); idx > 0 {
		base = base[:idx]
	}
	return strings.ToLower(path.Ext(base))
}

func isBenignNTFSADS(adsName string) bool {
	s := strings.ToLower(strings.TrimSpace(adsName))
	s = strings.TrimPrefix(s, ":")
	if s == "" {
		return true
	}
	return benignNTFSADSNames[s]
}

func (r memoryDeletedMFTExecutable) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID  string
		host    string
		pattern string // "deleted_executable" | "suspicious_ads"
	}
	type group struct {
		samples map[string]bool
		records map[string]bool
		events  []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	addHit := func(e model.Event, pattern, sample string) {
		k := key{
			caseID:  e.CaseID,
			host:    wave3HostKey(e),
			pattern: pattern,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				samples: map[string]bool{},
				records: map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if sample != "" && len(g.samples) < 8 {
			g.samples[sample] = true
		}
		if rec := strings.TrimSpace(e.Extra["record_number"]); rec != "" && len(g.records) < 8 {
			g.records[rec] = true
		}
		g.events = append(g.events, e)
	}

	for _, e := range events {
		if e.EventType != eventMemoryMFTEntry {
			continue
		}
		fileName := strings.TrimSpace(firstNonEmptyStr(e.Extra["file_name"], e.FilePath))

		// Pattern A: Deleted executable, script, memory dump, or archive.
		if isDeletedMFTEvent(e) && fileName != "" && !isBenignMFTNoisePath(fileName) {
			ext := mftFileExtension(fileName)
			if highRiskMFTExtensions[ext] {
				addHit(e, "deleted_executable", truncate(cmdsem.Redact(fileName), 120))
			}
		}

		// Pattern B: Non-benign NTFS Alternate Data Stream (ADS).
		adsName := strings.TrimSpace(e.Extra["ads_name"])
		if isWave3True(e.Extra["is_ads"]) && adsName != "" && !isBenignNTFSADS(adsName) {
			sample := truncate(cmdsem.Redact(firstNonEmptyStr(fileName, "<unnamed>")), 100) + ":" + truncate(cmdsem.Redact(strings.TrimPrefix(adsName, ":")), 60)
			addHit(e, "suspicious_ads", sample)
		}
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.pattern < b.pattern
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave3Events(g.events)
		first := g.events[0]
		samples := sortedMapKeys(g.samples)
		records := sortedMapKeys(g.records)

		var title, desc string
		var techniques []string

		if k.pattern == "deleted_executable" {
			title = fmt.Sprintf("Memory-resident MFT deleted executable/script/archive (%d entry/entries)", len(g.events))
			desc = fmt.Sprintf(
				"Memory-carved NTFS $MFT entries on host %s at %s recorded %d deleted/unallocated high-risk file(s): %s.",
				orDash(first.Host), fmtTime(first.Timestamp), len(g.events), strings.Join(samples, ", "))
			if len(records) > 0 {
				desc += fmt.Sprintf(" MFT record(s): %s.", strings.Join(records, ", "))
			}
			desc += " Deleted binaries, scripts, credential dumps, or staging archives recovered from RAM-cached MFT records indicate post-execution cleanup or anti-forensic indicator removal (T1070.004)."
			techniques = []string{"T1070.004"}
		} else {
			title = fmt.Sprintf("Memory-resident MFT suspicious Alternate Data Stream (%d entry/entries)", len(g.events))
			desc = fmt.Sprintf(
				"Memory-carved NTFS $MFT entries on host %s at %s recorded %d non-standard Alternate Data Stream(s): %s.",
				orDash(first.Host), fmtTime(first.Timestamp), len(g.events), strings.Join(samples, ", "))
			if len(records) > 0 {
				desc += fmt.Sprintf(" MFT record(s): %s.", strings.Join(records, ", "))
			}
			desc += " Non-standard NTFS Alternate Data Streams (excluding routine Zone.Identifier/SmartScreen/WOF metadata) are used to conceal payloads or staged data (T1564.004)."
			techniques = []string{"T1564.004"}
		}

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			techniques, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 5: Suspicious Pagefile / Swapfile / Hibernation Artifact ----------

type memoryPagefileSuspiciousArtifact struct{}

func (memoryPagefileSuspiciousArtifact) ID() string { return "memory-pagefile-suspicious-artifact" }

func (memoryPagefileSuspiciousArtifact) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventPagefileIndicator}}
}

func defaultPagefileClaimScope(sourceKind string) string {
	switch strings.ToLower(strings.TrimSpace(sourceKind)) {
	case "windows_hiberfil":
		return "hibernation_file_presence"
	case "macos_sleepimage", "macos_swapfile":
		return "macos_vm_swap_presence"
	default:
		return "swapped_memory_page_presence"
	}
}

func classifyPagefileIndicatorKind(kind string) (severity, confidence string, techniques []string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "yara_match":
		return model.SeverityHigh, model.ConfidenceHigh, []string{"T1059", "T1552"}, true
	case "cloud_imds":
		return model.SeverityHigh, model.ConfidenceHigh, []string{"T1552"}, true
	case "command_fragment":
		return model.SeverityMedium, model.ConfidenceMedium, []string{"T1059"}, true
	case "encrypted_dmg_header":
		return model.SeverityMedium, model.ConfidenceMedium, []string{"T1552"}, true
	default:
		// Skip generic "url" and "pe_header" indicators alone to prevent false-positive floods.
		return "", "", nil, false
	}
}

var (
	reWave3SlashPassword = regexp.MustCompile(`(?i)((?:^|\s)/pass(?:word)?\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)`)
	reWave3HashPair      = regexp.MustCompile(`(?i)\b[0-9a-f]{32}:[0-9a-f]{32}\b`)
)

func redactWave3Snippet(raw string) string {
	s := redactCloudSnippet(raw)
	s = reWave3SlashPassword.ReplaceAllString(s, `${1}<redacted>`)
	s = reWave3HashPair.ReplaceAllString(s, `<redacted-hash-pair>`)
	return s
}

func (r memoryPagefileSuspiciousArtifact) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID        string
		host          string
		sourceFileID  string
		indicatorKind string
		targetKey     string
	}
	type group struct {
		sourceKind string
		claimScope string
		ruleName   string
		indicator  string
		snippet    string
		offsets    map[string]bool
		severity   string
		confidence string
		techniques []string
		events     []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventPagefileIndicator {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(e.Extra["indicator_kind"]))
		sev, conf, techs, ok := classifyPagefileIndicatorKind(kind)
		if !ok {
			continue
		}

		sourceKind := firstNonEmptyStr(e.Extra["source_kind"], "windows_pagefile")
		claimScope := firstNonEmptyStr(e.Extra["claim_scope"], defaultPagefileClaimScope(sourceKind))
		ruleName := strings.TrimSpace(e.Extra["rule_name"])
		indicator := strings.TrimSpace(e.Extra["indicator"])
		snippet := strings.TrimSpace(e.Extra["snippet"])
		targetKey := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(ruleName, indicator, e.ID)))

		k := key{
			caseID:        e.CaseID,
			host:          wave3HostKey(e),
			sourceFileID:  firstNonEmptyStr(e.SourceFileID, wave3SourceFileKey(e)),
			indicatorKind: kind,
			targetKey:     targetKey,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				sourceKind: sourceKind,
				claimScope: claimScope,
				ruleName:   ruleName,
				indicator:  truncate(redactWave3Snippet(indicator), 160),
				snippet:    truncate(redactWave3Snippet(snippet), 220),
				offsets:    map[string]bool{},
				severity:   sev,
				confidence: conf,
				techniques: techs,
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if off := strings.TrimSpace(e.Extra["byte_offset"]); off != "" && len(g.offsets) < 6 {
			g.offsets[off] = true
		}
		g.events = append(g.events, e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.sourceFileID != b.sourceFileID {
			return a.sourceFileID < b.sourceFileID
		}
		if a.indicatorKind != b.indicatorKind {
			return a.indicatorKind < b.indicatorKind
		}
		return a.targetKey < b.targetKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave3Events(g.events)
		first := g.events[0]

		label := firstNonEmptyStr(g.ruleName, g.indicator, k.indicatorKind)
		title := fmt.Sprintf("Pagefile/swap %s artifact (%s)", k.indicatorKind, truncate(label, 70))

		desc := fmt.Sprintf(
			"Swapped/hibernated memory artifact (%s; claim_scope=%s) on host %s at %s yielded %d %s hit(s)",
			truncate(g.sourceKind, 40), truncate(g.claimScope, 48), orDash(first.Host), fmtTime(first.Timestamp),
			len(g.events), k.indicatorKind)
		if g.ruleName != "" {
			desc += fmt.Sprintf(" for rule %q", truncate(cmdsem.Redact(g.ruleName), 100))
		}
		if g.indicator != "" {
			desc += fmt.Sprintf(" (indicator: %q)", g.indicator)
		}
		desc += "."
		if g.snippet != "" {
			desc += fmt.Sprintf(" Redacted snippet: %q.", g.snippet)
		}
		if len(g.offsets) > 0 {
			desc += fmt.Sprintf(" Byte offset(s): %s.", strings.Join(sortedMapKeys(g.offsets), ", "))
		}
		desc += " Evidence scope is strictly presence in paged-out or hibernated memory bytes rather than confirmed active execution at collection time."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			g.severity, g.confidence, desc,
			g.techniques, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 6: Redacted Memory Credential Posture Anomaly ----------

type memoryCredPostureAnomaly struct{}

func (memoryCredPostureAnomaly) ID() string { return "memory-cred-posture-anomaly" }

func (memoryCredPostureAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryCredPosture}}
}

var reRawHashLikeToken = regexp.MustCompile(`(?i)^[0-9a-f]{32}(?::[0-9a-f]{32})?$`)

func looksLikeRawHashToken(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	return reRawHashLikeToken.MatchString(t)
}

// parseWave3CountOrAccounts accepts either a non-negative integer string (e.g.
// "2") or a comma/semicolon-separated list of account names (e.g. "svc$,bak$"),
// filtering out any token that resembles raw hash material.
func parseWave3CountOrAccounts(raw string) (int, []string) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" || strings.EqualFold(s, "none") || strings.EqualFold(s, "false") {
		return 0, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 {
			return 0, nil
		}
		return n, nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' })
	var names []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || looksLikeRawHashToken(p) {
			continue
		}
		names = append(names, truncate(cmdsem.Redact(p), 64))
	}
	return len(names), names
}

func (r memoryCredPostureAnomaly) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID      string
		host        string
		auditSource string
	}
	type group struct {
		accountCount      int
		activeNTCount     int
		lmCount           int
		dupGroups         int
		dupAccountCount   int
		dupAccountNames   map[string]bool
		hiddenDollarCount int
		hiddenDollarNames map[string]bool
		events            []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryCredPosture {
			continue
		}
		dupGroups := parseWave3NonNegInt(e.Extra["duplicate_nt_hash_groups"])
		lmCount := parseWave3NonNegInt(e.Extra["lm_hash_count"])
		hiddenCount, hiddenNames := parseWave3CountOrAccounts(e.Extra["hidden_dollar_accounts"])
		if dupGroups <= 0 && lmCount <= 0 && hiddenCount <= 0 {
			continue
		}

		acctCount := parseWave3NonNegInt(e.Extra["account_count"])
		activeNTCount := parseWave3NonNegInt(e.Extra["active_nt_hash_count"])
		dupAcctCnt, dupAcctNames := parseWave3CountOrAccounts(e.Extra["duplicate_nt_hash_accounts"])

		auditSource := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["audit_source"], "hashdump")))
		k := key{
			caseID:      e.CaseID,
			host:        wave3HostKey(e),
			auditSource: auditSource,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				dupAccountNames:   map[string]bool{},
				hiddenDollarNames: map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if acctCount > g.accountCount {
			g.accountCount = acctCount
		}
		if activeNTCount > g.activeNTCount {
			g.activeNTCount = activeNTCount
		}
		if lmCount > g.lmCount {
			g.lmCount = lmCount
		}
		if dupGroups > g.dupGroups {
			g.dupGroups = dupGroups
		}
		if dupAcctCnt > g.dupAccountCount {
			g.dupAccountCount = dupAcctCnt
		}
		for _, n := range dupAcctNames {
			if len(g.dupAccountNames) < 10 {
				g.dupAccountNames[n] = true
			}
		}
		if hiddenCount > g.hiddenDollarCount {
			g.hiddenDollarCount = hiddenCount
		}
		for _, n := range hiddenNames {
			if len(g.hiddenDollarNames) < 10 {
				g.hiddenDollarNames[n] = true
			}
		}
		g.events = append(g.events, e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.auditSource < b.auditSource
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave3Events(g.events)
		first := g.events[0]

		sev := model.SeverityMedium
		var anomalies []string
		if g.dupGroups > 0 {
			sev = model.SeverityHigh
			msg := fmt.Sprintf("%d duplicate NTLM hash group(s)", g.dupGroups)
			if len(g.dupAccountNames) > 0 {
				msg += fmt.Sprintf(" (accounts: %s)", strings.Join(sortedMapKeys(g.dupAccountNames), ", "))
			} else if g.dupAccountCount > 0 {
				msg += fmt.Sprintf(" across %d account(s)", g.dupAccountCount)
			}
			anomalies = append(anomalies, msg)
		}
		if g.hiddenDollarCount > 0 {
			sev = model.SeverityHigh
			msg := fmt.Sprintf("%d hidden local account(s) ending in '$'", g.hiddenDollarCount)
			if len(g.hiddenDollarNames) > 0 {
				msg += fmt.Sprintf(" (%s)", strings.Join(sortedMapKeys(g.hiddenDollarNames), ", "))
			}
			anomalies = append(anomalies, msg)
		}
		if g.lmCount > 0 {
			anomalies = append(anomalies, fmt.Sprintf("%d legacy weak LM hash(es) stored", g.lmCount))
		}

		title := fmt.Sprintf("Memory credential posture anomaly (%s)", k.auditSource)
		if g.dupGroups > 0 {
			title = fmt.Sprintf("Duplicate NTLM password hash reuse across local accounts (%s)", k.auditSource)
		} else if g.hiddenDollarCount > 0 {
			title = fmt.Sprintf("Hidden local '$' account(s) in memory credential audit (%s)", k.auditSource)
		} else if g.lmCount > 0 {
			title = fmt.Sprintf("Legacy weak LM password hash(es) present in memory credential audit (%s)", k.auditSource)
		}

		desc := fmt.Sprintf(
			"Redacted memory credential posture audit (%s) on host %s at %s (accounts audited: %d, active NT hashes: %d) identified: %s. "+
				"All credential hashes were redacted at parse time and are never emitted in findings. "+
				"Shared NTLM hashes across accounts, hidden '$' local accounts, and legacy LM hashes indicate lateral movement exposure, cloned backdoor accounts, or weak credential hygiene (T1003, T1078).",
			k.auditSource, orDash(first.Host), fmtTime(first.Timestamp),
			g.accountCount, g.activeNTCount, strings.Join(anomalies, "; "))

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1003", "T1078"}, capEvents(g.events)))
	}
	return out
}
