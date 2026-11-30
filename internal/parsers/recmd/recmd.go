// Package recmd parses the batch CSV output of RECmd (Eric Zimmerman's
// Registry Explorer command-line tool), run by KAPE's !EZParser module
// against collected registry hives. As with evtxcsv and pecmd, Tracefall
// consumes RECmd's CSV rather than parsing raw registry hive binary format --
// see evtxcsv's package doc for the rationale.
package recmd

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/regpersist"
	"tracefall/internal/procclass"
)

const parserName = "recmd@1"

const (
	batchEvents            = 256
	batchByteLimit         = 1 << 20 // 1 MiB
	maxEmittedEvents       = 25_000
	maxScannedRows         = 1_000_000
	maxFallbackNonASEPRows = 500
	maxFieldLen            = 4096
)

type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactRegistryRunKey }

// Detect matches RECmd's batch-mode output naming convention, e.g.
// "20240115143022_RECmd_Batch_RunKeys_Output.csv".
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	return strings.Contains(base, "recmd") && strings.HasSuffix(base, ".csv")
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	return out, nil
}

// ParseStream streams an RECmd batch CSV in bounded batches with constant
// memory. Large KAPE ASEP/Kroll batch exports can contain 100,000+ COM, CLSID,
// Classes, Uninstall, MUI, TypeLib, and Policy inventory rows; only genuine
// persistence/ASEP keys are emitted from bulk batches so analysis stays fast
// and high-signal.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r := csv.NewReader(bufio.NewReaderSize(f, 256*1024))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.ReuseRecord = true

	headerRec, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("recmd: reading header: %w", err)
	}
	// Copy header since ReuseRecord reuses the backing slice on next Read.
	header := make([]string, len(headerRec))
	copy(header, headerRec)
	col := indexColumns(header)

	bulkASEPMode := isBulkASEPExport(absPath, pc.EvidencePath, col)

	cov := &model.ParseCoverage{}
	var batch parsers.ParseResult
	batchBytes := 0
	emittedTotal := 0
	filteredNoise := 0
	fallbackUsed := 0
	capped := false

	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := emit(batch); err != nil {
			return err
		}
		batch = parsers.ParseResult{}
		batchBytes = 0
		return nil
	}

	rowNum := 1
	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return cov, fmt.Errorf("recmd: row %d: %w", rowNum, err)
		}
		rowNum++
		cov.RecordsRead++

		if cov.RecordsRead > maxScannedRows {
			capped = true
			cov.LimitReached = true
			break
		}

		keyPath := get(rec, col, "KeyPath")
		if keyPath == "" {
			cov.Unmapped++
			continue
		}
		valueName := get(rec, col, "ValueName")

		eventType, persistType, genuine := classifyASEPRow(keyPath, valueName)
		if !genuine {
			lowerKey := normalizeRegistryKeyPath(keyPath)
			if bulkASEPMode || isNoisyInventoryKey(lowerKey) || fallbackUsed >= maxFallbackNonASEPRows {
				filteredNoise++
				cov.Unmapped++
				continue
			}
			fallbackUsed++
			eventType = model.EventRegistryRunKey
		}

		lastWrite := get(rec, col, "LastWriteTimestamp")
		ts, ok := normalize.Timestamp(lastWrite)
		if !ok {
			cov.Unmapped++
			continue
		}

		valueData := get(rec, col, "ValueData")

		if emittedTotal >= maxEmittedEvents {
			capped = true
			cov.LimitReached = true
			cov.Unmapped++
			continue
		}

		hivePath := get(rec, col, "HivePath")
		fullPath := keyPath
		if valueName != "" {
			fullPath = keyPath + `\` + valueName
		}

		clippedData := clipString(valueData, maxFieldLen)
		extra := map[string]string{
			"hive_path":  hivePath,
			"value_name": valueName,
			"value_data": clippedData,
		}
		if persistType != "" {
			extra["registry_persistence_type"] = persistType
		}
		if bulkASEPMode && !isRECmdPersistenceLead(persistType, keyPath, valueName, valueData) {
			extra["persistence_lead"] = "false"
		}

		ev := model.Event{
			Timestamp: ts,
			// hivePath is typically "...\Users\<name>\NTUSER.DAT" for
			// HKCU hives -- the owning user, when available, isn't
			// carried anywhere else in RECmd's output.
			User:            userFromHivePath(hivePath),
			EventType:       eventType,
			RegistryPath:    fullPath,
			FilePath:        clippedData,
			ProcessName:     normalize.ExecutableFromCommandLine(valueData),
			ArtifactType:    model.ArtifactRegistryRunKey,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: "row:" + strconv.Itoa(rowNum-1),
			Extra:           extra,
		}

		rawJSON, _ := json.Marshal(rec)
		rawStr := string(rawJSON)
		if len(rawStr) > 16<<10 {
			rawStr = rawStr[:16<<10] + "..."
		}
		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             rawStr,
		})
		emittedTotal++
		cov.Mapped++
		batchBytes += len(rawStr) + len(fullPath) + len(clippedData) + 256

		if len(batch.Events) >= batchEvents || batchBytes >= batchByteLimit {
			if err := flush(); err != nil {
				return cov, err
			}
		}
	}

	if err := flush(); err != nil {
		return cov, err
	}
	if filteredNoise > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("filtered %d non-ASEP registry inventory row(s) (COM/CLSID/Classes/Uninstall/Installer/MUI/TypeLib/Policy)", filteredNoise))
	}
	if capped {
		cov.Notes = append(cov.Notes, fmt.Sprintf("reached bounded RECmd scan/event ceiling (%d emitted)", emittedTotal))
	}
	return cov, nil
}

// isBulkASEPExport reports whether the RECmd CSV comes from a broad KAPE batch
// (such as RegistryASEPs or Kroll_Batch) that sweeps thousands of non-ASEP
// inventory keys alongside genuine persistence locations.
func isBulkASEPExport(absPath, evidencePath string, col map[string]int) bool {
	for _, p := range []string{absPath, evidencePath} {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(p, `\`, "/")))
		if strings.Contains(base, "asep") || strings.Contains(base, "kroll") || strings.Contains(base, "basiccollection") {
			return true
		}
	}
	// Full KAPE RECmd batch CSVs include Category and Description metadata
	// columns populated from .reb batch rules.
	_, hasCategory := col["Category"]
	_, hasDescription := col["Description"]
	return hasCategory && hasDescription
}

func normalizeRegistryKeyPath(keyPath string) string {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(keyPath, "/", `\`)))
	if !strings.HasPrefix(s, `\`) {
		s = `\` + s
	}
	return strings.TrimRight(s, `\`)
}

// classifyASEPRow matches genuine Windows registry persistence / ASEP keys.
// Returns (eventType, persistenceSubtype, isGenuineASEP).
func classifyASEPRow(keyPath, valueName string) (string, string, bool) {
	if kind := regpersist.Classify(keyPath, valueName); kind != regpersist.KindNone {
		if kind == regpersist.KindRunKey {
			return model.EventRegistryRunKey, "", true
		}
		return model.EventRegistryPersistence, string(kind), true
	}

	lower := normalizeRegistryKeyPath(keyPath)
	valLower := strings.ToLower(strings.TrimSpace(valueName))

	// Run / RunOnce / RunServices / Policies\Explorer\Run keys (including
	// WOW6432Node and variant prefixes without \Microsoft\Windows\).
	if hasPathSegmentSuffixOrPrefix(lower, `\run`) ||
		hasPathSegmentSuffixOrPrefix(lower, `\runonce`) ||
		hasPathSegmentSuffixOrPrefix(lower, `\runonceex`) ||
		hasPathSegmentSuffixOrPrefix(lower, `\runservices`) ||
		hasPathSegmentSuffixOrPrefix(lower, `\runservicesonce`) ||
		strings.Contains(lower, `\policies\explorer\run`) {
		if strings.Contains(lower, `\currentversion\run`) ||
			strings.Contains(lower, `\policies\explorer\run`) ||
			strings.HasSuffix(lower, `\runservices`) ||
			strings.HasSuffix(lower, `\runservicesonce`) {
			return model.EventRegistryRunKey, "", true
		}
	}

	// Winlogon (including Notify subkeys and alternate hive path prefixes,
	// excluding stock Group Policy Client Extensions under Winlogon\GPExtensions).
	if strings.Contains(lower, `\winlogon`) && !strings.Contains(lower, `\winlogon\gpextensions`) {
		switch valLower {
		case "shell", "userinit", "taskman", "appsetup", "vmapplet", "uihost", "ginadll", "dllname", "system", "mpnotify":
			return model.EventRegistryPersistence, string(regpersist.KindWinlogon), true
		}
	}

	// Image File Execution Options / SilentProcessExit.
	if strings.Contains(lower, `\image file execution options\`) {
		if valLower == "debugger" || valLower == "globalflag" {
			return model.EventRegistryPersistence, string(regpersist.KindIFEO), true
		}
	}
	if strings.Contains(lower, `\silentprocessexit\`) && valLower == "monitorprocess" {
		return model.EventRegistryPersistence, string(regpersist.KindIFEO), true
	}

	// AppInit_DLLs.
	if valLower == "appinit_dlls" || valLower == "loadappinit_dlls" || strings.Contains(lower, `\appinit_dlls`) {
		return model.EventRegistryPersistence, string(regpersist.KindAppInitDLLs), true
	}

	// Active Setup (StubPath execution at user logon).
	if strings.Contains(lower, `\active setup\`) {
		if valLower == "stubpath" || valLower == "componentid" {
			return model.EventRegistryPersistence, "active_setup", true
		}
	}

	// Windows Services persistence values (ImagePath, ServiceDll, FailureCommand).
	if strings.Contains(lower, `\services\`) {
		switch valLower {
		case "imagepath", "servicedll", "failurecommand":
			return model.EventRegistryPersistence, string(regpersist.KindServiceImagePath), true
		}
	}

	// Shell file-association command hijacking (\Shell\Open\command, \Shell\RunAs\command).
	if strings.HasSuffix(lower, `\shell\open\command`) ||
		strings.HasSuffix(lower, `\shell\opennew\command`) ||
		strings.HasSuffix(lower, `\shell\runas\command`) {
		return model.EventRegistryPersistence, "shell_open_command", true
	}

	// Command Processor AutoRun.
	if strings.Contains(lower, `\command processor`) && valLower == "autorun" {
		return model.EventRegistryPersistence, "command_processor", true
	}

	// Session Manager & KnownDLLs.
	if strings.Contains(lower, `\session manager\knowndlls`) {
		return model.EventRegistryPersistence, "known_dlls", true
	}
	if strings.HasSuffix(lower, `\session manager`) {
		switch valLower {
		case "bootexecute", "setupexecute", "execute", "s0initialcommand", "pendingfilerenameoperations":
			return model.EventRegistryPersistence, "session_manager", true
		}
	}
	if strings.Contains(lower, `\session manager\appcertdlls`) {
		return model.EventRegistryPersistence, "appcert_dlls", true
	}

	// LSA authentication / security / notification packages & credential settings.
	if strings.HasSuffix(lower, `\control\lsa`) || strings.HasSuffix(lower, `\lsa`) {
		switch valLower {
		case "authentication packages", "notification packages", "security packages", "runasppl", "disablerestrictedadmin":
			return model.EventRegistryPersistence, "lsa", true
		}
	}

	// SecurityProviders (SSP DLL injection).
	if strings.Contains(lower, `\securityproviders`) {
		if valLower == "securityproviders" || valLower == "" || strings.HasSuffix(lower, `\securityproviders`) {
			return model.EventRegistryPersistence, "security_providers", true
		}
	}

	// Print Monitors (spooler persistence).
	if strings.Contains(lower, `\print\monitors\`) {
		if valLower == "driver" || valLower == "" {
			return model.EventRegistryPersistence, "print_monitor", true
		}
	}

	// Terminal Server / RDP configuration & startup programs.
	if strings.Contains(lower, `\terminal server`) {
		switch valLower {
		case "fdenytsconnections", "initialprogram", "startupprograms", "shadow", "portnumber", "fsingleSessionPerUser", "fsinglesessionperuser":
			return model.EventRegistryPersistence, "terminal_server", true
		}
	}

	// User Shell Folders / Shell Folders (Startup redirection).
	if strings.Contains(lower, `\currentversion\explorer\user shell folders`) ||
		strings.Contains(lower, `\currentversion\explorer\shell folders`) {
		if valLower == "startup" || valLower == "common startup" {
			return model.EventRegistryPersistence, "user_shell_folders", true
		}
	}

	// StartupApproved (tracks enabled/disabled startup entries).
	if strings.Contains(lower, `\startupapproved`) {
		return model.EventRegistryPersistence, "startup_approved", true
	}

	// UAC / LocalAccountTokenFilterPolicy / Policies\System persistence & bypasses.
	if strings.HasSuffix(lower, `\policies\system`) {
		switch valLower {
		case "enablelua", "consentpromptbehavioradmin", "localaccounttokenfilterpolicy", "filteradministratortoken", "shell":
			return model.EventRegistryPersistence, "uac_policy", true
		}
	}

	// Logon script persistence.
	if strings.HasSuffix(lower, `\environment`) && valLower == "userinitmprlogonscript" {
		return model.EventRegistryPersistence, "logon_script", true
	}

	// Netsh helper DLLs.
	if strings.HasSuffix(lower, `\microsoft\netsh`) {
		return model.EventRegistryPersistence, "netsh_helper", true
	}

	return "", "", false
}

// isRECmdPersistenceLead reports whether an ASEP row from a static bulk RECmd
// hive export should generate a persistence lead (vs remaining in the timeline
// as baseline configuration with persistence_lead="false"). Matches the binary
// hive parser's snapshot-lead contract so hundreds of stock Windows driver
// ImagePaths, KnownDLLs, Active Setup components, and default Startup folders
// do not flood triage while suspicious/non-stock values still alert.
func isRECmdPersistenceLead(persistType, keyPath, valueName, valueData string) bool {
	valLower := strings.ToLower(strings.TrimSpace(valueData))
	switch persistType {
	case string(regpersist.KindServiceImagePath):
		return procclass.HasSuspiciousPath(valueData) ||
			strings.Contains(valLower, "powershell") ||
			strings.Contains(valLower, "cmd.exe") ||
			strings.Contains(valLower, "mshta") ||
			strings.Contains(valLower, "rundll32") ||
			strings.Contains(valLower, "regsvr32") ||
			strings.Contains(valLower, "wscript") ||
			strings.Contains(valLower, "cscript")
	case string(regpersist.KindLSAPackage),
		string(regpersist.KindWDigest),
		string(regpersist.KindActiveSetup),
		string(regpersist.KindNetshHelper),
		string(regpersist.KindAppCertDLLs),
		string(regpersist.KindPrintMonitor):
		return !regpersist.IsBaselinePersistenceValue(regpersist.Kind(persistType), valueName, valueData)
	case "user_shell_folders":
		return !strings.HasSuffix(valLower, `\microsoft\windows\start menu\programs\startup`)
	case "known_dlls", "startup_approved", "terminal_server", "uac_policy":
		return procclass.HasSuspiciousPath(valueData)
	case "shell_open_command":
		return procclass.HasSuspiciousPath(valueData) ||
			strings.Contains(valLower, "powershell") ||
			strings.Contains(valLower, "mshta") ||
			strings.Contains(valLower, "wscript") ||
			strings.Contains(valLower, "cscript") ||
			strings.Contains(valLower, "cmd.exe")
	}
	return true
}

func hasPathSegmentSuffixOrPrefix(lower, seg string) bool {
	return strings.HasSuffix(lower, seg) || strings.Contains(lower, seg+`\`)
}

// isNoisyInventoryKey identifies large, non-persistence registry subtrees that
// commonly produce tens of thousands of rows in broad RECmd batch exports.
// Genuine persistence subkeys (such as \Shell\Open\command, \Policies\Explorer\Run,
// \Policies\System UAC keys, and \Active Setup) are matched before this runs.
func isNoisyInventoryKey(lower string) bool {
	for _, needle := range []string{
		`\classes\`,
		`\clsid\`,
		`\typelib\`,
		`\interface\`,
		`\appid\`,
		`\uninstall\`,
		`\installer\`,
		`\muicache`,
		`\mui\`,
		`\policies\`,
		`\fileexts\`,
		`\openwithprogids`,
		`\openwithlist`,
		`\shellex\`,
		`\shellextensions\`,
		`\mime\`,
		`\protocols\`,
		`\direct3d`,
		`\directdraw`,
		`\odbc\`,
		`\fonts`,
		`\time zones`,
		`\services\`,
	} {
		if strings.Contains(lower, needle) || strings.HasSuffix(lower, strings.TrimSuffix(needle, `\`)) {
			return true
		}
	}
	return false
}

func clipString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// userFromHivePath extracts the profile owner from a hive path like
// `C:\Users\jdoe\NTUSER.DAT`, returning "" for machine-wide hives
// (SOFTWARE, SYSTEM, etc.) that aren't under a user profile.
func userFromHivePath(hivePath string) string {
	parts := strings.Split(strings.ReplaceAll(hivePath, "/", `\`), `\`)
	for i, p := range parts {
		if strings.EqualFold(p, "Users") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func indexColumns(header []string) map[string]int {
	m := make(map[string]int, len(header))
	for i, h := range header {
		m[strings.TrimSpace(strings.TrimPrefix(h, "\xef\xbb\xbf"))] = i
	}
	return m
}

func get(rec []string, col map[string]int, name string) string {
	i, ok := col[name]
	if !ok || i >= len(rec) {
		return ""
	}
	return strings.TrimSpace(rec[i])
}
