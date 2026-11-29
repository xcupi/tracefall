package detect

import (
	"fmt"
	"strings"

	"tracefall/internal/model"
)

// isRegistrySnapshot reports whether a registry_persistence event describes a
// value read from a hive file (a configuration snapshot) rather than a
// recorded write. A hive carries no per-value write time: the only time it
// has is the key's last-write, which can be moved by any change to the key.
// An event log record (for example 4657) is a write event and is not a
// snapshot even when it carries a key time.
func isRegistrySnapshot(e model.Event) bool {
	if e.ArtifactType == model.ArtifactRegistryHive {
		return true
	}
	if e.ArtifactType == model.ArtifactWindowsEventLog || e.EventID != 0 {
		return false
	}
	return e.Extra["registry_hive"] != ""
}

// strongUserWritableMarkers are the path markers that keep a snapshot value
// a lead. ProgramData is deliberately not one of them here: it is where
// several platform components (Defender among them) install, so a ProgramData
// path alone cannot separate a stock value from a planted one. That is not a
// trust decision: the description still says the path proves no identity.
var strongUserWritableMarkers = []string{`\appdata\`, `\temp\`, `\users\public\`, `\downloads\`}

func strongUserWritablePath(p string) bool {
	p = strings.ToLower(p)
	for _, m := range strongUserWritableMarkers {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

func registrySnapshotFinding(ruleID string, e model.Event, mechanism string, techniques []string) model.Finding {
	mechanism = strings.ReplaceAll(mechanism, " modification", " configuration")
	severity, confidence := model.SeverityLow, model.ConfidenceLow
	why := ""
	if strongUserWritablePath(e.FilePath) {
		severity = model.SeverityMedium
		why = "The value points into a user-writable location, which is why it is kept as a lead. "
	}
	title := fmt.Sprintf("Registry configuration snapshot (%s): %s", mechanism, e.RegistryPath)
	desc := fmt.Sprintf("A registry hive snapshot on host %s contains candidate %s configuration: %s with value %q. %s"+
		"The key last-write timestamp (%s) is not a value-write event and does not prove when this value changed, who wrote it, execution, or intentional malicious persistence. "+
		"The path and binary name do not establish file identity or signature trust; compare with a baseline and the file's hash/signature.",
		e.Host, mechanism, e.RegistryPath, orDash(e.FilePath), why, fmtTime(e.Timestamp))
	return newFinding(e.CaseID, ruleID, title, severity, confidence, desc, techniques, []model.Event{e})
}
