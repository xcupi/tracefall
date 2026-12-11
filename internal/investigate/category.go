package investigate

import (
	"fmt"
	"strings"

	"tracefall/internal/model"
)

// facet is a coarse behavioral dimension a detection rule's finding
// belongs to -- used only for Investigation categorization and scoring,
// never for grouping (see group.go's doc comment: facets describe WHAT
// was found in a group already formed by real evidence links, they never
// become a reason to merge unrelated findings).
type facet int

const (
	facetExecution facet = 1 << iota
	facetScriptInterpreter
	facetPersistence
	facetService
	facetCredential
	facetNetwork
)

// ruleFacets maps every detection rule ID (internal/detect/rules.go's
// All()) to the facet(s) its finding represents. An unmapped rule ID
// contributes no facet and falls through categorize's default case --
// that's a gap to fix here when a new rule is added, not a crash.
var ruleFacets = map[string]facet{
	"office-spawns-powershell":                          facetExecution | facetScriptInterpreter,
	"powershell-encoded-command":                        facetExecution | facetScriptInterpreter,
	"new-registry-run-key":                              facetPersistence,
	"new-scheduled-task":                                facetPersistence,
	"suspicious-process-chain":                          facetExecution,
	"brute-force-then-success":                          facetCredential,
	"execution-persistence-temporal":                    facetExecution | facetPersistence,
	"office-spawns-script-interpreter":                  facetExecution | facetScriptInterpreter,
	"suspicious-parent-child-lineage":                   facetExecution,
	"service-persistence":                               facetPersistence | facetService,
	"registry-persistence-extended":                     facetPersistence,
	"explicit-credential-use":                           facetCredential,
	"privileged-logon-observed":                         facetCredential,
	"network-after-execution":                           facetExecution | facetNetwork,
	"remote-logon-observed":                             facetCredential,
	"sql-login-failure-burst":                           facetCredential,
	"grafana-login-failure-burst":                       facetCredential,
	"grafana-datasource-credential":                     facetCredential,
	"win-vss-shadow-deletion-or-gap":                    facetExecution,
	"win-bitlocker-ransomware-or-recovery-abuse":        facetExecution | facetCredential,
	"win-sqlite-wal-deleted-record-recovery":            facetExecution,
	"win-onedrive-personal-or-mass-exfil":               facetNetwork,
	"win-collab-suspicious-download-or-phishing":        facetNetwork | facetExecution,
	"win-collab-external-data-sharing":                  facetNetwork,
	"mem-pooltag-suspicious-socket-or-process":          facetExecution | facetNetwork,
	"linux-ebpf-rootkit-or-covert-hook":                 facetPersistence | facetExecution,
	"linux-netfilter-backdoor-or-firewall-tamper":       facetNetwork | facetPersistence,
	"linux-deleted-binary-or-memfd-lsof-execution":      facetExecution | facetNetwork,
	"linux-fish-or-ssh-tunnel-postexploit":              facetScriptInterpreter | facetNetwork,
	"net-pcap-socks-or-wireguard-pivot-tunnel":          facetNetwork,
	"net-pcap-transferred-executable-or-masquerade":     facetNetwork | facetExecution,
	"net-pcap-http2-suspicious-c2-or-exfil":             facetNetwork,
	"mobile-ios-shutdown-log-spyware-anomaly":           facetPersistence | facetExecution,
	"mobile-ios-hidden-process-data-exfil":              facetNetwork,
	"mobile-android-stalkerware-or-accessibility-abuse": facetPersistence | facetCredential,
	"mobile-adb-backup-or-unauthorized-debugging":       facetCredential,
	"mobile-smishing-or-spyware-delivery-link":          facetNetwork,
	"mobile-evidence-destruction-or-ephemeral-chat":     facetExecution,
	"mobile-android-sideloaded-apk-download":            facetNetwork | facetExecution,
	"network-http-command-injection":                    facetNetwork | facetExecution,
	"powershell-amsi-bypass":                            facetExecution | facetScriptInterpreter,
	"package-supply-chain-install-hook":                 facetExecution | facetScriptInterpreter,
	"email-phishing-link-or-mass-distribution":          facetNetwork | facetCredential,
	"scheduled-task-reverse-shell-or-evasion":           facetPersistence | facetExecution,
}

// facetsFor unions the facets of every rule ID present in ruleIDs. Rules not
// listed in the explicit legacy ruleFacets table are classified deterministically
// by inferRuleFacet so Cloud, Apple, Linux Deep, Memory, and Network rules never
// collapse indiscriminately into Suspicious Execution.
func facetsFor(ruleIDs []string) facet {
	var f facet
	for _, id := range ruleIDs {
		if explicit, ok := ruleFacets[id]; ok {
			f |= explicit
			continue
		}
		f |= inferRuleFacet(id)
	}
	return f
}

func inferRuleFacet(ruleID string) facet {
	low := strings.ToLower(strings.TrimSpace(ruleID))
	if low == "" {
		return 0
	}
	var f facet

	// Service-based persistence (systemd, launchd, Windows services, kext/sysext, daemonsets)
	if containsAny(low, "service-", "-service", "systemd", "launchd", "kext", "sysext", "daemonset") {
		f |= facetService
		if containsAny(low, "persist", "launchd", "systemd", "kext", "sysext", "install", "hijack") {
			f |= facetPersistence
		}
	}

	// Persistence (accounts, keys, IAM bindings, cron, registry, WMI, profiles, shell rc, dylib)
	if containsAny(low,
		"persist", "run-key", "runkey", "scheduled-task", "cron", "startup",
		"uid0", "backdoor", "hidden-local-user", "hidden-user", "sudoers",
		"udev", "ldpreload", "shell-profile", "authorized-key", "ssh-key", "sshkey",
		"accesskey", "access-key", "service-account-key", "cluster-admin",
		"privilege-escalation", "privileged-role", "delegation", "inbox-rule",
		"dylib-hijack", "dll-hijack", "com-hijack", "ifeo", "winlogon", "wmi-event",
		"bits-job", "shim", "gpo", "webshell", "udf-rce", "jailbreak", "profile",
		"privileged-or-hostpath", "suid",
	) {
		f |= facetPersistence
	}

	// Credential & identity access (brute force, Kerberos, NTDS, LSASS, Keychain, secrets, OAuth, TCC, root/impersonation)
	if containsAny(low,
		"cred", "credential", "password", "brute", "spray", "mfa-fatigue",
		"logon", "login", "auth-abuse", "kerberoast", "asrep", "dcsync", "ntds",
		"lsass", "sam-", "keychain", "secret", "keyvault", "oauth", "token-abuse",
		"shadow", "root-account", "impersonation", "anonymous", "tcc-",
		"guardduty", "ntlm", "pass-the-hash", "golden-ticket", "silver-ticket",
	) {
		f |= facetCredential
	}

	// Network, exfiltration, C2, delivery, firewall, remote access
	if containsAny(low,
		"network", "c2", "beacon", "dns-tunnel", "tunnel", "proxy", "port-scan",
		"http-payload", "web-attack", "exfil", "mass-share", "mass-access",
		"quarantine", "download", "ssh-vnc", "remote-access", "rdp", "smb",
		"lateral", "firewall", "alf-firewall", "cloudtrail-tampering",
		"logging-tampering", "audit-sink", "log-tampering", "snapshot-or-gpu",
		"encrypted-container", "encrypted-dmg", "softether", "rmm",
	) {
		f |= facetNetwork
	}

	// Script / interpreter execution
	if containsAny(low,
		"powershell", "ps-", "osascript", "bash", "zsh", "shell", "script",
		"mshta", "wscript", "cscript", "amsi", "tty-suspicious",
	) {
		f |= facetScriptInterpreter | facetExecution
	}

	// Execution / injection / exploit / defense evasion
	if containsAny(low,
		"exec", "runcommand", "ssm-", "pod-exec", "inject", "hollow", "malfind",
		"memfd", "elf-", "rootkit", "byovd", "ebpf", "defender", "lsa-protection",
		"gatekeeper", "xprotect", "ips-exploit", "tamper", "timestomp", "evasion",
	) {
		f |= facetExecution
	}

	if f == 0 {
		return facetExecution
	}
	return f
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func (f facet) has(x facet) bool { return f&x != 0 }

// categoryLabels are the fixed, small set of analyst-level groupings --
// deliberately not one per detection rule (15 rules, 7 categories). See
// categorize's doc comment for the deterministic decision tree.
var categoryLabels = map[string]string{
	model.InvestigationSuspiciousExecution: "Suspicious Execution",
	model.InvestigationPersistence:         "Persistence",
	model.InvestigationCredentialAttack:    "Credential/Authentication Attack",
	model.InvestigationSuspiciousNetwork:   "Suspicious Network Activity",
	model.InvestigationServicePersistence:  "Service-Based Persistence",
	model.InvestigationScriptBasedAttack:   "Script-Based Attack",
	model.InvestigationMultiStageAttack:    "Multi-Stage Attack",
}

// categorize assigns one of the fixed Investigation categories to a
// group's combined facets, via an explicit, ordered decision tree:
//
//  1. If the group's evidence spans 3 or more of {execution, persistence,
//     credential, network} -- e.g. Office -> PowerShell -> payload ->
//     persistence -> network -- it's a multi-stage attack, regardless of
//     which specific rules fired.
//  2. A group whose ONLY facet is credential activity (brute force,
//     explicit creds, privileged logon, remote logon) is a
//     credential/authentication attack.
//  3. Persistence evidence backed specifically by a service_install event
//     is service-based persistence, distinct from a plain Run
//     key/scheduled task.
//  4. Any other persistence evidence is persistence.
//  5. Network evidence without an execution facet (rare, but possible if
//     a network-after-execution finding's execution step didn't itself
//     produce a separate execution-facet finding) is suspicious network
//     activity.
//  6. Execution evidence involving a scripting interpreter is a
//     script-based attack.
//  7. Any other execution evidence is suspicious execution.
//  8. Fallback (credential or network facet alone, reached only if step 2
//     didn't already match because another facet was also present but
//     none of the above matched it) resolves to the most specific facet
//     still set.
func categorize(f facet) string {
	count := 0
	for _, x := range []facet{facetExecution, facetPersistence, facetCredential, facetNetwork} {
		if f.has(x) {
			count++
		}
	}
	switch {
	case count >= 3:
		return model.InvestigationMultiStageAttack
	case f.has(facetCredential) && !f.has(facetExecution) && !f.has(facetPersistence) && !f.has(facetNetwork):
		return model.InvestigationCredentialAttack
	case f.has(facetPersistence) && f.has(facetService):
		return model.InvestigationServicePersistence
	case f.has(facetPersistence):
		return model.InvestigationPersistence
	case f.has(facetNetwork) && !f.has(facetExecution):
		return model.InvestigationSuspiciousNetwork
	case f.has(facetScriptInterpreter):
		return model.InvestigationScriptBasedAttack
	case f.has(facetExecution):
		return model.InvestigationSuspiciousExecution
	case f.has(facetCredential):
		return model.InvestigationCredentialAttack
	case f.has(facetNetwork):
		return model.InvestigationSuspiciousNetwork
	default:
		return model.InvestigationSuspiciousExecution
	}
}

// buildTitle composes a short analyst-facing title: the category label,
// plus whatever distinguishing detail is available -- the arrow-joined
// steps of a chain correlation if one exists in the group (the most
// specific, narrative detail available), otherwise up to 3 distinct
// process names involved, otherwise just the host.
func buildTitle(category string, chainTitle string, processNames []string, host string) string {
	label := categoryLabels[category]
	switch {
	case chainTitle != "":
		// Correlation titles are formatted "<Prefix>: <arrow steps>"
		// (see internal/correlate's buildTypedChainCorrelation) -- reuse
		// just the arrow-steps portion so the Investigation title doesn't
		// read "Multi-Stage Attack: Activity chain: ...".
		if idx := strings.Index(chainTitle, ": "); idx >= 0 {
			return fmt.Sprintf("%s: %s", label, chainTitle[idx+2:])
		}
		return fmt.Sprintf("%s: %s", label, chainTitle)
	case len(processNames) > 0:
		return fmt.Sprintf("%s: %s", label, strings.Join(processNames, " -> "))
	case host == "":
		return fmt.Sprintf("%s (host not recorded)", label)
	default:
		return fmt.Sprintf("%s on %s", label, host)
	}
}
