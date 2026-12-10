package detect

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

// Wave 8 enterprise DFIR detection rules covering:
//  1. Malicious PDF active content, launch actions, obfuscated names, or embedded payloads (pdftriage@1).
//  2. Kubernetes YAML manifest privileged / container-escape workloads (k8smanifest@1).
//  3. Kubernetes YAML manifest excessive RBAC or cluster-admin / anonymous bindings (k8smanifest@1).
//  4. JetDirect / PJL (TCP/9100) printer filesystem exploitation & tampering (netcapture@1).
//  5. SIP / VoIP (UDP/TCP 5060) scanner abuse, brute-force, or extension enumeration (netcapture@1).
//  6. Cleartext HTTP Basic Auth exposure or brute-force compromise (netcapture@1).
//  7. Cleartext FTP wire-level authentication brute force & compromise (netcapture@1).

func dfirGapWave8Rules() []Rule {
	return []Rule{
		pdfMaliciousActionOrEmbeddedPayloadRule{},
		k8sManifestPrivilegedOrEscapeWorkloadRule{},
		k8sManifestExcessiveRBACOrClusterAdminRule{},
		networkPJLPrinterExploitationRule{},
		networkSIPVoIPAbuseOrEnumRule{},
		networkHTTPBasicAuthCleartextOrBruteforceRule{},
		networkFTPBruteforceAuthRule{},
	}
}

// ---------- 1. PDF Malicious Action, Obfuscation, or Embedded Payload ----------

type pdfMaliciousActionOrEmbeddedPayloadRule struct{}

func (pdfMaliciousActionOrEmbeddedPayloadRule) ID() string {
	return "pdf-malicious-action-or-embedded-payload"
}

func (pdfMaliciousActionOrEmbeddedPayloadRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventPDFTriage}}
}

var wave8PDFExecExts = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".com": true, ".pif": true,
	".ps1": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".hta": true, ".bat": true, ".cmd": true, ".lnk": true, ".wsf": true,
	".msi": true, ".iso": true, ".img": true, ".vhd": true, ".vhdx": true,
	".sh": true, ".elf": true, ".macho": true,
}

var wave8PDFArchiveOrMacroExts = map[string]bool{
	".zip": true, ".rar": true, ".7z": true, ".cab": true, ".gz": true,
	".docm": true, ".xlsm": true, ".pptm": true, ".doc": true, ".xls": true,
	".rtf": true, ".one": true,
}

var wave8PDFLaunchShellTokens = []string{
	"cmd.exe", "cmd ", "powershell", "pwsh", "mshta", "wscript", "cscript",
	"rundll32", "regsvr32", "certutil", "bitsadmin", "/bin/sh", "/bin/bash",
	"curl ", "wget ",
}

func (r pdfMaliciousActionOrEmbeddedPayloadRule) Evaluate(events []model.Event) []model.Finding {
	type pdfGroup struct {
		caseID  string
		file    string
		sha256  string
		events  []model.Event
		reasons []string
		seen    map[string]bool
		sev     string
		conf    string
	}
	groups := map[string]*pdfGroup{}
	var order []string

	bump := func(g *pdfGroup, sev, conf, reason string) {
		if !g.seen[reason] {
			g.seen[reason] = true
			g.reasons = append(g.reasons, reason)
		}
		if severityRank(sev) > severityRank(g.sev) {
			g.sev = sev
		}
		if confidenceRank(conf) > confidenceRank(g.conf) {
			g.conf = conf
		}
	}

	for _, e := range byType(events, model.EventPDFTriage) {
		key := e.CaseID + "|" + e.FilePath + "|" + e.Extra["file_sha256"]
		g := groups[key]
		if g == nil {
			g = &pdfGroup{
				caseID: e.CaseID,
				file:   e.FilePath,
				sha256: e.Extra["file_sha256"],
				seen:   map[string]bool{},
			}
			groups[key] = g
			order = append(order, key)
		}

		kind := e.Extra["record_kind"]
		switch kind {
		case "embedded_file":
			fname := e.Extra["embedded_filename"]
			magic := e.Extra["embedded_magic"]
			ext := strings.ToLower(strings.TrimSpace(e.Extra["embedded_ext"]))
			ehash := e.Extra["embedded_sha256"]
			isExec := magic == "PE/MZ" || magic == "ELF" || magic == "Mach-O" || magic == "LNK" || magic == "Script" || wave8PDFExecExts[ext]
			isArchive := magic == "ZIP/OOXML" || magic == "OLE2" || wave8PDFArchiveOrMacroExts[ext]
			if isExec {
				g.events = append(g.events, e)
				bump(g, model.SeverityCritical, model.ConfidenceHigh,
					fmt.Sprintf("embedded executable/script %q (magic=%s, sha256=%s)", fname, magic, shortHash(ehash)))
			} else if isArchive {
				g.events = append(g.events, e)
				bump(g, model.SeverityHigh, model.ConfidenceHigh,
					fmt.Sprintf("embedded archive/document payload %q (magic=%s, sha256=%s)", fname, magic, shortHash(ehash)))
			}
		case "document_summary":
			hasJS := e.Extra["has_javascript"] == "true"
			hasOpen := e.Extra["has_open_action"] == "true" || e.Extra["has_aa"] == "true"
			hasLaunch := e.Extra["has_launch"] == "true"
			hasSubmit := e.Extra["has_submit_form"] == "true"
			hasGoTo := e.Extra["has_gotor"] == "true" || e.Extra["has_gotoe"] == "true"
			hasRich := e.Extra["has_richmedia"] == "true"
			suspAPIs := strings.TrimSpace(e.Extra["suspicious_js_apis"])
			obfNames := strings.TrimSpace(e.Extra["obfuscated_names"])
			objStm := strings.TrimSpace(e.Extra["objstm_hidden_keywords"])
			launchTarget := strings.TrimSpace(e.Extra["launch_target"])
			uris := strings.TrimSpace(e.Extra["uris"])

			matched := false
			if hasLaunch {
				matched = true
				ltLower := strings.ToLower(launchTarget)
				isShell := false
				for _, tok := range wave8PDFLaunchShellTokens {
					if strings.Contains(ltLower, tok) {
						isShell = true
						break
					}
				}
				if isShell {
					bump(g, model.SeverityCritical, model.ConfidenceHigh,
						fmt.Sprintf("/Launch action invoking command interpreter (%s)", truncatePreview(launchTarget, 120)))
				} else {
					detail := "/Launch external execution action"
					if launchTarget != "" {
						detail += fmt.Sprintf(" (%s)", truncatePreview(launchTarget, 120))
					}
					bump(g, model.SeverityHigh, model.ConfidenceHigh, detail)
				}
			}
			if hasJS && hasOpen {
				matched = true
				bump(g, model.SeverityHigh, model.ConfidenceHigh, "auto-executing /OpenAction or /AA combined with /JavaScript")
			}
			if suspAPIs != "" {
				matched = true
				bump(g, model.SeverityHigh, model.ConfidenceHigh, fmt.Sprintf("suspicious PDF JavaScript APIs (%s)", suspAPIs))
			}
			if obfNames != "" {
				matched = true
				bump(g, model.SeverityHigh, model.ConfidenceHigh, fmt.Sprintf("hex-obfuscated active PDF keywords (%s)", obfNames))
			}
			if objStm != "" {
				matched = true
				bump(g, model.SeverityHigh, model.ConfidenceMedium, fmt.Sprintf("active keywords hidden inside compressed /ObjStm (%s)", objStm))
			}
			if hasJS && !hasOpen && suspAPIs == "" {
				matched = true
				bump(g, model.SeverityMedium, model.ConfidenceMedium, "embedded /JavaScript block")
			}
			if (hasSubmit || hasGoTo || hasRich) && uris != "" {
				matched = true
				bump(g, model.SeverityMedium, model.ConfidenceMedium,
					fmt.Sprintf("external form/link/RichMedia action referencing %s", truncatePreview(uris, 120)))
			}
			if matched {
				g.events = append(g.events, e)
			}
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		if len(g.reasons) == 0 || len(g.events) == 0 {
			continue
		}
		sort.Strings(g.reasons)
		title := fmt.Sprintf("Malicious PDF active content or embedded payload: %s", orDash(g.file))
		desc := fmt.Sprintf(
			"Static PDF triage of %s (SHA-256: %s) identified suspicious active actions or embedded payloads: %s.",
			orDash(g.file), orDash(g.sha256), strings.Join(g.reasons, "; "),
		)
		out = append(out, newFinding(g.caseID, r.ID(), title, g.sev, g.conf, desc,
			[]string{"T1566.001", "T1204.002", "T1027"}, g.events))
	}
	return out
}

// ---------- 2. Kubernetes Manifest Privileged or Container-Escape Workload ----------

type k8sManifestPrivilegedOrEscapeWorkloadRule struct{}

func (k8sManifestPrivilegedOrEscapeWorkloadRule) ID() string {
	return "k8s-manifest-privileged-or-escape-workload"
}

func (k8sManifestPrivilegedOrEscapeWorkloadRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventK8sManifest}}
}

var wave8K8sWorkloadKinds = map[string]bool{
	"Pod": true, "Deployment": true, "DaemonSet": true, "StatefulSet": true,
	"ReplicaSet": true, "Job": true, "CronJob": true, "ReplicationController": true,
}

var wave8K8sBenignSystemPrefixes = []string{
	"coredns", "kube-proxy", "kube-apiserver", "kube-controller-manager",
	"kube-scheduler", "etcd", "local-path-provisioner", "metrics-server",
	"traefik", "svclb-", "helm-install-", "calico-node", "cilium",
	"kube-flannel", "aws-node", "kindnet", "canal", "weave-net",
	"csi-", "ebs-csi", "node-exporter",
}

var wave8K8sSensitiveHostPaths = []string{
	"/", "/host", "/etc", "/root", "/proc", "/sys", "/dev",
	"/var/run/docker.sock", "/run/containerd/containerd.sock",
	"/run/crio/crio.sock", "/var/lib/kubelet", "/etc/kubernetes",
}

var wave8K8sDangerousCaps = map[string]bool{
	"SYS_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true,
	"DAC_READ_SEARCH": true, "ALL": true,
}

var wave8K8sEscapeCmdTokens = []string{
	"nsenter", "chroot /host", "chroot /mnt", "/dev/tcp/", "nc -e",
	"mkfifo ", "bash -i", "sh -i",
}

func hasWave8K8sSATokenHarvestCmd(cmdLow string) bool {
	if !strings.Contains(cmdLow, "serviceaccount/token") {
		return false
	}
	return strings.Contains(cmdLow, "curl") || strings.Contains(cmdLow, "wget") ||
		strings.Contains(cmdLow, "cat ") || strings.Contains(cmdLow, "base64") ||
		strings.Contains(cmdLow, "kubectl")
}

func isWave8BenignKubeSystemWorkload(ns, name string) bool {
	if ns != "kube-system" && ns != "kube-public" && ns != "kube-node-lease" {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(name))
	for _, p := range wave8K8sBenignSystemPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func classifyWave8HostPaths(raw string) (sensitive []string, hasRootOrSock bool) {
	for _, p := range splitCSV(raw) {
		norm := strings.TrimRight(p, "/")
		if norm == "" {
			norm = "/"
		}
		for _, sp := range wave8K8sSensitiveHostPaths {
			if norm == sp || (sp != "/" && strings.HasPrefix(norm, sp+"/")) {
				sensitive = append(sensitive, p)
				if norm == "/" || norm == "/host" || norm == "/etc" || norm == "/root" ||
					strings.Contains(norm, "docker.sock") || strings.Contains(norm, "containerd.sock") ||
					strings.Contains(norm, "crio.sock") {
					hasRootOrSock = true
				}
				break
			}
		}
	}
	return sensitive, hasRootOrSock
}

func (r k8sManifestPrivilegedOrEscapeWorkloadRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	for _, e := range byType(events, model.EventK8sManifest) {
		kind := e.Extra["k8s_kind"]
		if !wave8K8sWorkloadKinds[kind] {
			continue
		}
		name := e.Extra["k8s_name"]
		ns := e.Extra["k8s_namespace"]
		if ns == "" {
			ns = "default"
		}
		dedupKey := e.CaseID + "|" + kind + "|" + ns + "|" + name
		if seen[dedupKey] {
			continue
		}

		priv := e.Extra["pod_privileged"] == "true"
		hostPID := e.Extra["pod_host_pid"] == "true"
		hostNet := e.Extra["pod_host_network"] == "true"
		hostIPC := e.Extra["pod_host_ipc"] == "true"
		runAsRoot := e.Extra["run_as_root"] == "true"

		var dangerousCaps []string
		for _, c := range splitCSV(e.Extra["capabilities_add"]) {
			uc := strings.ToUpper(strings.TrimPrefix(c, "CAP_"))
			if wave8K8sDangerousCaps[uc] {
				dangerousCaps = append(dangerousCaps, uc)
			}
		}

		sensPaths, hasRootOrSock := classifyWave8HostPaths(e.Extra["host_paths"])

		cmdLow := strings.ToLower(e.CommandLine + " " + e.Extra["commands"])
		hasEscapeCmd := false
		for _, tok := range wave8K8sEscapeCmdTokens {
			if strings.Contains(cmdLow, tok) {
				hasEscapeCmd = true
				break
			}
		}
		hasSATokenCmd := hasWave8K8sSATokenHarvestCmd(cmdLow)

		// Standard kube-system components are excluded unless they mount host root/runtime sockets or execute escape/token-harvest commands.
		if isWave8BenignKubeSystemWorkload(ns, name) && !hasEscapeCmd && !hasRootOrSock && !hasSATokenCmd {
			continue
		}

		var reasons []string
		if priv {
			reasons = append(reasons, "privileged=true")
		}
		if len(dangerousCaps) > 0 {
			reasons = append(reasons, "dangerous capabilities=["+strings.Join(dangerousCaps, ",")+"]")
		}
		if hostPID {
			reasons = append(reasons, "hostPID=true")
		}
		if hostNet && (priv || hostPID || len(sensPaths) > 0 || len(dangerousCaps) > 0) {
			reasons = append(reasons, "hostNetwork=true")
		}
		if hostIPC && (priv || hostPID || len(sensPaths) > 0) {
			reasons = append(reasons, "hostIPC=true")
		}
		if len(sensPaths) > 0 {
			reasons = append(reasons, "sensitive hostPath mounts=["+strings.Join(sensPaths, ",")+"]")
		}
		if hasEscapeCmd {
			reasons = append(reasons, "host-escape/interactive shell command observed")
		}
		if hasSATokenCmd {
			reasons = append(reasons, "container command reads Kubernetes serviceaccount token for outbound/API access")
		}

		// Require high-signal security condition (skip plain hostNetwork/runAsRoot alone).
		isEscapeCombo := (priv || len(dangerousCaps) > 0) && (hasRootOrSock || hostPID || hasEscapeCmd)
		isHighRisk := priv || len(sensPaths) > 0 || len(dangerousCaps) > 0 || hasEscapeCmd || hasSATokenCmd || (hostPID && (hostNet || runAsRoot))
		if !isHighRisk {
			continue
		}

		seen[dedupKey] = true
		sev := model.SeverityHigh
		conf := model.ConfidenceMedium
		if isEscapeCombo || (hasEscapeCmd && len(sensPaths) > 0) {
			sev = model.SeverityCritical
			conf = model.ConfidenceHigh
		} else if priv || hasRootOrSock || hasSATokenCmd {
			conf = model.ConfidenceHigh
		}

		title := fmt.Sprintf("Kubernetes %s %s/%s configured with privileged or host-escape spec", kind, ns, orDash(name))
		desc := fmt.Sprintf(
			"Kubernetes manifest %s defines %s %s/%s (images: %s, serviceAccount: %s) with high-risk container-escape settings: %s.",
			orDash(e.FilePath), kind, ns, orDash(name), orDash(e.Extra["images"]), orDash(e.Extra["service_account"]), strings.Join(reasons, "; "),
		)
		out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
			[]string{"T1610", "T1611"}, []model.Event{e}))
	}
	return out
}

// ---------- 3. Kubernetes Manifest Excessive RBAC or Cluster-Admin Binding ----------

type k8sManifestExcessiveRBACOrClusterAdminRule struct{}

func (k8sManifestExcessiveRBACOrClusterAdminRule) ID() string {
	return "k8s-manifest-excessive-rbac-or-cluster-admin"
}

func (k8sManifestExcessiveRBACOrClusterAdminRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventK8sManifest}}
}

func isWave8SystemRBAC(name, ns, subjects string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(low, "system:") || strings.HasPrefix(low, "kubeadm:") ||
		strings.HasPrefix(low, "k3s-") || low == "cluster-admin" || low == "admin" || low == "edit" {
		return true
	}
	for _, p := range wave8K8sBenignSystemPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	if ns == "kube-system" && strings.Contains(strings.ToLower(subjects), "serviceaccount:kube-system/") {
		for _, p := range wave8K8sBenignSystemPrefixes {
			if strings.Contains(strings.ToLower(subjects), p) {
				return true
			}
		}
	}
	return false
}

func (r k8sManifestExcessiveRBACOrClusterAdminRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	for _, e := range byType(events, model.EventK8sManifest) {
		kind := e.Extra["k8s_kind"]
		name := e.Extra["k8s_name"]
		ns := e.Extra["k8s_namespace"]
		subjects := e.Extra["subjects"]

		switch kind {
		case "ClusterRoleBinding", "RoleBinding":
			roleRef := strings.ToLower(strings.TrimSpace(e.Extra["role_ref_name"]))
			hasAnon := e.Extra["has_anonymous_subject"] == "true"

			if !hasAnon && isWave8SystemRBAC(name, ns, subjects) {
				continue
			}
			// Also skip system:masters -> cluster-admin built-in binding.
			if !hasAnon && strings.EqualFold(strings.TrimSpace(subjects), "Group:system:masters") {
				continue
			}

			var sev, conf, reason string
			if hasAnon {
				sev = model.SeverityCritical
				conf = model.ConfidenceHigh
				reason = fmt.Sprintf("binds role %q to unauthenticated/anonymous subject (%s)", e.Extra["role_ref_name"], subjects)
			} else if roleRef == "cluster-admin" {
				sev = model.SeverityCritical
				conf = model.ConfidenceHigh
				reason = fmt.Sprintf("grants cluster-admin privileges to %s", orDash(subjects))
			} else {
				continue
			}

			dedupKey := e.CaseID + "|" + kind + "|" + ns + "|" + name
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true

			scope := name
			if ns != "" {
				scope = ns + "/" + name
			}
			title := fmt.Sprintf("Kubernetes %s %s grants excessive cluster privileges", kind, orDash(scope))
			desc := fmt.Sprintf("Kubernetes manifest %s defines %s %s which %s.",
				orDash(e.FilePath), kind, orDash(scope), reason)
			out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
				[]string{"T1098", "T1078"}, []model.Event{e}))

		case "ClusterRole", "Role":
			if isWave8SystemRBAC(name, ns, "") {
				continue
			}
			wildcard := e.Extra["rbac_wildcard"] == "true"
			grants := strings.TrimSpace(e.Extra["rbac_sensitive_grants"])
			if !wildcard && grants == "" {
				continue
			}
			// Require either wildcard or high-impact escalation/secret+exec grants.
			hasEsc := strings.Contains(grants, "impersonate") || strings.Contains(grants, "escalate") ||
				strings.Contains(grants, "bind") || strings.Contains(grants, "clusterrolebindings") ||
				strings.Contains(grants, "serviceaccounts/token") ||
				(strings.Contains(grants, "secrets:") && strings.Contains(grants, "pods/exec"))
			if !wildcard && !hasEsc {
				continue
			}

			dedupKey := e.CaseID + "|" + kind + "|" + ns + "|" + name
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true

			scope := name
			if ns != "" {
				scope = ns + "/" + name
			}
			sev := model.SeverityHigh
			conf := model.ConfidenceMedium
			if wildcard {
				conf = model.ConfidenceHigh
			}
			title := fmt.Sprintf("Kubernetes %s %s defines wildcard or privilege-escalation RBAC permissions", kind, orDash(scope))
			desc := fmt.Sprintf("Kubernetes manifest %s defines custom %s %s with high-risk RBAC grants (%s; verbs=%s; resources=%s).",
				orDash(e.FilePath), kind, orDash(scope), orDash(grants), orDash(e.Extra["rbac_verbs"]), orDash(e.Extra["rbac_resources"]))
			out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
				[]string{"T1098", "T1078"}, []model.Event{e}))
		}
	}
	return out
}

// ---------- 4. JetDirect / PJL Printer Exploitation ----------

type networkPJLPrinterExploitationRule struct{}

func (networkPJLPrinterExploitationRule) ID() string {
	return "network-pjl-printer-exploitation"
}

func (networkPJLPrinterExploitationRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkPJL}}
}

var wave8PJLFSCommands = map[string]bool{
	"FSDIRLIST": true, "FSUPLOAD": true, "FSDOWNLOAD": true,
	"FSDELETE": true, "FSMKDIR": true, "FSQUERY": true,
}

var wave8PJLSensitivePathTokens = []string{
	"..", "/etc/", "passwd", "shadow", ".ssh", "id_rsa", "authorized_keys",
	".ps", ".sh", ".bat", ".exe", ".dll", "autoexec", "secret", "config",
}

func (r networkPJLPrinterExploitationRule) Evaluate(events []model.Event) []model.Finding {
	type pjlGroup struct {
		caseID     string
		src, dst   string
		port       int
		events     []model.Event
		fsCmds     map[string]bool
		tamperCmds map[string]bool
		reconCmds  map[string]bool
		paths      map[string]bool
		sensPath   bool
		modelInfo  string
	}
	groups := map[string]*pjlGroup{}
	var order []string

	for _, e := range byType(events, model.EventNetworkPJL) {
		k := fmt.Sprintf("%s|%s|%s|%d", e.CaseID, e.NetworkSource, e.NetworkDest, e.NetworkDestPort)
		g := groups[k]
		if g == nil {
			g = &pjlGroup{
				caseID: e.CaseID, src: e.NetworkSource, dst: e.NetworkDest, port: e.NetworkDestPort,
				fsCmds: map[string]bool{}, tamperCmds: map[string]bool{},
				reconCmds: map[string]bool{}, paths: map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		cmd := strings.ToUpper(strings.TrimSpace(e.Extra["pjl_command"]))
		dir := strings.ToLower(strings.TrimSpace(e.Extra["pjl_direction"]))
		pjlPath := strings.TrimSpace(e.Extra["pjl_path"])
		detail := strings.TrimSpace(e.Extra["pjl_detail"])

		if dir == "response" && cmd == "INFO ID" && detail != "" && g.modelInfo == "" {
			g.modelInfo = detail
			g.events = append(g.events, e)
			continue
		}
		if wave8PJLFSCommands[cmd] {
			g.fsCmds[cmd] = true
			g.events = append(g.events, e)
			if pjlPath != "" {
				g.paths[pjlPath] = true
				pl := strings.ToLower(pjlPath)
				for _, tok := range wave8PJLSensitivePathTokens {
					if strings.Contains(pl, tok) {
						g.sensPath = true
						break
					}
				}
			}
		} else if cmd == "RDYMSG" || cmd == "OPMSG" || cmd == "SET" {
			g.tamperCmds[cmd] = true
			g.events = append(g.events, e)
		} else if cmd == "INFO ID" || cmd == "INFO FILESYS" || cmd == "INFO VARIABLES" {
			g.reconCmds[cmd] = true
			g.events = append(g.events, e)
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		hasFS := len(g.fsCmds) > 0
		hasTamperRecon := len(g.tamperCmds) > 0 && len(g.reconCmds) > 0
		if !hasFS && !hasTamperRecon {
			continue
		}
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if hasFS {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			if g.sensPath || g.fsCmds["FSUPLOAD"] || g.fsCmds["FSDOWNLOAD"] || g.fsCmds["FSDELETE"] {
				if g.sensPath {
					sev = model.SeverityCritical
				}
			}
		}
		var parts []string
		if hasFS {
			parts = append(parts, "filesystem commands="+strings.Join(sortedKeys(g.fsCmds), ","))
		}
		if len(g.paths) > 0 {
			paths := sortedKeys(g.paths)
			if len(paths) > 8 {
				paths = paths[:8]
			}
			parts = append(parts, "paths="+strings.Join(paths, ", "))
		}
		if len(g.tamperCmds) > 0 {
			parts = append(parts, "tampering commands="+strings.Join(sortedKeys(g.tamperCmds), ","))
		}
		if g.modelInfo != "" {
			parts = append(parts, fmt.Sprintf("printer=%q", g.modelInfo))
		}
		title := fmt.Sprintf("JetDirect/PJL printer exploitation from %s to %s:%d", orDash(g.src), orDash(g.dst), g.port)
		desc := fmt.Sprintf(
			"Packet capture recorded JetDirect/PJL manipulation from %s to %s:%d (%s): %s.",
			orDash(g.src), orDash(g.dst), g.port, formatEventsSpan(g.events), strings.Join(parts, "; "),
		)
		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1005", "T1041", "T1070.004"}, capEvents(g.events)))
	}
	return out
}

// ---------- 5. SIP / VoIP Scanner Abuse, Brute Force, or Extension Enumeration ----------

type networkSIPVoIPAbuseOrEnumRule struct{}

func (networkSIPVoIPAbuseOrEnumRule) ID() string {
	return "network-sip-voip-abuse-or-enum"
}

func (networkSIPVoIPAbuseOrEnumRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkSIP}}
}

var wave8SIPScannerUAs = []string{
	"friendly-scanner", "sipvicious", "sipcli", "sipsak",
	"sundayddr", "iwar", "vaxsipuseragent", "sip-scan",
}

func (r networkSIPVoIPAbuseOrEnumRule) Evaluate(events []model.Event) []model.Finding {
	type sipGroup struct {
		caseID      string
		src, dst    string
		events      []model.Event
		scannerUAs  map[string]bool
		authFails   int
		authOK      int
		distinctTos map[string]bool
		methods     map[string]bool
	}
	groups := map[string]*sipGroup{}
	var order []string

	for _, e := range byType(events, model.EventNetworkSIP) {
		// Group by client -> server pair (client is NetworkSource for requests; for responses in sip.go
		// NetworkSource is still client and NetworkDest is server).
		k := e.CaseID + "|" + e.NetworkSource + "|" + e.NetworkDest
		g := groups[k]
		if g == nil {
			g = &sipGroup{
				caseID: e.CaseID, src: e.NetworkSource, dst: e.NetworkDest,
				scannerUAs: map[string]bool{}, distinctTos: map[string]bool{}, methods: map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		g.events = append(g.events, e)

		ua := strings.TrimSpace(e.Extra["sip_user_agent"])
		uaLow := strings.ToLower(ua)
		for _, sig := range wave8SIPScannerUAs {
			if strings.Contains(uaLow, sig) {
				g.scannerUAs[ua] = true
				break
			}
		}

		isResp := e.Extra["sip_is_response"] == "true"
		if isResp {
			code, _ := strconv.Atoi(e.Extra["sip_status"])
			cseq := strings.ToUpper(e.Extra["sip_cseq"])
			if code == 401 || code == 403 || code == 407 {
				g.authFails++
			} else if code == 200 && (strings.Contains(cseq, "REGISTER") || strings.Contains(cseq, "INVITE")) {
				g.authOK++
			}
		} else {
			m := strings.ToUpper(strings.TrimSpace(e.Extra["sip_method"]))
			if m != "" {
				g.methods[m] = true
			}
			target := strings.TrimSpace(e.Extra["sip_to"])
			if target == "" {
				target = strings.TrimSpace(e.Extra["sip_request_uri"])
			}
			if target != "" && (m == "OPTIONS" || m == "REGISTER" || m == "INVITE") {
				g.distinctTos[target] = true
			}
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		hasScanner := len(g.scannerUAs) > 0
		hasBrute := g.authFails >= 10
		hasEnum := len(g.distinctTos) >= 15
		if !hasScanner && !hasBrute && !hasEnum {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		var reasons []string
		if hasScanner {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			reasons = append(reasons, "offensive VoIP scanner User-Agent ("+strings.Join(sortedKeys(g.scannerUAs), ", ")+")")
		}
		if hasBrute {
			if severityRank(model.SeverityHigh) > severityRank(sev) {
				sev = model.SeverityHigh
			}
			conf = model.ConfidenceHigh
			if g.authOK > 0 {
				sev = model.SeverityCritical
				reasons = append(reasons, fmt.Sprintf("%d SIP auth failures (401/403/407) followed by %d 200 OK", g.authFails, g.authOK))
			} else {
				reasons = append(reasons, fmt.Sprintf("%d SIP auth failures (401/403/407)", g.authFails))
			}
		}
		if hasEnum {
			reasons = append(reasons, fmt.Sprintf("extension enumeration across %d distinct SIP targets", len(g.distinctTos)))
		}

		title := fmt.Sprintf("SIP/VoIP scanning or authentication abuse from %s to %s", orDash(g.src), orDash(g.dst))
		desc := fmt.Sprintf(
			"Packet capture recorded suspicious SIP/VoIP signaling between %s and %s (%s): %s.",
			orDash(g.src), orDash(g.dst), formatEventsSpan(g.events), strings.Join(reasons, "; "),
		)
		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1046", "T1110", "T1040"}, capEvents(g.events)))
	}
	return out
}

// ---------- 6. HTTP Basic Auth Cleartext Exposure or Brute Force ----------

type networkHTTPBasicAuthCleartextOrBruteforceRule struct{}

func (networkHTTPBasicAuthCleartextOrBruteforceRule) ID() string {
	return "network-http-basic-auth-cleartext-or-bruteforce"
}

func (networkHTTPBasicAuthCleartextOrBruteforceRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

func (r networkHTTPBasicAuthCleartextOrBruteforceRule) Evaluate(events []model.Event) []model.Finding {
	type authGroup struct {
		caseID   string
		src, dst string
		port     int
		events   []model.Event
		users    map[string]bool
		fails    int
		oks      int
		hosts    map[string]bool
	}
	groups := map[string]*authGroup{}
	var order []string

	for _, e := range byType(events, model.EventWebRequest) {
		if e.ArtifactType != model.ArtifactNetworkCapture {
			continue
		}
		if e.Extra["http_basic_auth_present"] != "true" {
			continue
		}
		k := fmt.Sprintf("%s|%s|%s|%d", e.CaseID, e.NetworkSource, e.NetworkDest, e.NetworkDestPort)
		g := groups[k]
		if g == nil {
			g = &authGroup{
				caseID: e.CaseID, src: e.NetworkSource, dst: e.NetworkDest, port: e.NetworkDestPort,
				users: map[string]bool{}, hosts: map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		g.events = append(g.events, e)
		if u := strings.TrimSpace(e.Extra["http_basic_auth_user"]); u != "" {
			g.users[u] = true
		}
		if h := strings.TrimSpace(e.Extra["http_host"]); h != "" {
			g.hosts[h] = true
		}
		code, _ := strconv.Atoi(e.Extra["status"])
		if code == 0 {
			code, _ = strconv.Atoi(e.Extra["http_status"])
		}
		if code == 401 || code == 403 {
			g.fails++
		} else if code >= 200 && code < 400 {
			g.oks++
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		sev := model.SeverityMedium
		conf := model.ConfidenceHigh
		var title, detail string
		users := sortedKeys(g.users)
		if len(users) > 10 {
			users = users[:10]
		}
		if g.fails >= 10 && g.oks > 0 {
			sev = model.SeverityCritical
			title = fmt.Sprintf("HTTP Basic Auth brute force succeeded from %s to %s:%d", orDash(g.src), orDash(g.dst), g.port)
			detail = fmt.Sprintf("%d failed (401/403) HTTP Basic Auth attempts followed by %d accepted response(s)", g.fails, g.oks)
		} else if g.fails >= 10 {
			sev = model.SeverityHigh
			title = fmt.Sprintf("HTTP Basic Auth brute-force burst from %s to %s:%d (%d failures)", orDash(g.src), orDash(g.dst), g.port, g.fails)
			detail = fmt.Sprintf("%d failed (401/403) HTTP Basic Auth attempts", g.fails)
		} else {
			title = fmt.Sprintf("Cleartext HTTP Basic Auth credentials observed (%s -> %s:%d)", orDash(g.src), orDash(g.dst), g.port)
			detail = fmt.Sprintf("%d cleartext HTTP Basic Auth request(s) (%d accepted, %d rejected)", len(g.events), g.oks, g.fails)
		}
		desc := fmt.Sprintf(
			"Packet capture recorded %s from %s to %s:%d (%s; users: %s). Plaintext Base64 credentials are trivially recoverable on the wire (passwords are redacted by Tracefall).",
			detail, orDash(g.src), orDash(g.dst), g.port, formatEventsSpan(g.events), orDash(strings.Join(users, ", ")),
		)
		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1110.001", "T1040"}, capEvents(g.events)))
	}
	return out
}

// ---------- 7. FTP Wire-Level Authentication Brute Force & Compromise ----------

type networkFTPBruteforceAuthRule struct{}

func (networkFTPBruteforceAuthRule) ID() string {
	return "network-ftp-bruteforce-auth"
}

func (networkFTPBruteforceAuthRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

func (r networkFTPBruteforceAuthRule) Evaluate(events []model.Event) []model.Finding {
	type ftpGroup struct {
		caseID     string
		src, dst   string
		events     []model.Event
		fails      int
		oks        int
		failedUser map[string]bool
		okUsers    map[string]bool
	}
	groups := map[string]*ftpGroup{}
	var order []string

	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.ArtifactType != model.ArtifactNetworkCapture {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(e.Extra["ftp_auth_status"]))
		if status != "failure" && status != "success" {
			continue
		}
		k := e.CaseID + "|" + e.NetworkSource + "|" + e.NetworkDest
		g := groups[k]
		if g == nil {
			g = &ftpGroup{
				caseID: e.CaseID, src: e.NetworkSource, dst: e.NetworkDest,
				failedUser: map[string]bool{}, okUsers: map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		g.events = append(g.events, e)
		u := strings.TrimSpace(e.User)
		if status == "failure" {
			g.fails++
			if u != "" {
				g.failedUser[u] = true
			}
		} else {
			g.oks++
			if u != "" {
				g.okUsers[u] = true
			}
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		if g.fails < 5 {
			continue
		}
		sev := model.SeverityHigh
		title := fmt.Sprintf("Cleartext FTP authentication brute force from %s to %s (%d failures)", orDash(g.src), orDash(g.dst), g.fails)
		extra := ""
		if g.oks > 0 {
			sev = model.SeverityCritical
			title = fmt.Sprintf("Cleartext FTP brute force succeeded from %s to %s (%d failures, %d login)", orDash(g.src), orDash(g.dst), g.fails, g.oks)
			extra = fmt.Sprintf(" Followed by %d successful 230 login(s) as [%s].", g.oks, orDash(strings.Join(sortedKeys(g.okUsers), ", ")))
		}
		fUsers := sortedKeys(g.failedUser)
		if len(fUsers) > 10 {
			fUsers = fUsers[:10]
		}
		desc := fmt.Sprintf(
			"Packet capture recorded %d FTP 530 authentication failure(s) from %s to %s (%s; targeted accounts: %s).%s",
			g.fails, orDash(g.src), orDash(g.dst), formatEventsSpan(g.events), orDash(strings.Join(fUsers, ", ")), extra,
		)
		out = append(out, newFinding(g.caseID, r.ID(), title, sev, model.ConfidenceHigh, desc,
			[]string{"T1110.001", "T1040"}, capEvents(g.events)))
	}
	return out
}

// ---------- Wave 8 local helpers ----------

func shortHash(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 12 {
		return h[:12]
	}
	if h == "" {
		return "-"
	}
	return h
}

func truncatePreview(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func severityRank(s string) int {
	switch s {
	case model.SeverityCritical:
		return 4
	case model.SeverityHigh:
		return 3
	case model.SeverityMedium:
		return 2
	case model.SeverityLow:
		return 1
	default:
		return 0
	}
}

func confidenceRank(c string) int {
	switch c {
	case model.ConfidenceHigh:
		return 3
	case model.ConfidenceMedium:
		return 2
	case model.ConfidenceLow:
		return 1
	default:
		return 0
	}
}
