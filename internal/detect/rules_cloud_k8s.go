package detect

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Cloud Forensics Wave 4 (Kubernetes) local event type constant matching the
// shared parser/ingestion contract byte-for-byte so internal/detect compiles
// and tests independently of parser packages.
const (
	eventK8sAuditEntry = "k8s_audit_event"
)

func cloudK8sRules() []Rule {
	return []Rule{
		k8sPrivilegedOrHostPathPod{},
		k8sClusterAdminBinding{},
		k8sSecretMassEnumeration{},
		k8sInteractivePodExec{},
		k8sImpersonationOrAnonymousAbuse{},
		k8sAuditOrSecurityDaemonSetDeleted{},
	}
}

var (
	k8sBearerTokenRe = regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
	k8sJWTSecretRe   = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	k8sQuerySecretRe = regexp.MustCompile(`(?i)([?&](?:token|access_token|id_token|password|secret|api_key|key)=)([^&\s]+)`)
	k8sFlagSecretRe  = regexp.MustCompile(`(?i)(--?(?:password|passwd|token|secret|client-secret|api-key)(?:=|\s+))("[^"]*"|'[^']*'|\S+)`)
)

func redactCloudK8sPreview(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = k8sBearerTokenRe.ReplaceAllString(s, "${1}<redacted>")
	s = k8sJWTSecretRe.ReplaceAllString(s, "<redacted>")
	s = k8sQuerySecretRe.ReplaceAllString(s, "${1}<redacted>")
	s = k8sFlagSecretRe.ReplaceAllString(s, "${1}<redacted>")
	s = gcpTokenSecretRe.ReplaceAllString(s, "<redacted>")
	s = gcpJSONKeyRe.ReplaceAllString(s, `${1}<redacted>${3}`)
	s = azureConnSecretRe.ReplaceAllString(s, `${1}=<redacted>`)
	s = cloudJSONSecretRe.ReplaceAllString(s, `${1}<redacted>${3}`)
	s = cloudKVSecretRe.ReplaceAllString(s, `${1}=<redacted>`)
	return cmdsem.Redact(s)
}

func isK8sSuccess(e model.Event) bool {
	code := strings.TrimSpace(e.Extra["response_code"])
	if code == "" {
		return true
	}
	n, err := strconv.Atoi(code)
	if err != nil {
		return false
	}
	return n >= 200 && n < 300
}

func k8sUsername(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["username"], e.User))
}

func k8sSourceIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["source_ip"], e.NetworkSource))
}

func k8sClusterLabel(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Host, e.Extra["cloud_provider"]))
}

func k8sMeta(e model.Event) string {
	var parts []string
	if cluster := k8sClusterLabel(e); cluster != "" {
		parts = append(parts, "cluster="+clipText(redactCloudK8sPreview(cluster), 48))
	}
	if prov := strings.TrimSpace(e.Extra["cloud_provider"]); prov != "" && !strings.EqualFold(prov, k8sClusterLabel(e)) {
		parts = append(parts, "provider="+clipText(redactCloudK8sPreview(prov), 24))
	}
	if ns := strings.TrimSpace(e.Extra["namespace"]); ns != "" {
		parts = append(parts, "ns="+clipText(redactCloudK8sPreview(ns), 48))
	}
	if user := k8sUsername(e); user != "" {
		parts = append(parts, "user="+clipText(redactCloudK8sPreview(user), 96))
	}
	if imp := strings.TrimSpace(e.Extra["impersonated_user"]); imp != "" {
		parts = append(parts, "impersonated="+clipText(redactCloudK8sPreview(imp), 96))
	}
	if src := k8sSourceIP(e); src != "" {
		parts = append(parts, "src="+clipText(redactCloudK8sPreview(src), 64))
	}
	if ua := strings.TrimSpace(e.Extra["user_agent"]); ua != "" {
		parts = append(parts, "ua="+clipText(redactCloudK8sPreview(ua), 64))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// ---------- 1. Kubernetes Privileged or Sensitive HostPath Pod ----------

type k8sPrivilegedOrHostPathPod struct{}

func (k8sPrivilegedOrHostPathPod) ID() string { return "k8s-privileged-or-hostpath-pod" }

func (k8sPrivilegedOrHostPathPod) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventK8sAuditEntry}}
}

var k8sWorkloadResources = map[string]bool{
	"pods":         true,
	"daemonsets":   true,
	"deployments":  true,
	"statefulsets": true,
	"jobs":         true,
	"cronjobs":     true,
}

var k8sSensitiveHostPaths = []string{
	"/",
	"/etc",
	"/root",
	"/var/run/docker.sock",
	"/run/containerd/containerd.sock",
	"/var/run/crio/crio.sock",
	"/proc",
	"/sys",
	"/dev",
	"/var/lib/kubelet",
}

func matchK8sSensitiveHostPaths(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	matched := map[string]bool{}
	for _, tok := range splitCloudListTokens(raw) {
		p := strings.TrimSpace(tok)
		if p == "" || !strings.HasPrefix(p, "/") {
			continue
		}
		cleaned := path.Clean(p)
		for _, sensitive := range k8sSensitiveHostPaths {
			if sensitive == "/" {
				if cleaned == "/" {
					matched["/"] = true
					break
				}
				continue
			}
			if cleaned == sensitive || strings.HasPrefix(cleaned, sensitive+"/") {
				matched[cleaned] = true
				break
			}
		}
	}
	return sortedKeys(matched)
}

func isAllowlistedK8sSystemPodAction(ns, username, objName string) bool {
	if !strings.EqualFold(strings.TrimSpace(ns), "kube-system") {
		return false
	}
	const kubeSysPrefix = "system:serviceaccount:kube-system:"
	userLow := strings.ToLower(strings.TrimSpace(username))
	if !strings.HasPrefix(userLow, kubeSysPrefix) {
		return false
	}
	saName := strings.TrimPrefix(userLow, kubeSysPrefix)
	switch saName {
	case "daemon-set-controller", "replicaset-controller",
		"kube-proxy", "aws-node", "calico-node", "cilium", "coredns":
		return true
	}
	if strings.HasSuffix(saName, "-controller") {
		objLow := strings.ToLower(strings.TrimSpace(objName))
		for _, core := range []string{"kube-proxy", "aws-node", "calico-node", "cilium", "coredns"} {
			if objLow == core || strings.HasPrefix(objLow, core+"-") {
				return true
			}
		}
	}
	return false
}

func (r k8sPrivilegedOrHostPathPod) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventK8sAuditEntry) {
		if !isK8sSuccess(e) {
			continue
		}
		verb := strings.TrimSpace(e.Extra["verb"])
		switch strings.ToLower(verb) {
		case "create", "update", "patch":
		default:
			continue
		}
		resource := strings.TrimSpace(e.Extra["resource"])
		if !k8sWorkloadResources[strings.ToLower(resource)] {
			continue
		}

		ns := strings.TrimSpace(e.Extra["namespace"])
		user := k8sUsername(e)
		objName := strings.TrimSpace(e.Extra["object_name"])
		if isAllowlistedK8sSystemPodAction(ns, user, objName) {
			continue
		}

		var reasons []string
		if isCloudAWSTrue(e.Extra["pod_privileged"]) {
			reasons = append(reasons, "privileged=true")
		}
		if isCloudAWSTrue(e.Extra["pod_host_pid"]) {
			reasons = append(reasons, "hostPID=true")
		}
		sensitivePaths := matchK8sSensitiveHostPaths(e.Extra["host_paths"])
		if len(sensitivePaths) > 0 {
			redactedPaths := make([]string, 0, len(sensitivePaths))
			for _, sp := range sensitivePaths {
				redactedPaths = append(redactedPaths, clipText(redactCloudK8sPreview(sp), 64))
			}
			reasons = append(reasons, fmt.Sprintf("sensitive hostPath [%s]", strings.Join(redactedPaths, ", ")))
		}
		if len(reasons) == 0 {
			continue
		}

		if isCloudAWSTrue(e.Extra["pod_host_network"]) {
			reasons = append(reasons, "hostNetwork=true")
		}
		if isCloudAWSTrue(e.Extra["pod_host_ipc"]) {
			reasons = append(reasons, "hostIPC=true")
		}

		target := clipText(redactCloudK8sPreview(orUnknown(objName)), 80)
		nsDisplay := clipText(redactCloudK8sPreview(orUnknown(ns)), 48)
		uriNote := ""
		if uri := strings.TrimSpace(e.Extra["request_uri"]); uri != "" {
			uriNote = fmt.Sprintf(" Request URI: %q.", clipText(redactCloudK8sPreview(uri), 180))
		}

		title := fmt.Sprintf("Kubernetes privileged/hostPath %s %s in namespace %s", resource, clipText(target, 48), nsDisplay)
		desc := fmt.Sprintf(
			"Kubernetes audit log%s recorded successful %s on %s %q in namespace %q%s with container-escape settings [%s].%s "+
				"Deploying privileged containers, sharing host PID namespaces, or mounting sensitive host paths enables direct node compromise and cluster breakout.",
			formatEventSpan(e, e),
			verb,
			resource,
			target,
			nsDisplay,
			k8sMeta(e),
			strings.Join(reasons, ", "),
			uriNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1610", "T1611"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Kubernetes cluster-admin RoleBinding / ClusterRoleBinding ----------

type k8sClusterAdminBinding struct{}

func (k8sClusterAdminBinding) ID() string { return "k8s-cluster-admin-binding" }

func (k8sClusterAdminBinding) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventK8sAuditEntry}}
}

func (r k8sClusterAdminBinding) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventK8sAuditEntry) {
		if !isK8sSuccess(e) {
			continue
		}
		verb := strings.TrimSpace(e.Extra["verb"])
		switch strings.ToLower(verb) {
		case "create", "update", "patch":
		default:
			continue
		}
		resource := strings.TrimSpace(e.Extra["resource"])
		switch strings.ToLower(resource) {
		case "clusterrolebindings", "rolebindings":
		default:
			continue
		}
		roleRef := strings.TrimSpace(e.Extra["cluster_role_ref"])
		if !strings.EqualFold(roleRef, "cluster-admin") {
			continue
		}

		userLow := strings.ToLower(k8sUsername(e))
		if userLow == "system:apiserver" || userLow == "system:kube-apiserver" {
			continue
		}

		bindingName := clipText(redactCloudK8sPreview(orUnknown(e.Extra["object_name"])), 80)
		subjectsNote := ""
		if subjects := strings.TrimSpace(e.Extra["binding_subjects"]); subjects != "" {
			subjectsNote = fmt.Sprintf(" Bound subject(s): %q.", clipText(redactCloudK8sPreview(subjects), 180))
		}
		uriNote := ""
		if uri := strings.TrimSpace(e.Extra["request_uri"]); uri != "" {
			uriNote = fmt.Sprintf(" Request URI: %q.", clipText(redactCloudK8sPreview(uri), 180))
		}

		title := fmt.Sprintf("Kubernetes cluster-admin binding via %s (%s)", resource, clipText(bindingName, 48))
		desc := fmt.Sprintf(
			"Kubernetes audit log%s recorded successful %s on %s %q referencing role %q%s.%s%s "+
				"Binding subjects to the built-in cluster-admin ClusterRole grants unrestricted administrative control across the Kubernetes cluster.",
			formatEventSpan(e, e),
			verb,
			resource,
			bindingName,
			roleRef,
			k8sMeta(e),
			subjectsNote,
			uriNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1098"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. Kubernetes Secret Mass Enumeration ----------

type k8sSecretMassEnumeration struct{}

func (k8sSecretMassEnumeration) ID() string { return "k8s-secret-mass-enumeration" }

func (k8sSecretMassEnumeration) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventK8sAuditEntry}}
}

const (
	k8sSecretEnumWindow   = 10 * time.Minute
	k8sSecretEnumMinCount = 10
)

func isK8sCoreControllerUser(username string) bool {
	low := strings.ToLower(strings.TrimSpace(username))
	switch low {
	case "system:kube-controller-manager", "system:kube-scheduler", "system:apiserver", "system:kube-apiserver":
		return true
	}
	if strings.HasPrefix(low, "system:node:") || strings.HasPrefix(low, "system:serviceaccount:kube-system:") {
		return true
	}
	return false
}

func (r k8sSecretMassEnumeration) Evaluate(events []model.Event) []model.Finding {
	type secretGroupKey struct {
		caseID  string
		userKey string
		ipKey   string
	}
	type secretGroup struct {
		userDisplay string
		ipDisplay   string
		events      []model.Event
	}

	groups := map[secretGroupKey]*secretGroup{}
	for _, e := range byType(events, eventK8sAuditEntry) {
		if e.Timestamp.IsZero() || !isK8sSuccess(e) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.Extra["verb"])) {
		case "list", "get":
		default:
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(e.Extra["resource"]), "secrets") {
			continue
		}
		user := k8sUsername(e)
		if isK8sCoreControllerUser(user) {
			continue
		}
		ip := k8sSourceIP(e)
		if user == "" && ip == "" {
			continue
		}
		k := secretGroupKey{
			caseID:  e.CaseID,
			userKey: strings.ToLower(user),
			ipKey:   strings.ToLower(ip),
		}
		g := groups[k]
		if g == nil {
			g = &secretGroup{userDisplay: user, ipDisplay: ip}
			groups[k] = g
		}
		g.events = append(g.events, e)
	}

	keys := make([]secretGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.userKey != b.userKey {
			return a.userKey < b.userKey
		}
		return a.ipKey < b.ipKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		for _, burst := range findCloudEventBursts(g.events, k8sSecretEnumWindow, k8sSecretEnumMinCount) {
			first, last := burst[0], burst[len(burst)-1]
			nsSet := map[string]bool{}
			secretSet := map[string]bool{}
			for _, ev := range burst {
				if ns := strings.TrimSpace(ev.Extra["namespace"]); ns != "" {
					nsSet[clipText(redactCloudK8sPreview(ns), 48)] = true
				}
				if name := strings.TrimSpace(ev.Extra["object_name"]); name != "" {
					secretSet[clipText(redactCloudK8sPreview(name), 64)] = true
				}
			}
			nsNote := ""
			if nsList := sortedKeys(nsSet); len(nsList) > 0 {
				if len(nsList) > 6 {
					nsList = append(nsList[:6], fmt.Sprintf("(+%d more)", len(nsList)-6))
				}
				nsNote = " Namespace(s): " + strings.Join(nsList, ", ") + "."
			}
			secretNote := ""
			if secList := sortedKeys(secretSet); len(secList) > 0 {
				if len(secList) > 8 {
					secList = append(secList[:8], fmt.Sprintf("(+%d more)", len(secList)-8))
				}
				secretNote = " Sample secret(s): " + strings.Join(secList, ", ") + "."
			}

			userDisplay := clipText(redactCloudK8sPreview(orUnknown(g.userDisplay)), 96)
			ipDisplay := clipText(redactCloudK8sPreview(orUnknown(g.ipDisplay)), 64)
			title := fmt.Sprintf("Kubernetes secret mass enumeration: %d reads/lists by %s", len(burst), clipText(userDisplay, 48))
			desc := fmt.Sprintf(
				"Kubernetes audit logs recorded %d successful Secret get/list requests by %q from source IP %s%s (within a 10-minute window).%s%s "+
					"Rapid enumeration of Kubernetes Secrets by a non-controller identity strongly indicates cluster credential harvesting.",
				len(burst),
				userDisplay,
				ipDisplay,
				formatEventSpan(first, last),
				nsNote,
				secretNote,
			)

			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1552.007"}, capEvents(burst),
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. Kubernetes Interactive Pod Exec / Attach / PortForward ----------

type k8sInteractivePodExec struct{}

func (k8sInteractivePodExec) ID() string { return "k8s-interactive-pod-exec" }

func (k8sInteractivePodExec) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventK8sAuditEntry}}
}

const k8sExecGroupWindow = 15 * time.Minute

var k8sInteractiveSubresources = map[string]string{
	"exec":                "exec",
	"attach":              "attach",
	"portforward":         "portforward",
	"ephemeralcontainers": "ephemeralcontainers",
}

func clusterEventsByWindow(evs []model.Event, window time.Duration) [][]model.Event {
	var dated, undated []model.Event
	for _, ev := range evs {
		if ev.Timestamp.IsZero() {
			undated = append(undated, ev)
		} else {
			dated = append(dated, ev)
		}
	}
	var clusters [][]model.Event
	if len(dated) > 0 {
		sortCloudEventsByTimeID(dated)
		start := 0
		for i := 1; i < len(dated); i++ {
			if dated[i].Timestamp.Sub(dated[start].Timestamp) > window {
				clusters = append(clusters, dated[start:i])
				start = i
			}
		}
		clusters = append(clusters, dated[start:])
	}
	if len(undated) > 0 {
		sortCloudEventsByTimeID(undated)
		clusters = append(clusters, undated)
	}
	return clusters
}

func (r k8sInteractivePodExec) Evaluate(events []model.Event) []model.Finding {
	type execGroupKey struct {
		caseID      string
		nsKey       string
		objKey      string
		userKey     string
		subresource string
	}
	type execGroup struct {
		nsDisplay   string
		objDisplay  string
		userDisplay string
		subresource string
		events      []model.Event
	}

	groups := map[execGroupKey]*execGroup{}
	for _, e := range byType(events, eventK8sAuditEntry) {
		if !isK8sSuccess(e) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.Extra["verb"])) {
		case "create", "get":
		default:
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(e.Extra["resource"]), "pods") {
			continue
		}
		canonicalSub, ok := k8sInteractiveSubresources[strings.ToLower(strings.TrimSpace(e.Extra["subresource"]))]
		if !ok {
			continue
		}

		ns := strings.TrimSpace(e.Extra["namespace"])
		obj := strings.TrimSpace(e.Extra["object_name"])
		user := k8sUsername(e)
		k := execGroupKey{
			caseID:      e.CaseID,
			nsKey:       strings.ToLower(ns),
			objKey:      strings.ToLower(obj),
			userKey:     strings.ToLower(user),
			subresource: canonicalSub,
		}
		g := groups[k]
		if g == nil {
			g = &execGroup{
				nsDisplay:   ns,
				objDisplay:  obj,
				userDisplay: user,
				subresource: canonicalSub,
			}
			groups[k] = g
		}
		g.events = append(g.events, e)
	}

	keys := make([]execGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.nsKey != b.nsKey {
			return a.nsKey < b.nsKey
		}
		if a.objKey != b.objKey {
			return a.objKey < b.objKey
		}
		if a.userKey != b.userKey {
			return a.userKey < b.userKey
		}
		return a.subresource < b.subresource
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		for _, cluster := range clusterEventsByWindow(g.events, k8sExecGroupWindow) {
			cmdSet := map[string]bool{}
			ipSet := map[string]bool{}
			uriSample := ""
			for _, ev := range cluster {
				if cmd := strings.TrimSpace(firstNonEmptyStr(ev.Extra["exec_command"], ev.CommandLine)); cmd != "" {
					cmdSet[clipText(redactCloudK8sPreview(cmd), 200)] = true
				}
				if ip := k8sSourceIP(ev); ip != "" {
					ipSet[clipText(redactCloudK8sPreview(ip), 64)] = true
				}
				if uriSample == "" {
					if uri := strings.TrimSpace(ev.Extra["request_uri"]); uri != "" {
						uriSample = clipText(redactCloudK8sPreview(uri), 180)
					}
				}
			}

			cmdNote := ""
			if cmds := sortedKeys(cmdSet); len(cmds) > 0 {
				if len(cmds) > 5 {
					cmds = append(cmds[:5], fmt.Sprintf("(+%d more)", len(cmds)-5))
				}
				cmdNote = fmt.Sprintf(" Command(s): %q.", strings.Join(cmds, "; "))
			} else if uriSample != "" {
				cmdNote = fmt.Sprintf(" Request URI: %q.", uriSample)
			}
			ipNote := ""
			if ips := sortedKeys(ipSet); len(ips) > 0 {
				ipNote = " Source IP(s): " + strings.Join(ips, ", ") + "."
			}

			nsDisplay := clipText(redactCloudK8sPreview(orUnknown(g.nsDisplay)), 48)
			objDisplay := clipText(redactCloudK8sPreview(orUnknown(g.objDisplay)), 80)
			userDisplay := clipText(redactCloudK8sPreview(orUnknown(g.userDisplay)), 96)

			title := fmt.Sprintf("Kubernetes interactive pods/%s on %s/%s by %s", g.subresource, nsDisplay, clipText(objDisplay, 48), clipText(userDisplay, 40))
			if len(cluster) > 1 {
				title += fmt.Sprintf(" (%d events)", len(cluster))
			}
			desc := fmt.Sprintf(
				"Kubernetes audit log%s recorded %d successful pods/%s invocation(s) targeting pod %q in namespace %q by %q.%s%s "+
					"Interactive container execution, attach, port-forwarding, and ephemeral debug containers are frequently abused to run commands inside workloads or pivot through cluster networks.",
				formatCloudGroupSpan(cluster),
				len(cluster),
				g.subresource,
				objDisplay,
				nsDisplay,
				userDisplay,
				ipNote,
				cmdNote,
			)

			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1609"}, capEvents(cluster),
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 5. Kubernetes User Impersonation or Anonymous Sensitive Access ----------

type k8sImpersonationOrAnonymousAbuse struct{}

func (k8sImpersonationOrAnonymousAbuse) ID() string { return "k8s-impersonation-or-anonymous-abuse" }

func (k8sImpersonationOrAnonymousAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventK8sAuditEntry}}
}

var k8sAnonymousSensitiveResources = map[string]bool{
	"secrets":             true,
	"pods":                true,
	"nodes":               true,
	"configmaps":          true,
	"clusterrolebindings": true,
	"rolebindings":        true,
	"daemonsets":          true,
	"deployments":         true,
	"serviceaccounts":     true,
	"tokens":              true,
}

func isK8sBenignAnonymousProbe(uri string) bool {
	low := strings.ToLower(strings.TrimSpace(uri))
	if low == "" {
		return false
	}
	if idx := strings.Index(low, "?"); idx >= 0 {
		low = low[:idx]
	}
	for _, pfx := range []string{"/healthz", "/livez", "/readyz", "/version"} {
		if low == pfx || strings.HasPrefix(low, pfx+"/") {
			return true
		}
	}
	return false
}

func (r k8sImpersonationOrAnonymousAbuse) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventK8sAuditEntry) {
		if !isK8sSuccess(e) {
			continue
		}
		user := k8sUsername(e)
		userLow := strings.ToLower(user)
		imp := strings.TrimSpace(e.Extra["impersonated_user"])
		resource := strings.TrimSpace(e.Extra["resource"])
		resLow := strings.ToLower(resource)
		verb := strings.TrimSpace(e.Extra["verb"])
		uri := strings.TrimSpace(e.Extra["request_uri"])

		// Pattern (a): User impersonation by non-system apiserver/kube-proxy callers.
		if imp != "" && userLow != "system:apiserver" && userLow != "system:kube-proxy" {
			impDisplay := clipText(redactCloudK8sPreview(imp), 80)
			userDisplay := clipText(redactCloudK8sPreview(orUnknown(user)), 80)
			resDisplay := clipText(redactCloudK8sPreview(orUnknown(resource)), 64)
			uriNote := ""
			if uri != "" {
				uriNote = fmt.Sprintf(" Request URI: %q.", clipText(redactCloudK8sPreview(uri), 180))
			}

			title := fmt.Sprintf("Kubernetes user impersonation: %s acting as %s", clipText(userDisplay, 40), clipText(impDisplay, 40))
			desc := fmt.Sprintf(
				"Kubernetes audit log%s recorded successful %s on resource %q where caller %q impersonated %q%s.%s "+
					"API user impersonation headers allow principals with impersonate RBAC permissions to escalate privileges or obscure attribution.",
				formatEventSpan(e, e),
				orUnknown(verb),
				resDisplay,
				userDisplay,
				impDisplay,
				k8sMeta(e),
				uriNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1078"}, []model.Event{e},
			))
			continue
		}

		// Pattern (b): Successful system:anonymous access to sensitive cluster resources.
		if userLow == "system:anonymous" && !isK8sBenignAnonymousProbe(uri) && k8sAnonymousSensitiveResources[resLow] {
			resDisplay := clipText(redactCloudK8sPreview(resource), 64)
			objDisplay := clipText(redactCloudK8sPreview(orUnknown(e.Extra["object_name"])), 80)
			uriNote := ""
			if uri != "" {
				uriNote = fmt.Sprintf(" Request URI: %q.", clipText(redactCloudK8sPreview(uri), 180))
			}

			title := fmt.Sprintf("Kubernetes anonymous access succeeded on %s (%s)", resDisplay, orUnknown(verb))
			desc := fmt.Sprintf(
				"Kubernetes audit log%s recorded successful unauthenticated system:anonymous %s on sensitive resource %q (object %q)%s.%s "+
					"Permitting anonymous access to secrets, workloads, nodes, or RBAC objects exposes the cluster to immediate unauthenticated compromise.",
				formatEventSpan(e, e),
				orUnknown(verb),
				resDisplay,
				objDisplay,
				k8sMeta(e),
				uriNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1078"}, []model.Event{e},
			))
		}
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 6. Kubernetes Audit / Security DaemonSet or Admission Webhook Deleted ----------

type k8sAuditOrSecurityDaemonSetDeleted struct{}

func (k8sAuditOrSecurityDaemonSetDeleted) ID() string {
	return "k8s-audit-or-security-daemonset-deleted"
}

func (k8sAuditOrSecurityDaemonSetDeleted) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventK8sAuditEntry}}
}

var k8sSecurityDeleteResources = map[string]bool{
	"daemonsets":                      true,
	"deployments":                     true,
	"validatingwebhookconfigurations": true,
	"mutatingwebhookconfigurations":   true,
}

var (
	k8sSecuritySubstringKeywords = []string{
		"falco",
		"fluent-bit",
		"fluentd",
		"crowdstrike",
		"falcon",
		"datadog",
		"sysdig",
		"tetragon",
		"twistlock",
		"prisma",
		"sentinel",
		"trivy",
		"kyverno",
		"gatekeeper",
		"audit",
	}
	k8sSecuritySegmentKeywords = map[string]bool{
		"wiz": true,
		"opa": true,
	}
)

func matchK8sSecurityWorkloadKeywords(names ...string) []string {
	matched := map[string]bool{}
	for _, raw := range names {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			continue
		}
		for _, kw := range k8sSecuritySubstringKeywords {
			if strings.Contains(low, kw) {
				matched[kw] = true
			}
		}
		for _, seg := range strings.FieldsFunc(low, func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
		}) {
			if k8sSecuritySegmentKeywords[seg] {
				matched[seg] = true
			}
		}
	}
	return sortedKeys(matched)
}

func (r k8sAuditOrSecurityDaemonSetDeleted) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventK8sAuditEntry) {
		if !isK8sSuccess(e) {
			continue
		}
		verb := strings.TrimSpace(e.Extra["verb"])
		switch strings.ToLower(verb) {
		case "delete", "deletecollection":
		default:
			continue
		}
		resource := strings.TrimSpace(e.Extra["resource"])
		if !k8sSecurityDeleteResources[strings.ToLower(resource)] {
			continue
		}

		ns := strings.TrimSpace(e.Extra["namespace"])
		objName := strings.TrimSpace(e.Extra["object_name"])
		keywords := matchK8sSecurityWorkloadKeywords(objName, ns)
		if len(keywords) == 0 {
			continue
		}

		target := clipText(redactCloudK8sPreview(orUnknown(firstNonEmptyStr(objName, ns))), 80)
		uriNote := ""
		if uri := strings.TrimSpace(e.Extra["request_uri"]); uri != "" {
			uriNote = fmt.Sprintf(" Request URI: %q.", clipText(redactCloudK8sPreview(uri), 180))
		}

		title := fmt.Sprintf("Kubernetes security/telemetry %s deleted: %s", resource, clipText(target, 48))
		desc := fmt.Sprintf(
			"Kubernetes audit log%s recorded successful %s removing %s %q matching security/telemetry indicator(s) [%s]%s.%s "+
				"Deleting runtime security agents, log shippers, or admission webhooks is a critical cluster defense-evasion action.",
			formatEventSpan(e, e),
			verb,
			resource,
			target,
			strings.Join(keywords, ", "),
			k8sMeta(e),
			uriNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1562.001"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}
