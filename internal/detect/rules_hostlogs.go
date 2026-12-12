package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/partialtime"
	"tracefall/internal/webattack"
)

// Rules for Linux and server logs: authentication bursts in logs that carry
// no year, web attacks in access logs, account changes, database warnings and
// system-changing commands.

// supportingCap bounds how many events one finding lists. A single source can
// produce tens of thousands of failures; the finding states the true count
// and lists the ends of the run, where the evidence that matters is.
const supportingCap = 24

// capEvents keeps the first and last events of a run when it is longer than
// supportingCap, always keeping the final event.
func capEvents(ev []model.Event) []model.Event {
	if len(ev) <= supportingCap {
		return ev
	}
	half := supportingCap / 2
	out := append([]model.Event{}, ev[:half]...)
	return append(out, ev[len(ev)-half:]...)
}

// ---------- Brute force then success, in logs with no year ----------

type bruteForceSequence struct{}

func (bruteForceSequence) ID() string { return "brute-force-then-success-sequence" }

func (bruteForceSequence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLogonFailure, model.EventLogonSuccess}}
}

func (r bruteForceSequence) Evaluate(events []model.Event) []model.Finding {
	type key struct{ host, user, src, file string }
	type placed struct {
		ev  model.Event
		pos partialtime.Position
	}
	// One list per (account, address, file) holding failures and successes
	// together, because a success ends the run of failures before it.
	byKey := map[key][]placed{}
	hasFailures := map[key]bool{}
	for _, e := range events {
		if !e.Timestamp.IsZero() || e.NetworkSource == "" {
			continue // a dated event is the other rule's business
		}
		if e.EventType != model.EventLogonFailure && e.EventType != model.EventLogonSuccess {
			continue
		}
		pos, ok := partialtime.PositionOf(e.SourceFileID, e.Extra)
		if !ok {
			continue
		}
		k := key{e.Host, e.User, e.NetworkSource, e.SourceFileID}
		byKey[k] = append(byKey[k], placed{e, pos})
		if e.EventType == model.EventLogonFailure {
			hasFailures[k] = true
		}
	}
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		if hasFailures[k] {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.host != b.host {
			return a.host < b.host
		}
		if a.user != b.user {
			return a.user < b.user
		}
		if a.src != b.src {
			return a.src < b.src
		}
		return a.file < b.file
	})
	var out []model.Finding
	for _, k := range keys {
		list := byKey[k]
		sort.SliceStable(list, func(i, j int) bool { return list[i].pos.Line < list[j].pos.Line })
		its := make([]partialtime.Item, len(list))
		for i, p := range list {
			its[i] = partialtime.Item{Pos: p.pos, Success: p.ev.EventType == model.EventLogonSuccess}
		}
		for _, b := range partialtime.BurstsBeforeSuccess(its, bruteForceThreshold, bruteForceGapWindow, bruteForceSuccessWindow) {
			first, last := list[b.Failures[0]], list[b.Failures[len(b.Failures)-1]]
			succ := list[b.Success]
			burst := make([]model.Event, len(b.Failures))
			for i, idx := range b.Failures {
				burst[i] = list[idx].ev
			}
			supporting := append(capEvents(burst), succ.ev)
			span, _ := partialtime.Delta(first.pos, last.pos)
			title := fmt.Sprintf("%d failed logons followed by success for %s from %s (order within one log)", len(b.Failures), orDash(k.user), k.src)
			desc := fmt.Sprintf(
				"On host %s, %d failed logons for %q from %s were written to one log, each within %s of the one before, "+
					"over %s of log time (%q to %q as written). The next successful logon for the same account from the same "+
					"address follows on line %d, at %q. This pattern is consistent with password guessing that then succeeded. "+
					"The log carries no year, so this is established from line order and the distances between stamps in this "+
					"one file; the calendar date is not known. It is a lead, not a verdict: a person mistyping a password "+
					"produces the same shape.",
				orDash(k.host), len(b.Failures), k.user, k.src, bruteForceGapWindow, span.Round(time.Second),
				first.ev.Extra[partialtime.KeyStamp], last.ev.Extra[partialtime.KeyStamp],
				succ.pos.Line, succ.ev.Extra[partialtime.KeyStamp])
			out = append(out, newFinding(succ.ev.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium,
				desc, []string{"T1110", "T1078"}, supporting))
		}
	}
	return out
}

// ---------- Web attack indicators in access logs ----------

type webAttackIndicators struct{}

func (webAttackIndicators) ID() string { return "web-attack-indicators" }

func (webAttackIndicators) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

// minRequests is how many requests of a kind from one source make a finding.
// A single hit on an admin page or a login URL is background noise on any
// public server; a scan or an injection attempt is reported at once.
var minRequests = map[string]int{webattack.AdminInterfaceProbe: 3}

func (r webAttackIndicators) Evaluate(events []model.Event) []model.Finding {
	// The artifact type is part of the key: one request can be written by two
	// logs (a container's stdout and the application's own file, say), and the
	// copies must not be counted as separate requests or reach a threshold.
	type key struct{ host, artifact, src, category string }
	groups := map[key][]model.Event{}
	catsBySource := map[[3]string]map[string]bool{}
	nextProbes := map[[3]string][]model.Event{}
	admin2xx := map[[3]string][]model.Event{}
	vmPost200 := map[[3]string][]model.Event{}
	pluginUploads := map[[3]string][]model.Event{}
	pluginJSPs := map[[3]string][]model.Event{}
	loginPosts := map[[3]string][]model.Event{}
	wpBatch207 := map[[3]string][]model.Event{}

	addToGroup := func(sk [3]string, cat string, e model.Event) {
		k := key{sk[0], sk[1], sk[2], cat}
		for _, existing := range groups[k] {
			if existing.ID == e.ID {
				return
			}
		}
		groups[k] = append(groups[k], e)
		if catsBySource[sk] == nil {
			catsBySource[sk] = map[string]bool{}
		}
		catsBySource[sk][cat] = true
	}

	for _, e := range byType(events, model.EventWebRequest) {
		sk := [3]string{e.Host, e.ArtifactType, e.NetworkSource}
		uri := e.Extra["uri"]
		status := e.Extra["status"]
		method := e.Extra["method"]
		ua := e.Extra["user_agent"]
		if webattack.IsNextJSProbe(uri, status) {
			nextProbes[sk] = append(nextProbes[sk], e)
		}
		if webattack.IsSensitiveAdmin2xx(uri, status) {
			admin2xx[sk] = append(admin2xx[sk], e)
		}
		if webattack.IsTemplateEndpointExploit(method, uri, ua) {
			addToGroup(sk, webattack.TemplateInjection, e)
		}
		if webattack.IsVelocityTemplatePost200(method, uri, status) {
			vmPost200[sk] = append(vmPost200[sk], e)
		}
		if webattack.IsPluginUploadRequest(uri) {
			pluginUploads[sk] = append(pluginUploads[sk], e)
		}
		if webattack.IsPluginJSPExecution(uri) {
			pluginJSPs[sk] = append(pluginJSPs[sk], e)
		}
		if webattack.IsTomcatManagerDeploy(method, uri, status) {
			addToGroup(sk, webattack.AuthBypassWebshell, e)
		}
		if webattack.IsLoginPostRequest(method, uri) {
			loginPosts[sk] = append(loginPosts[sk], e)
		}
		if webattack.IsWordPressRESTBatch207(method, uri, status) {
			wpBatch207[sk] = append(wpBatch207[sk], e)
		}
		for _, c := range webattack.ClassifyRequest(uri, ua, e.Extra["referrer"], webExtraFields(e.Extra)...) {
			addToGroup(sk, c, e)
		}
	}
	// Repeated POST requests (>= 10) to web login endpoints from one source IP
	// indicate automated password guessing / credential stuffing.
	for sk, reqs := range loginPosts {
		if len(reqs) < 10 {
			continue
		}
		for _, e := range reqs {
			addToGroup(sk, webattack.CredentialStuffing, e)
		}
	}
	// WordPress REST API /batch/v1 HTTP 207 Multi-Status requests when sent by
	// an automated client, repeated (>= 2), or paired with other attack signals
	// from the same source IP (e.g. WAF bypass via ?rest_route=/batch/v1).
	for sk, reqs := range wpBatch207 {
		automated := false
		for _, e := range reqs {
			if webattack.IsAutomatedUserAgent(e.Extra["user_agent"]) || strings.Contains(strings.ToLower(e.Extra["uri"]), "rest_route=") {
				automated = true
				break
			}
		}
		if len(reqs) >= 2 || automated || len(catsBySource[sk]) > 0 {
			for _, e := range reqs {
				addToGroup(sk, webattack.RESTBatchAbuse, e)
			}
		}
	}
	// Correlate /_next/ probing with sensitive /admin or /api/admin 2xx hits
	// from the same source within the same log as a middleware bypass lead.
	for sk, probes := range nextProbes {
		hits := admin2xx[sk]
		if len(hits) == 0 {
			continue
		}
		for _, e := range append(append([]model.Event{}, probes...), hits...) {
			addToGroup(sk, webattack.MiddlewareBypass, e)
		}
	}
	// Repeated POST 200 requests to /template/*.vm endpoints from the same source.
	for sk, reqs := range vmPost200 {
		if len(reqs) < 2 {
			continue
		}
		for _, e := range reqs {
			addToGroup(sk, webattack.TemplateInjection, e)
		}
	}
	// Correlate pluginUpload.html with /plugins/.../*.jsp execution from the same source.
	for sk, uploads := range pluginUploads {
		jsps := pluginJSPs[sk]
		if len(jsps) == 0 {
			continue
		}
		for _, e := range append(append([]model.Event{}, uploads...), jsps...) {
			addToGroup(sk, webattack.AuthBypassWebshell, e)
		}
	}
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.host != b.host {
			return a.host < b.host
		}
		if a.artifact != b.artifact {
			return a.artifact < b.artifact
		}
		if a.src != b.src {
			return a.src < b.src
		}
		return a.category < b.category
	})
	type builtEntry struct {
		k     key
		reqs  []model.Event
		start time.Time
		end   time.Time
		idx   int
	}
	var built []builtEntry
	var out []model.Finding
	for _, k := range keys {
		reqs := groups[k]
		if len(reqs) < max(1, minRequests[k.category]) {
			continue
		}
		sort.SliceStable(reqs, func(i, j int) bool {
			if !reqs[i].Timestamp.Equal(reqs[j].Timestamp) {
				return reqs[i].Timestamp.Before(reqs[j].Timestamp)
			}
			return reqs[i].ID < reqs[j].ID
		})
		status := map[string]int{}
		any2xx := false
		for _, e := range reqs {
			status[statusClass(e.Extra["status"])]++
			if code, err := strconv.Atoi(e.Extra["status"]); err == nil && code >= 200 && code < 300 {
				any2xx = true
			}
		}
		sev, conf := model.SeverityMedium, model.ConfidenceLow
		switch k.category {
		case webattack.Scanner:
			sev, conf = model.SeverityLow, model.ConfidenceMedium
		case webattack.AdminInterfaceProbe:
			sev = model.SeverityLow
		case webattack.Shellshock, webattack.TemplateInjection, webattack.MiddlewareBypass, webattack.AuthBypassWebshell:
			sev = model.SeverityHigh
		case webattack.ASPNetCodeInjection:
			sev = model.SeverityHigh
			conf = model.ConfidenceMedium
			if any2xx {
				conf = model.ConfidenceHigh
			}
		case webattack.CrossSiteScripting:
			if any2xx || len(reqs) >= 3 {
				sev = model.SeverityHigh
			}
		case webattack.WebShell, webattack.PathTraversal, webattack.CommandInjection, webattack.PHPCGIExploit:
			if any2xx {
				sev = model.SeverityHigh
			}
		case webattack.CredentialStuffing:
			conf = model.ConfidenceMedium
			if len(reqs) >= 15 {
				sev = model.SeverityHigh
			}
		case webattack.RESTBatchAbuse:
			if len(reqs) >= 2 || len(catsBySource[[3]string{k.host, k.artifact, k.src}]) >= 2 {
				sev = model.SeverityHigh
				conf = model.ConfidenceMedium
			}
		}
		if len(reqs) >= 5 || len(catsBySource[[3]string{k.host, k.artifact, k.src}]) >= 2 {
			if conf == model.ConfidenceLow {
				conf = model.ConfidenceMedium
			}
		}
		title := fmt.Sprintf("%d web requests resembling %s from %s", len(reqs), webattack.Label(k.category), orDash(k.src))
		desc := fmt.Sprintf(
			"Source %s sent %d request(s) to host %s between %s and %s whose %s resembles %s. Answers: %s. Example: %s. "+
				"A request of this shape is an attempt. The access log records the status the server returned, not what the "+
				"application did with the request: a 2xx answer does not prove the attack worked, and a 4xx answer does not "+
				"prove it failed. Counts are for this one log; another log may also record the same request, and the two counts are not added.",
			orDash(k.src), len(reqs), orDash(k.host), fmtTime(reqs[0].Timestamp), fmtTime(reqs[len(reqs)-1].Timestamp),
			whatWasRead(k.category), webattack.Label(k.category), statusSummary(status), clipText(reqs[0].Extra["uri"], 160))
		f := newFinding(reqs[0].CaseID, r.ID(), title, sev, conf, desc,
			webattack.Techniques(k.category), capEvents(reqs))
		built = append(built, builtEntry{
			k:     k,
			reqs:  reqs,
			start: reqs[0].Timestamp,
			end:   reqs[len(reqs)-1].Timestamp,
			idx:   len(out),
		})
		out = append(out, f)
	}

	// Deduplicate overlapping web_access_log + network_capture findings for the exact
	// same (caseID, source IP, attack category) within ±15m so wire captures of the
	// same web attack corroborate the host access-log finding instead of emitting a
	// duplicate card. Distinct server logs (e.g. container_log + grafana_log) remain separate.
	sevRank := func(s string) int {
		switch s {
		case model.SeverityCritical:
			return 4
		case model.SeverityHigh:
			return 3
		case model.SeverityMedium:
			return 2
		default:
			return 1
		}
	}
	const pcapOverlapSlack = 15 * time.Minute
	suppressed := map[int]bool{}
	for _, netEntry := range built {
		if netEntry.k.artifact != model.ArtifactNetworkCapture {
			continue
		}
		netCase := netEntry.reqs[0].CaseID
		for _, logEntry := range built {
			if logEntry.k.artifact != model.ArtifactWebAccessLog {
				continue
			}
			if logEntry.reqs[0].CaseID != netCase || logEntry.k.src != netEntry.k.src || logEntry.k.category != netEntry.k.category {
				continue
			}
			overlaps := netEntry.start.IsZero() || logEntry.start.IsZero() ||
				(!netEntry.end.Add(pcapOverlapSlack).Before(logEntry.start) && !logEntry.end.Add(pcapOverlapSlack).Before(netEntry.start))
			if !overlaps {
				continue
			}
			suppressed[netEntry.idx] = true
			target := &out[logEntry.idx]
			netF := out[netEntry.idx]
			if sevRank(netF.Severity) > sevRank(target.Severity) {
				target.Severity = netF.Severity
			}
			if target.Confidence == model.ConfidenceLow {
				target.Confidence = model.ConfidenceMedium
			}
			if !strings.Contains(target.Description, "Corroborated by network packet capture") {
				target.Description += fmt.Sprintf(" Corroborated by network packet capture telemetry (%d wire request(s) from %s).", len(netEntry.reqs), orDash(netEntry.k.src))
			}
			seenIDs := map[string]bool{}
			for _, id := range target.SupportingEvents {
				seenIDs[id] = true
			}
			added := 0
			for _, id := range netF.SupportingEvents {
				if seenIDs[id] || added >= 5 {
					continue
				}
				seenIDs[id] = true
				target.SupportingEvents = append(target.SupportingEvents, id)
				added++
			}
			break
		}
	}
	if len(suppressed) > 0 {
		filtered := make([]model.Finding, 0, len(out)-len(suppressed))
		for i, f := range out {
			if !suppressed[i] {
				filtered = append(filtered, f)
			}
		}
		out = filtered
	}
	return out
}

func webExtraFields(extra map[string]string) []string {
	if len(extra) == 0 {
		return nil
	}
	var out []string
	for _, k := range []string{"trailing_fields", "request_line", "headers", "x_middleware_subrequest", "x-middleware-subrequest"} {
		if v := extra[k]; v != "" {
			out = append(out, v)
		}
	}
	var customKeys []string
	for k, v := range extra {
		if v == "" {
			continue
		}
		lk := strings.ToLower(k)
		if lk == "trailing_fields" || lk == "request_line" || lk == "headers" || lk == "x_middleware_subrequest" || lk == "x-middleware-subrequest" {
			continue
		}
		if strings.Contains(lk, "header") || strings.Contains(lk, "middleware") {
			customKeys = append(customKeys, k)
		}
	}
	sort.Strings(customKeys)
	for _, k := range customKeys {
		out = append(out, k+": "+extra[k])
	}
	return out
}

func whatWasRead(category string) string {
	switch category {
	case webattack.Scanner:
		return "user agent"
	case webattack.Shellshock, webattack.TemplateInjection, webattack.MiddlewareBypass, webattack.CrossSiteScripting:
		return "URL or request headers"
	default:
		return "URL"
	}
}

func statusClass(s string) string {
	if len(s) == 3 {
		return s[:1] + "xx"
	}
	return "no status"
}

func statusSummary(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + strconv.Itoa(m[k])
	}
	return strings.Join(parts, ", ")
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ---------- Account and group changes ----------

type accountChangeObserved struct{}

func (accountChangeObserved) ID() string { return "account-change-observed" }

func (accountChangeObserved) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventAccountChange}}
}

var privilegedGroupNames = map[string]bool{
	"administrators": true, "domain admins": true, "enterprise admins": true, "schema admins": true,
	"remote desktop users": true, "backup operators": true, "account operators": true,
	"sudo": true, "wheel": true, "admin": true, "root": true, "adm": true, "docker": true, "lxd": true,
}

// isServiceAccount reports a Linux account that looks created by a package:
// no login shell and an id in the system range. Package installs create
// these routinely, and reporting each would bury the accounts a person made.
func isServiceAccount(e model.Event) bool {
	shell := e.Extra["shell"]
	if shell == "" {
		return false
	}
	noLogin := strings.HasSuffix(shell, "/nologin") || strings.HasSuffix(shell, "/false")
	uid, err := strconv.Atoi(e.Extra["uid"])
	return noLogin && err == nil && uid > 0 && uid < 1000
}

func (r accountChangeObserved) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventAccountChange) {
		action, name := e.Extra["action"], e.Extra["object_name"]
		var title, desc string
		sev, conf := model.SeverityLow, model.ConfidenceMedium
		var tech []string
		switch action {
		case "user_created":
			// Package-created service accounts and Windows computer
			// accounts (a trailing $, created whenever a machine joins a
			// domain) are routine and would bury the accounts a person made.
			if isServiceAccount(e) || strings.HasSuffix(name, "$") {
				continue
			}
			title = fmt.Sprintf("Local account created: %s", orDash(name))
			desc = fmt.Sprintf("The system recorded the creation of local account %q on host %s", name, orDash(e.Host))
			tech = []string{"T1136.001"}
			if e.Extra["uid"] == "0" {
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
				desc += " with user id 0, which gives it root's rights"
			}
		case "group_member_added":
			group, member := name, e.Extra["member"]
			if !privilegedGroupNames[strings.ToLower(group)] {
				continue
			}
			sev = model.SeverityHigh
			title = fmt.Sprintf("Account added to privileged group %s: %s", group, orDash(member))
			desc = fmt.Sprintf("The system recorded %q being added to group %q on host %s, a group that grants administrative power or remote access", member, group, orDash(e.Host))
			tech = []string{"T1098"}
		case "local_group_enumerated":
			// Security 4799 (local group membership enumeration) is routinely
			// emitted by system processes such as lsass.exe, svchost.exe, and
			// dfsrs.exe; it is not an account/group modification and must not
			// generate account-change findings.
			continue
		default:
			continue
		}
		who := ""
		if e.User != "" {
			who = fmt.Sprintf(" by %q", e.User)
		}
		desc += who + ". The record shows the change was applied. It does not show who was entitled to request it; package installs and administrators create accounts routinely, so this is a lead to compare with what was expected on the host."
		out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, tech, []model.Event{e}))
	}
	return out
}

// ---------- Database service warnings ----------

type databaseInsecureAccount struct{}

func (databaseInsecureAccount) ID() string { return "database-insecure-account" }

func (databaseInsecureAccount) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventServiceMessage}}
}

func (r databaseInsecureAccount) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	for _, e := range byType(events, model.EventServiceMessage) {
		if e.Extra["category"] == "database_insecure_account" {
			byHost[e.Host] = append(byHost[e.Host], e)
		}
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var out []model.Finding
	for _, h := range hosts {
		ev := byHost[h]
		sort.SliceStable(ev, func(i, j int) bool {
			if ev[i].SourceFileID != ev[j].SourceFileID {
				return ev[i].SourceFileID < ev[j].SourceFileID
			}
			return lineOf(ev[i]) < lineOf(ev[j])
		})
		title := fmt.Sprintf("Database server reported administrator accounts without a password (%d times)", len(ev))
		desc := fmt.Sprintf(
			"On host %s the database server's own start-up check logged %d time(s) that administrator accounts have no password, "+
				"first as %q. An administrator account with no password lets anyone who can reach the database log in as an "+
				"administrator. The warning shows the weakness was present when the check ran. It does not show that anyone used "+
				"it, and the log carries no year, so how long it lasted is read from the number of warnings, not a date.",
			orDash(h), len(ev), ev[0].Extra["message"])
		out = append(out, newFinding(ev[0].CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1078.001"}, capEvents(ev)))
	}
	return out
}

func lineOf(e model.Event) int {
	n, _ := strconv.Atoi(e.Extra[partialtime.KeyLine])
	return n
}

// ---------- Firewall, persistence and account commands ----------

type systemChangeCommand struct{}

func (systemChangeCommand) ID() string { return "system-change-command" }

func (systemChangeCommand) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventProcessCreate, model.EventPowerShellScript, model.EventPowerShellHistoryCommand,
		model.EventBashHistoryCommand, model.EventSudoCommand, model.EventScheduledJobRun, model.EventMemoryConsole,
	}}
}

func sevRank(s string) int {
	switch s {
	case cmdsem.High:
		return 3
	case cmdsem.Medium:
		return 2
	}
	return 1
}

// commandBasis says what the event type proves about the command, which is
// the whole difference in confidence between sources.
func commandBasis(eventType string) (basis string, conf string) {
	switch eventType {
	case model.EventSudoCommand:
		return "sudo authorised the command; the log does not show that it ran or succeeded", model.ConfidenceLow
	case model.EventBashHistoryCommand, model.EventPowerShellHistoryCommand:
		return "the shell history records the command; it does not show that it ran or succeeded", model.ConfidenceLow
	case model.EventPowerShellScript:
		return "the PowerShell script record contains the command; it does not show that the change took effect", model.ConfidenceMedium
	case model.EventScheduledJobRun:
		return "cron started the job; the log does not show its result", model.ConfidenceLow
	case model.EventMemoryConsole:
		return "a console still held the command in memory at capture, so it was typed there; the console does not show that it ran, succeeded, or when", model.ConfidenceLow
	default:
		return "the command line of a process that started; the record does not show that the change took effect", model.ConfidenceMedium
	}
}

func (r systemChangeCommand) Evaluate(events []model.Event) []model.Finding {
	type key struct{ host, user, category, actions, evType string }
	type group struct {
		events []model.Event
		sems   []cmdsem.Semantic
	}
	groups := map[key]*group{}
	for _, e := range events {
		switch e.EventType {
		case model.EventProcessCreate, model.EventPowerShellScript, model.EventPowerShellHistoryCommand,
			model.EventBashHistoryCommand, model.EventSudoCommand, model.EventScheduledJobRun, model.EventMemoryConsole:
		default:
			continue
		}
		sems := filterUnevaluatedPSTemplateSemantics(cmdsem.Analyze(e.CommandLine), e.CommandLine)
		if len(sems) == 0 {
			continue
		}
		byCat := map[string][]cmdsem.Semantic{}
		for _, s := range sems {
			byCat[s.Category] = append(byCat[s.Category], s)
		}
		for cat, ss := range byCat {
			acts := make([]string, len(ss))
			for i, s := range ss {
				acts[i] = s.Action
			}
			sort.Strings(acts)
			k := key{e.Host, e.User, cat, strings.Join(acts, "+"), e.EventType}
			g := groups[k]
			if g == nil {
				g = &group{sems: ss}
				groups[k] = g
			}
			g.events = append(g.events, e)
		}
	}
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.host != b.host {
			return a.host < b.host
		}
		if a.user != b.user {
			return a.user < b.user
		}
		if a.category != b.category {
			return a.category < b.category
		}
		if a.actions != b.actions {
			return a.actions < b.actions
		}
		return a.evType < b.evType
	})
	catTitle := map[string]string{cmdsem.Firewall: "Firewall change", cmdsem.Persistence: "Persistence mechanism", cmdsem.Account: "Account change"}
	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		worst := cmdsem.Low
		techSet := map[string]bool{}
		var details []string
		for _, s := range g.sems {
			if sevRank(s.Severity) > sevRank(worst) {
				worst = s.Severity
			}
			techSet[s.Technique] = true
			details = append(details, s.Detail)
		}
		var tech []string
		for t := range techSet {
			tech = append(tech, t)
		}
		sort.Strings(tech)
		sev := model.SeverityLow
		switch worst {
		case cmdsem.High:
			sev = model.SeverityHigh
		case cmdsem.Medium:
			sev = model.SeverityMedium
		}
		basis, conf := commandBasis(k.evType)
		first := g.events[0]
		times := ""
		if !first.Timestamp.IsZero() {
			times = fmt.Sprintf(" first at %s", fmtTime(first.Timestamp))
		} else if st := first.Extra[partialtime.KeyStamp]; st != "" {
			times = fmt.Sprintf(" first at %q (no year in the log)", st)
		}
		title := fmt.Sprintf("%s command evidence; intended effect: %q", catTitle[k.category], strings.Join(details, "; "))
		if n := len(g.events); n > 1 {
			title += fmt.Sprintf(" (x%d)", n)
		}
		desc := fmt.Sprintf(
			"Command evidence associated with account %q on host %s has the intended effect %q, seen %d time(s)%s. Command: %s. Evidence basis: %s. This evidence alone does not prove the change took effect. "+
				"Administrators make these changes as routinely as attackers do, so this is a lead to compare with what was "+
				"authorised on the host.",
			orDash(k.user), orDash(k.host), strings.ToLower(strings.Join(details, "; ")), len(g.events), times,
			clipText(cmdsem.Redact(first.CommandLine), 240), basis)
		out = append(out, newFinding(first.CaseID, r.ID(), title, sev, conf, desc, tech, capEvents(g.events)))
	}
	return out
}

var (
	// Matches unevaluated PowerShell variables ($member, $group, $user, ${name})
	// while never matching Windows computer accounts that end with a trailing '$'
	// such as SRV-DB-01$.
	psTemplateVarInDetailRe = regexp.MustCompile(`(?:^|[\s"'(:])\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)`)
	psLocalUserTemplateRe   = regexp.MustCompile(`(?i)\b(?:New|Set)-LocalUser\b[^\r\n;|&]*-Name\s+["']?\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)`)
)

// filterUnevaluatedPSTemplateSemantics drops semantics whose extracted targets
// are unevaluated PowerShell script template variables (e.g. "Added $member to
// group $group" or "Local account added: $user") rather than concrete account
// or system changes.
func filterUnevaluatedPSTemplateSemantics(sems []cmdsem.Semantic, cmdline string) []cmdsem.Semantic {
	if len(sems) == 0 {
		return nil
	}
	out := make([]cmdsem.Semantic, 0, len(sems))
	for _, s := range sems {
		if psTemplateVarInDetailRe.MatchString(s.Detail) {
			continue
		}
		if s.Category == cmdsem.Account && s.Action == "user_added" &&
			strings.Contains(s.Detail, "(PowerShell)") && psLocalUserTemplateRe.MatchString(cmdline) {
			continue
		}
		out = append(out, s)
	}
	return out
}
