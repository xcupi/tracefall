package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func windowsWave5Rules() []Rule {
	return []Rule{
		rmmRemoteAccessActivityRule{},
		windowsAppCompatCustomShimRule{},
	}
}

// ---------- Rule 1: rmm-remote-access-activity ----------

type rmmRemoteAccessActivityRule struct{}

func (rmmRemoteAccessActivityRule) ID() string { return "rmm-remote-access-activity" }

func (rmmRemoteAccessActivityRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventRMMSession}}
}

func (r rmmRemoteAccessActivityRule) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		tool       string
		remote     string
		user       string
		caseID     string
		events     []model.Event
		actions    map[string]bool
		elevated   bool
		hasHighAct bool
	}

	groups := make(map[string]*group)
	var keys []string

	for _, e := range byType(events, model.EventRMMSession) {
		dir := strings.ToLower(e.Extra["rmm_direction"])
		act := strings.ToLower(e.Extra["rmm_action"])
		elev := e.Extra["rmm_elevated"] == "true"

		// Focus on incoming sessions or high-impact actions (file transfer, remote command, elevation).
		isHighAct := act == "file_transfer" || act == "remote_command" || act == "elevation" || elev
		if dir == "outgoing" && !isHighAct {
			continue
		}
		if act == "session_end" && !isHighAct {
			continue
		}

		tool := strings.ToLower(e.Extra["rmm_tool"])
		if tool == "" {
			tool = "rmm"
		}
		remote := strings.TrimSpace(e.Extra["remote_id"])
		if remote == "" {
			remote = strings.TrimSpace(e.NetworkSource)
		}
		if remote == "" {
			remote = strings.TrimSpace(e.Extra["rmm_display_name"])
		}
		if remote == "" {
			remote = "unknown"
		}
		user := strings.TrimSpace(e.User)

		gk := strings.Join([]string{e.CaseID, tool, strings.ToLower(remote), strings.ToLower(user)}, "|")
		g, ok := groups[gk]
		if !ok {
			g = &group{
				tool:    tool,
				remote:  remote,
				user:    user,
				caseID:  e.CaseID,
				actions: make(map[string]bool),
			}
			groups[gk] = g
			keys = append(keys, gk)
		}
		g.events = append(g.events, e)
		if act != "" {
			g.actions[act] = true
		}
		if elev {
			g.elevated = true
		}
		if isHighAct {
			g.hasHighAct = true
		}
	}

	sort.Strings(keys)
	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		techs := []string{"T1219"}
		if g.hasHighAct {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			if g.actions["file_transfer"] {
				techs = append(techs, "T1105")
			}
			if g.actions["remote_command"] {
				techs = append(techs, "T1059")
			}
		}

		actList := make([]string, 0, len(g.actions))
		for a := range g.actions {
			actList = append(actList, a)
		}
		sort.Strings(actList)

		title := fmt.Sprintf("Incoming %s RMM session activity from %s", strings.ToUpper(g.tool), g.remote)
		if g.hasHighAct {
			title = fmt.Sprintf("High-impact %s RMM activity (%s) from %s", strings.ToUpper(g.tool), strings.Join(actList, ", "), g.remote)
		}
		desc := fmt.Sprintf(
			"Observed %d %s RMM session record(s) involving remote peer %q (local user: %s, actions: %s). "+
				"Remote Monitoring & Management tools are routinely abused for interactive hands-on-keyboard access and payload transfer (T1219).",
			len(g.events), g.tool, g.remote, orDash(g.user), strings.Join(actList, ", "))
		findings = append(findings, newFinding(g.caseID, r.ID(), title, sev, conf, desc, techs, g.events))
	}

	return findings
}

// ---------- Rule 2: windows-appcompat-custom-shim ----------

type windowsAppCompatCustomShimRule struct{}

func (windowsAppCompatCustomShimRule) ID() string { return "windows-appcompat-custom-shim" }

func (windowsAppCompatCustomShimRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventAppCompatShim}}
}

func (r windowsAppCompatCustomShimRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventAppCompatShim) {
		if e.Extra["sdb_stock"] == "true" {
			continue
		}
		target := orDash(e.Extra["target_exe"])
		shimName := orDash(e.Extra["shim_name"])
		shimDLL := strings.TrimSpace(e.Extra["shim_dll"])
		sdbPath := orDash(e.Extra["sdb_path"])

		title := fmt.Sprintf("Custom Windows AppCompat shim (%s) targeting %s", shimName, target)
		if shimDLL != "" {
			title = fmt.Sprintf("Custom Windows AppCompat shim (%s -> %s) targeting %s", shimName, shimDLL, target)
		}
		desc := fmt.Sprintf(
			"Non-stock Application Compatibility database %s (DB name: %s, ID: %s) binds shim %q (type: %s, DLL: %s, command line: %s) to executable %s. "+
				"Custom .sdb databases installed via sdbinst.exe provide stealthy DLL injection and execution persistence (T1546.011).",
			sdbPath, orDash(e.Extra["sdb_name"]), orDash(e.Extra["sdb_database_id"]),
			shimName, orDash(e.Extra["shim_type"]), orDash(shimDLL), orDash(e.CommandLine), target)
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1546.011"}, []model.Event{e}))
	}
	return findings
}
