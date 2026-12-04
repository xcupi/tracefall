package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// Wave 6 enterprise DFIR detection rules covering:
// - Cleartext Redis RESP compromise & abuse (rogue replication, MODULE LOAD RCE,
//   CONFIG SET dir/dbfilename file-overwrite persistence, Lua EVAL, FLUSHALL, AUTH brute-force)

func dfirGapWave6Rules() []Rule {
	return []Rule{
		networkRedisAbuseRule{},
	}
}

// ---------- 1. Network Redis Compromise / Abuse (RESP on TCP/6379+) ----------

type networkRedisAbuseRule struct{}

func (networkRedisAbuseRule) ID() string { return "network-redis-abuse" }

func (networkRedisAbuseRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkRedis}}
}

func (r networkRedisAbuseRule) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		caseID string
		srcIP  string
		dstIP  string
		port   int
		evs    []model.Event
	}

	groups := make(map[string]*group)
	var keys []string

	for _, e := range byType(events, model.EventNetworkRedis) {
		src := strings.TrimSpace(e.NetworkSource)
		dst := strings.TrimSpace(e.NetworkDest)
		if src == "" || dst == "" {
			continue
		}
		gk := fmt.Sprintf("%s|%s|%s|%d", e.CaseID, src, dst, e.NetworkDestPort)
		g, ok := groups[gk]
		if !ok {
			g = &group{caseID: e.CaseID, srcIP: src, dstIP: dst, port: e.NetworkDestPort}
			groups[gk] = g
			keys = append(keys, gk)
		}
		g.evs = append(g.evs, e)
	}

	sort.Strings(keys)
	var out []model.Finding

	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.evs, func(i, j int) bool {
			ti, tj := g.evs[i].Timestamp, g.evs[j].Timestamp
			if !ti.IsZero() && !tj.IsZero() && !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return false
		})

		inds := make(map[string]bool)
		cmds := make(map[string]bool)
		authCount := 0
		var supporting []model.Event

		for _, e := range g.evs {
			cmd := strings.ToUpper(strings.TrimSpace(e.Extra["redis_command"]))
			rawInds := strings.ToLower(strings.TrimSpace(e.Extra["redis_indicators"]))
			matchedEvent := false
			for _, tok := range strings.Split(rawInds, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				switch tok {
				case "rogue_replication", "module_load", "module_exec",
					"config_write_path", "persistence_save", "lua_eval",
					"destructive_flush", "ssh_key_write", "cron_write",
					"webshell_write", "acl_modify":
					inds[tok] = true
					matchedEvent = true
				case "auth_attempt":
					authCount++
				}
			}
			if matchedEvent {
				if cmd != "" {
					cmds[cmd] = true
				}
				supporting = append(supporting, e)
			}
		}

		if authCount >= 10 {
			inds["auth_bruteforce"] = true
			cmds["AUTH"] = true
			for _, e := range g.evs {
				if strings.Contains(strings.ToLower(e.Extra["redis_indicators"]), "auth_attempt") {
					supporting = append(supporting, e)
				}
			}
		}

		// Require concrete abuse indicators; routine INFO/PING/CLIENT/SLAVEOF NO ONE
		// or isolated persistence_save alone must not fire.
		hasRCE := inds["module_load"] || inds["module_exec"]
		hasRepl := inds["rogue_replication"]
		hasFileWrite := inds["config_write_path"] || inds["ssh_key_write"] || inds["cron_write"] || inds["webshell_write"]
		hasLua := inds["lua_eval"]
		hasDestructive := inds["destructive_flush"]
		hasACL := inds["acl_modify"]
		hasAuthBrute := inds["auth_bruteforce"]

		if !hasRCE && !hasRepl && !hasFileWrite && !hasLua && !hasDestructive && !hasACL && !hasAuthBrute {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		techSet := map[string]bool{"T1190": true}

		if hasRCE || hasRepl || hasFileWrite {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if (hasRCE && (hasRepl || inds["module_exec"])) ||
			(inds["config_write_path"] && (inds["persistence_save"] || inds["ssh_key_write"] || inds["cron_write"] || inds["webshell_write"])) {
			sev = model.SeverityCritical
			conf = model.ConfidenceHigh
		}

		if hasRCE || hasLua {
			techSet["T1059"] = true
		}
		if hasFileWrite || inds["persistence_save"] {
			techSet["T1505"] = true
		}
		if inds["ssh_key_write"] {
			techSet["T1098.004"] = true
		}
		if inds["cron_write"] {
			techSet["T1053.003"] = true
		}
		if hasDestructive {
			techSet["T1485"] = true
		}
		if hasAuthBrute {
			techSet["T1110"] = true
		}

		indList := sortedKeys(inds)
		cmdList := sortedKeys(cmds)
		techniques := sortedKeys(techSet)

		title := fmt.Sprintf("Redis abuse or remote code execution attempt (%s -> %s:%d)", g.srcIP, g.dstIP, g.port)
		if hasRCE {
			title = fmt.Sprintf("Redis module load / remote code execution (%s -> %s:%d)", g.srcIP, g.dstIP, g.port)
		} else if hasRepl {
			title = fmt.Sprintf("Redis rogue master-replica synchronization (%s -> %s:%d)", g.srcIP, g.dstIP, g.port)
		} else if hasFileWrite {
			title = fmt.Sprintf("Redis CONFIG/key arbitrary file overwrite attempt (%s -> %s:%d)", g.srcIP, g.dstIP, g.port)
		} else if hasAuthBrute {
			title = fmt.Sprintf("Redis AUTH password brute-force (%s -> %s:%d, %d attempts)", g.srcIP, g.dstIP, g.port, authCount)
		}

		desc := fmt.Sprintf(
			"Packet capture recorded high-risk Redis RESP command indicators (%s; commands: %s) from %s to %s:%d (%s). Rogue SLAVEOF/REPLICAOF synchronization, MODULE LOAD shared-object execution, CONFIG SET dir/dbfilename file overwrites, Lua EVAL execution, and AUTH brute-forcing are primary enterprise Redis intrusion vectors.",
			strings.Join(indList, ", "), strings.Join(cmdList, ", "), g.srcIP, g.dstIP, g.port, formatEventsSpan(supporting),
		)

		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc, techniques, capEvents(supporting)))
	}

	return out
}
