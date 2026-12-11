package detect

// Wave 15 enterprise DFIR detection rules covering Windows system clock
// manipulation (Security 4616 / Kernel-General 1) and network port-knocking
// sequences followed by established high-port sessions.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

func dfirGapWave15Rules() []Rule {
	return []Rule{
		windowsSystemTimeTamperingRule{},
		networkPortKnockingSequenceRule{},
	}
}

// ---------- Rule 1: Windows System Clock Manipulation (T1070.006) ----------

type windowsSystemTimeTamperingRule struct{}

func (windowsSystemTimeTamperingRule) ID() string { return "windows-system-time-tampering" }

func (windowsSystemTimeTamperingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventSystemTimeChanged}}
}

var benignTimeSyncProcs = map[string]bool{
	"svchost.exe":     true,
	"w32tm.exe":       true,
	"lsass.exe":       true,
	"services.exe":    true,
	"ntoskrnl.exe":    true,
	"system":          true,
	"vmtoolsd.exe":    true,
	"vboxservice.exe": true,
	"qemu-ga.exe":     true,
	"timebroker":      true,
}

var scriptingOrShellTimeProcs = map[string]bool{
	"powershell.exe": true,
	"pwsh.exe":       true,
	"cmd.exe":        true,
	"wscript.exe":    true,
	"cscript.exe":    true,
	"mshta.exe":      true,
	"rundll32.exe":   true,
	"python.exe":     true,
	"python3.exe":    true,
	"perl.exe":       true,
	"bash.exe":       true,
}

func isUserWritableTimeProcPath(p string) bool {
	lo := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if lo == "" {
		return false
	}
	for _, frag := range []string{"/users/", "/temp/", "/tmp/", "/appdata/", "/programdata/", "/public/"} {
		if strings.Contains(lo, frag) {
			return true
		}
	}
	return false
}

func parseTimeDeltaSeconds(prevStr, newStr string) (float64, bool) {
	prevStr = strings.TrimSpace(prevStr)
	newStr = strings.TrimSpace(newStr)
	if prevStr == "" || newStr == "" {
		return 0, false
	}
	layouts := []string{time.RFC3339Nano, time.RFC3339}
	var tPrev, tNew time.Time
	var ok1, ok2 bool
	for _, l := range layouts {
		if !ok1 {
			if t, err := time.Parse(l, prevStr); err == nil {
				tPrev, ok1 = t, true
			}
		}
		if !ok2 {
			if t, err := time.Parse(l, newStr); err == nil {
				tNew, ok2 = t, true
			}
		}
	}
	if !ok1 || !ok2 {
		return 0, false
	}
	delta := tNew.Sub(tPrev).Seconds()
	if delta < 0 {
		delta = -delta
	}
	return delta, true
}

func (r windowsSystemTimeTamperingRule) Evaluate(events []model.Event) []model.Finding {
	type grpKey struct {
		host string
		proc string
		user string
	}
	type grp struct {
		host      string
		proc      string
		procPath  string
		user      string
		events    []model.Event
		maxDeltaS float64
		scripting bool
		writable  bool
	}
	groups := make(map[grpKey]*grp)

	for _, e := range byType(events, model.EventSystemTimeChanged) {
		proc := strings.ToLower(strings.TrimSpace(e.ProcessName))
		if proc == "" && e.ProcessPath != "" {
			norm := strings.ReplaceAll(strings.TrimSpace(e.ProcessPath), `\`, "/")
			if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
				proc = strings.ToLower(norm[idx+1:])
			} else {
				proc = strings.ToLower(norm)
			}
		}
		// Skip Kernel-General 1 records without process attribution unless
		// accompanied by Security 4616 (prevents routine NTP/hypervisor noise).
		if proc == "" && e.EventID == 1 {
			continue
		}
		if benignTimeSyncProcs[proc] {
			continue
		}

		k := grpKey{
			host: strings.ToLower(strings.TrimSpace(e.Host)),
			proc: proc,
			user: strings.ToLower(strings.TrimSpace(e.User)),
		}
		g := groups[k]
		if g == nil {
			g = &grp{
				host:      e.Host,
				proc:      firstNonEmptyStr(e.ProcessName, proc, "unknown"),
				procPath:  e.ProcessPath,
				user:      e.User,
				scripting: scriptingOrShellTimeProcs[proc],
				writable:  isUserWritableTimeProcPath(e.ProcessPath),
			}
			groups[k] = g
		}
		if g.procPath == "" && e.ProcessPath != "" {
			g.procPath = e.ProcessPath
			g.writable = g.writable || isUserWritableTimeProcPath(e.ProcessPath)
		}
		if delta, ok := parseTimeDeltaSeconds(e.Extra["previous_time"], e.Extra["new_time"]); ok && delta > g.maxDeltaS {
			g.maxDeltaS = delta
		}
		g.events = append(g.events, e)
	}

	keys := make([]grpKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		if keys[i].proc != keys[j].proc {
			return keys[i].proc < keys[j].proc
		}
		return keys[i].user < keys[j].user
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})

		rapidBurst := len(g.events) >= 5
		largeShift := g.maxDeltaS > 60
		if !g.scripting && !g.writable && !rapidBurst && !largeShift {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		var reasons []string
		if g.scripting {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			reasons = append(reasons, fmt.Sprintf("scripting/shell process %s", g.proc))
		}
		if g.writable {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			reasons = append(reasons, fmt.Sprintf("user-writable binary path %s", g.procPath))
		}
		if rapidBurst {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			reasons = append(reasons, fmt.Sprintf("rapid burst of %d clock changes", len(g.events)))
		}
		if largeShift {
			reasons = append(reasons, fmt.Sprintf("max clock jump %.0fs", g.maxDeltaS))
		}

		first := g.events[0]
		title := fmt.Sprintf("Suspicious Windows system clock modification by %s (%d event(s))", g.proc, len(g.events))
		desc := fmt.Sprintf("Process %s (user %s, host %s) modified the Windows system clock %d time(s): %s. Repeated or script-driven system time changes are commonly used to manipulate log/file timestamps or evade time-based controls (T1070.006).", g.proc, orUnknown(g.user), orUnknown(g.host), len(g.events), strings.Join(reasons, "; "))
		out = append(out, newFinding(
			first.CaseID, r.ID(), title, sev, conf,
			desc, []string{"T1070.006"}, capEvents(g.events),
		))
	}
	return out
}

// ---------- Rule 2: Network Port-Knocking Sequence (T1205.001) ----------

type networkPortKnockingSequenceRule struct{}

func (networkPortKnockingSequenceRule) ID() string { return "network-port-knocking-sequence" }

func (networkPortKnockingSequenceRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

func (r networkPortKnockingSequenceRule) Evaluate(events []model.Event) []model.Finding {
	type pairKey struct {
		src string
		dst string
	}
	type connObs struct {
		ev          model.Event
		port        int
		established bool
		probe       bool
	}

	byPair := make(map[pairKey][]connObs)
	for _, e := range byType(events, model.EventNetworkConnection) {
		if e.Timestamp.IsZero() {
			continue
		}
		src := strings.TrimSpace(e.NetworkSource)
		dst := strings.TrimSpace(e.NetworkDest)
		port := e.NetworkDestPort
		if src == "" || dst == "" || port <= 0 {
			continue
		}
		// Skip per-session child rows when parent conversation exists, unless
		// only session rows carry established state.
		estCount, _ := strconv.Atoi(e.Extra["established"])
		isSessionRow := e.Extra["session"] == "true"
		if isSessionRow {
			continue
		}
		pktsToSrv, _ := strconv.ParseUint(e.Extra["packets_to_server"], 10, 64)
		bytesToSrv, _ := strconv.ParseUint(e.Extra["bytes_to_server"], 10, 64)
		bytesToCli, _ := strconv.ParseUint(e.Extra["bytes_to_client"], 10, 64)
		proto := strings.ToLower(strings.TrimSpace(e.Extra["protocol"]))
		if proto != "" && proto != "tcp" && proto != "udp" {
			continue
		}

		isEstablished := estCount > 0 || bytesToSrv > 0 || bytesToCli > 0 || e.Extra["application"] != ""
		isProbe := !isEstablished && bytesToSrv == 0 && bytesToCli == 0 && pktsToSrv > 0 && pktsToSrv <= 3

		pk := pairKey{src: src, dst: dst}
		byPair[pk] = append(byPair[pk], connObs{
			ev:          e,
			port:        port,
			established: isEstablished,
			probe:       isProbe,
		})
	}

	keys := make([]pairKey, 0, len(byPair))
	for k := range byPair {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].src != keys[j].src {
			return keys[i].src < keys[j].src
		}
		return keys[i].dst < keys[j].dst
	})

	var out []model.Finding
	for _, pk := range keys {
		obs := byPair[pk]
		sort.SliceStable(obs, func(i, j int) bool {
			if !obs[i].ev.Timestamp.Equal(obs[j].ev.Timestamp) {
				return obs[i].ev.Timestamp.Before(obs[j].ev.Timestamp)
			}
			return obs[i].ev.ID < obs[j].ev.ID
		})

		// Count total distinct unestablished probe ports for this pair to
		// suppress broad port scans (> 25 probe ports).
		allProbePorts := make(map[int]bool)
		for _, o := range obs {
			if o.probe {
				allProbePorts[o.port] = true
			}
		}
		if len(allProbePorts) < 3 || len(allProbePorts) > 25 {
			continue
		}

		// Look for an established session on a non-standard / high port (>= 1024
		// or FTP/SSH/Telnet) preceded within 15s by >= 3 distinct probe ports
		// in a tight <= 20s knock window.
		emittedForPair := false
		for idx, est := range obs {
			if emittedForPair {
				break
			}
			if !est.established {
				continue
			}
			if est.port < 1024 && est.port != 21 && est.port != 22 && est.port != 23 {
				continue
			}

			var knocks []connObs
			seenKnockPort := make(map[int]bool)
			for j := idx - 1; j >= 0; j-- {
				cand := obs[j]
				if !cand.probe || cand.port == est.port {
					continue
				}
				gap := est.ev.Timestamp.Sub(cand.ev.Timestamp)
				if gap < 0 {
					continue
				}
				if gap > 20*time.Second {
					break
				}
				if !seenKnockPort[cand.port] {
					seenKnockPort[cand.port] = true
					knocks = append(knocks, cand)
				}
			}
			if len(knocks) < 3 || len(knocks) > 10 {
				continue
			}
			// Reverse knocks back into chronological order.
			for l, rIdx := 0, len(knocks)-1; l < rIdx; l, rIdx = l+1, rIdx-1 {
				knocks[l], knocks[rIdx] = knocks[rIdx], knocks[l]
			}
			lastKnock := knocks[len(knocks)-1]
			if est.ev.Timestamp.Sub(lastKnock.ev.Timestamp) > 15*time.Second {
				continue
			}

			portStrs := make([]string, 0, len(knocks))
			evList := make([]model.Event, 0, len(knocks)+1)
			for _, kn := range knocks {
				portStrs = append(portStrs, strconv.Itoa(kn.port))
				evList = append(evList, kn.ev)
			}
			evList = append(evList, est.ev)

			appLabel := firstNonEmptyStr(est.ev.Extra["application"], "tcp")
			title := fmt.Sprintf("Port-knocking sequence (%s) unlocked %s:%d (%s)", strings.Join(portStrs, " -> "), pk.dst, est.port, appLabel)
			desc := fmt.Sprintf("Source %s sent unestablished probe packets to %d distinct ports (%s) on %s within %.1fs, followed %.1fs later by an established %s session to port %d. This sequence is consistent with port knocking (T1205.001) used to open a concealed service or backdoor.", pk.src, len(knocks), strings.Join(portStrs, ", "), pk.dst, lastKnock.ev.Timestamp.Sub(knocks[0].ev.Timestamp).Seconds(), est.ev.Timestamp.Sub(lastKnock.ev.Timestamp).Seconds(), appLabel, est.port)
			out = append(out, newFinding(
				est.ev.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1205.001"}, capEvents(evList),
			))
			emittedForPair = true
		}
	}
	return out
}
