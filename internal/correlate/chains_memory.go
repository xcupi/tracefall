package correlate

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

// Shared Memory Wave 5 (M19 & FOR509) event type and correlation type
// constants. Kept local so internal/correlate compiles and tests cleanly
// without cross-package coupling while matching the shared contract byte-for-byte.
const (
	corrEventMemoryFindEvilHit    = "memory_findevil_hit"
	corrEventMemoryHollowing      = "memory_process_hollowing_signal"
	corrEventMemoryUnlinkedModule = "memory_unlinked_module"
	corrEventMemoryVADRegion      = "memory_vad_region"
	corrEventMemoryKernelModule   = "memory_kernel_module"
	corrEventMemoryDriverNoModule = "memory_driver_without_module"
	corrEventMemoryKernelCallback = "memory_kernel_callback"
	corrEventMemoryETWPatch       = "memory_etw_patch"
	corrEventMemorySyscallEvasion = "memory_syscall_evasion"
	corrEventMemoryHandle         = "memory_handle"
	corrEventMemorySkeletonKey    = "memory_skeleton_key"
	corrEventMinidumpSummary      = "minidump_summary"
	corrEventMemoryLinuxProcMap   = "memory_linux_proc_map"
	corrEventMemoryLinuxEBPF      = "memory_linux_ebpf"
	corrEventMemoryLinuxMalfind   = "memory_linux_malfind"

	// 5 three-way memory/cross-domain correlation chain types.
	corrMemoryInjectionToC2  = "memory_injection_to_c2_chain"
	corrBYOVDEDRBlinding     = "byovd_edr_blinding_chain"
	corrLSASSCredToLateral   = "lsass_credential_theft_to_lateral_chain"
	corrLinuxFilelessImplant = "linux_fileless_implant_chain"
	corrCloudToMemory        = "cloud_control_plane_to_memory_chain"

	maxMemoryChainsPerType = 50
	maxMemoryChainEventIDs = 25

	memInjectionC2Window  = 30 * time.Minute
	memBYOVDServiceWindow = 24 * time.Hour
	memLSASSLeadWindow    = 15 * time.Minute
	memLSASSFollowWindow  = 4 * time.Hour
	memCloudLeadWindow    = 5 * time.Minute
	memCloudFollowWindow  = 2 * time.Hour
)

// knownBYOVDDrivers is a compact lookup of top Bring-Your-Own-Vulnerable-Driver
// basenames used to anchor 3-way BYOVD EDR-blinding correlations.
var knownBYOVDDrivers = map[string]bool{
	"rtcore64.sys":       true,
	"dbutil_2_3.sys":     true,
	"iqvw64e.sys":        true,
	"procexp152.sys":     true,
	"gdrv.sys":           true,
	"asrdrv106.sys":      true,
	"zam64.sys":          true,
	"truesight.sys":      true,
	"mhyprot2.sys":       true,
	"ene.sys":            true,
	"cpuz141.sys":        true,
	"kprocesshacker.sys": true,
	"viragt64.sys":       true,
	"winring0x64.sys":    true,
	"echo_driver.sys":    true,
	"aswarpot.sys":       true,
	"dbutildrv2.sys":     true,
	"zamguard64.sys":     true,
	"capcom.sys":         true,
	"dsefix.sys":         true,
}

// BuildMemoryThreeWayChains builds five deterministic, bounded multi-layer
// correlation chains joining memory forensics, disk/host logs, network sensor
// telemetry, and cloud control-plane audit logs:
//
//  1. memory_injection_to_c2_chain
//  2. byovd_edr_blinding_chain
//  3. lsass_credential_theft_to_lateral_chain
//  4. linux_fileless_implant_chain
//  5. cloud_control_plane_to_memory_chain (FOR509)
//
// Every emitted correlation states its exact attribution and time/host/IP pivot
// basis, never invents missing evidence, and never mutates the input slice.
func BuildMemoryThreeWayChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	if len(events) == 0 {
		return nil
	}
	var out []model.Correlation
	out = append(out, buildMemoryInjectionToC2Chains(caseID, events, reg)...)
	out = append(out, buildBYOVDEDRBlindingChains(caseID, events, reg)...)
	out = append(out, buildLSASSCredToLateralChains(caseID, events, reg)...)
	out = append(out, buildLinuxFilelessImplantChains(caseID, events, reg)...)
	out = append(out, buildCloudControlPlaneToMemoryChains(caseID, events, reg)...)
	return out
}

// ---------- Shared deterministic builder & helpers ----------

type memCorrGroup struct {
	key       string
	title     string
	desc      string
	events    []model.Event
	seenIDs   map[string]bool
	firstSeen time.Time
	lastSeen  time.Time
}

func (g *memCorrGroup) add(evs ...model.Event) {
	for _, ev := range evs {
		if ev.ID == "" || g.seenIDs[ev.ID] {
			continue
		}
		g.seenIDs[ev.ID] = true
		g.events = append(g.events, ev)
		if !ev.Timestamp.IsZero() {
			if g.firstSeen.IsZero() || ev.Timestamp.Before(g.firstSeen) {
				g.firstSeen = ev.Timestamp
			}
			if g.lastSeen.IsZero() || ev.Timestamp.After(g.lastSeen) {
				g.lastSeen = ev.Timestamp
			}
		}
	}
}

func finalizeMemCorrGroups(caseID, corrType string, groups map[string]*memCorrGroup) []model.Correlation {
	if len(groups) == 0 {
		return nil
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]model.Correlation, 0, len(keys))
	for _, k := range keys {
		if len(out) >= maxMemoryChainsPerType {
			break
		}
		g := groups[k]
		if len(g.events) < 2 {
			continue
		}
		// Order member events chronologically (dated first by time, undated after) then by ID.
		sortedEvs := make([]model.Event, len(g.events))
		copy(sortedEvs, g.events)
		sort.SliceStable(sortedEvs, func(i, j int) bool {
			ai, aj := sortedEvs[i], sortedEvs[j]
			if ai.Timestamp.IsZero() != aj.Timestamp.IsZero() {
				return !ai.Timestamp.IsZero()
			}
			if !ai.Timestamp.Equal(aj.Timestamp) {
				return ai.Timestamp.Before(aj.Timestamp)
			}
			return ai.ID < aj.ID
		})
		limit := len(sortedEvs)
		if limit > maxMemoryChainEventIDs {
			limit = maxMemoryChainEventIDs
		}
		ids := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			ids = append(ids, sortedEvs[i].ID)
		}
		out = append(out, model.Correlation{
			CaseID:      caseID,
			Type:        corrType,
			Title:       g.title,
			Description: g.desc,
			EventIDs:    ids,
			FirstSeen:   g.firstSeen,
			LastSeen:    g.lastSeen,
		})
	}
	return out
}

func fmtCorrTime(t time.Time) string {
	if t.IsZero() {
		return "unknown time"
	}
	return t.UTC().Format(time.RFC3339)
}

func truncateCorr(s string, max int) string {
	if len(s) <= max || max <= 3 {
		return s
	}
	return s[:max-3] + "..."
}

func isMemorySourced(e model.Event) bool {
	if strings.EqualFold(strings.TrimSpace(e.Extra["evidence_kind"]), "memory") {
		return true
	}
	if e.ArtifactType == model.ArtifactMemoryAnalysis {
		return true
	}
	return false
}

func memEventPID(e model.Event) int64 {
	if e.PID > 0 {
		return e.PID
	}
	if raw := strings.TrimSpace(e.Extra["pid"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 0, 64); err == nil && v > 0 {
			return v
		}
	}
	return 0
}

func memProcDisplay(e model.Event) string {
	return firstNonEmptyStr(e.ProcessName, e.Extra["process"], e.ProcessPath)
}

func corrBaseName(raw string) string {
	s := strings.TrimSpace(strings.Trim(raw, `"`))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func canonicalHostKey(host string, reg *hostid.Registry) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if reg != nil {
		if reg.AmbiguousName(h) {
			return ""
		}
		if id := reg.ByName(h); id != nil && id.Name != "" {
			return shortHost(id.Name)
		}
	}
	return shortHost(h)
}

func memSameHostName(a, b string, reg *hostid.Registry) bool {
	ka := canonicalHostKey(a, reg)
	kb := canonicalHostKey(b, reg)
	return ka != "" && kb != "" && ka == kb
}

func memSameHostOrAcquisition(a, b model.Event, reg *hostid.Registry) (bool, string) {
	if memSameHostName(a.Host, b.Host, reg) {
		return true, fmt.Sprintf("host %s", orDashCorr(a.Host))
	}
	if a.Host == "" && b.Host == "" && a.CollectionID != "" && a.CollectionID == b.CollectionID {
		return true, fmt.Sprintf("acquisition %s", a.CollectionID)
	}
	return false, ""
}

func isNonLoopbackRemoteIP(ip string) (string, netip.Addr, bool) {
	norm := canonicalIP(ip)
	if norm == "" {
		return "", netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(norm)
	if err != nil {
		return "", netip.Addr{}, false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "", netip.Addr{}, false
	}
	return norm, addr, true
}

// sensorSourceConflictsHost returns true only when the sensor source IP
// unambiguously resolves via reg to a different known host than targetHost.
func sensorSourceConflictsHost(sensorSrcIP, targetHost string, reg *hostid.Registry) bool {
	if reg == nil || targetHost == "" {
		return false
	}
	src := canonicalIP(sensorSrcIP)
	if src == "" {
		return false
	}
	res := reg.ByIP(src)
	if res.Identity == nil || res.Ambiguous {
		return false
	}
	return !memSameHostName(res.Identity.Name, targetHost, reg)
}

func memSensorTimeMatches(memTime, sensorTime time.Time, window time.Duration) (bool, string) {
	if memTime.IsZero() {
		return true, "undated memory snapshot"
	}
	if sensorTime.IsZero() {
		return false, ""
	}
	diff := absDur(sensorTime.Sub(memTime))
	if diff > window {
		return false, ""
	}
	return true, fmt.Sprintf("delta %s (within ±%s)", diff.Round(time.Second), window)
}

func parseCorrHexUint64(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if fields := strings.Fields(s); len(fields) > 0 {
		s = fields[0]
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 64)
	return v, err == nil
}

// ---------- Chain 1: memory_injection_to_c2_chain ----------

var highSignalFindEvilInjectionTypes = map[string]bool{
	"PE_INJECT":       true,
	"PE_PATCHED":      true,
	"PROC_HOLLOW":     true,
	"YARA_HIT":        true,
	"SLEEPING_BEACON": true,
}

func isMemoryInjectionAnchor(e model.Event) (string, bool) {
	switch e.EventType {
	case model.EventMemoryInjection:
		return "memory_injection_suspect", true
	case corrEventMemoryHollowing:
		return "memory_process_hollowing_signal", true
	case corrEventMemoryFindEvilHit:
		ft := strings.ToUpper(strings.TrimSpace(e.Extra["findevil_type"]))
		if highSignalFindEvilInjectionTypes[ft] {
			return "FindEvil:" + ft, true
		}
	case corrEventMemoryVADRegion:
		if strings.EqualFold(strings.TrimSpace(e.Extra["vad_anomaly"]), "module_stomping_candidate") {
			return "VAD:module_stomping_candidate", true
		}
	}
	return "", false
}

func buildMemoryInjectionToC2Chains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	type injRec struct {
		ev    model.Event
		label string
		pid   int64
	}
	var (
		injections []injRec
		memSockets []model.Event
		sensorEvs  []model.Event
	)

	for _, e := range events {
		if label, ok := isMemoryInjectionAnchor(e); ok {
			if pid := memEventPID(e); pid > 0 {
				injections = append(injections, injRec{ev: e, label: label, pid: pid})
			}
			continue
		}
		if e.EventType == model.EventNetworkConnection && isMemorySourced(e) {
			if memEventPID(e) > 0 {
				if _, _, ok := isNonLoopbackRemoteIP(e.NetworkDest); ok {
					memSockets = append(memSockets, e)
				}
			}
			continue
		}
		if networkSensorArtifacts[e.ArtifactType] {
			switch e.EventType {
			case model.EventNetworkConnection, model.EventTLSHandshake, model.EventNetworkAlert, model.EventWebRequest:
				if _, _, ok := isNonLoopbackRemoteIP(e.NetworkDest); ok {
					sensorEvs = append(sensorEvs, e)
				}
			}
		}
	}
	if len(injections) == 0 || len(memSockets) == 0 || len(sensorEvs) == 0 {
		return nil
	}

	// Index memory sockets by PID and sensor events by canonical destination IP.
	sockByPID := make(map[int64][]model.Event)
	for _, s := range memSockets {
		p := memEventPID(s)
		sockByPID[p] = append(sockByPID[p], s)
	}
	sensorByDst := make(map[string][]model.Event)
	for _, se := range sensorEvs {
		dst := canonicalIP(se.NetworkDest)
		if dst != "" {
			sensorByDst[dst] = append(sensorByDst[dst], se)
		}
	}

	groups := make(map[string]*memCorrGroup)
	for _, inj := range injections {
		cands := sockByPID[inj.pid]
		if len(cands) == 0 {
			continue
		}
		for _, sock := range cands {
			sameHost, hostBasis := memSameHostOrAcquisition(inj.ev, sock, reg)
			if !sameHost {
				continue
			}
			dstIP, dstAddr, ok := isNonLoopbackRemoteIP(sock.NetworkDest)
			if !ok {
				continue
			}
			matchedSensors := sensorByDst[dstIP]
			if len(matchedSensors) == 0 {
				continue
			}

			memRefTime := sock.Timestamp
			if memRefTime.IsZero() {
				memRefTime = inj.ev.Timestamp
			}
			sockSrc := canonicalIP(sock.NetworkSource)
			hostDisp := firstNonEmptyStr(inj.ev.Host, sock.Host)

			for _, se := range matchedSensors {
				// Require external destination IP unless the network sensor explicitly raised an IDS alert.
				if dstAddr.IsPrivate() && se.EventType != model.EventNetworkAlert {
					continue
				}
				if sensorSourceConflictsHost(se.NetworkSource, hostDisp, reg) {
					continue
				}
				timeOK, timeNote := memSensorTimeMatches(memRefTime, se.Timestamp, memInjectionC2Window)
				if !timeOK {
					continue
				}

				srcAttr := fmt.Sprintf("canonical destination IP %s", dstIP)
				seSrc := canonicalIP(se.NetworkSource)
				if seSrc != "" && sockSrc != "" && seSrc == sockSrc {
					srcAttr += fmt.Sprintf(" and matching source IP %s", seSrc)
				} else if seSrc != "" && reg != nil {
					if res := reg.ByIP(seSrc); res.Identity != nil && !res.Ambiguous && memSameHostName(res.Identity.Name, hostDisp, reg) {
						srcAttr += fmt.Sprintf("; source IP %s attributed to %s via %s", seSrc, res.Identity.Name, res.Basis.Describe())
					}
				}

				procDisp := truncateCorr(cmdsem.Redact(orDashCorr(firstNonEmptyStr(memProcDisplay(inj.ev), memProcDisplay(sock)))), 80)
				hk := firstNonEmptyStr(canonicalHostKey(hostDisp, reg), inj.ev.CollectionID, "unknown")
				gk := fmt.Sprintf("%s|%d|%s", hk, inj.pid, dstIP)

				g := groups[gk]
				if g == nil {
					portStr := ""
					if sock.NetworkDestPort > 0 {
						portStr = fmt.Sprintf(":%d", sock.NetworkDestPort)
					} else if se.NetworkDestPort > 0 {
						portStr = fmt.Sprintf(":%d", se.NetworkDestPort)
					}
					title := fmt.Sprintf("3-way memory injection to C2 chain: %s (PID %d) on %s -> %s%s",
						procDisp, inj.pid, orDashCorr(hostDisp), dstIP, portStr)
					desc := fmt.Sprintf(
						"3-way memory-to-network C2 correlation on %s: (1) memory injection anchor (%s) in %s (PID %d, %s); "+
							"(2) memory-resident active socket for PID %d (%s -> %s%s) matched by %s and PID; "+
							"(3) network sensor telemetry (%s / %s) corroborating external destination %s (%s; %s).",
						hostBasis, inj.label, procDisp, inj.pid, fmtCorrTime(inj.ev.Timestamp),
						inj.pid, orDashCorr(sockSrc), dstIP, portStr, hostBasis,
						se.ArtifactType, se.EventType, dstIP, srcAttr, timeNote)
					if sig := strings.TrimSpace(firstNonEmptyStr(se.Extra["alert_signature"], se.Extra["tls_server_name"])); sig != "" {
						desc += fmt.Sprintf(" Sensor indicator: %q.", truncateCorr(cmdsem.Redact(sig), 120))
					}
					g = &memCorrGroup{key: gk, title: title, desc: desc, seenIDs: make(map[string]bool)}
					groups[gk] = g
				}
				g.add(inj.ev, sock, se)
			}
		}
	}

	return finalizeMemCorrGroups(caseID, corrMemoryInjectionToC2, groups)
}

// ---------- Chain 2: byovd_edr_blinding_chain ----------

func matchBYOVDDriverBase(e model.Event) (string, bool) {
	candidates := []string{
		e.Extra["driver_name"],
		e.Extra["full_dll_name"],
		e.FilePath,
		e.ProcessName,
		e.ProcessPath,
	}
	for _, c := range candidates {
		base := corrBaseName(c)
		if knownBYOVDDrivers[base] {
			return base, true
		}
	}
	return "", false
}

func isAnomalousKernelCallbackForChain(e model.Event) bool {
	mod := strings.TrimSpace(e.Extra["module"])
	modLow := strings.ToLower(mod)
	switch modLow {
	case "", "unknown", "<unknown>", "n/a", "none", "null", "-", "?", "unmapped", "unbacked":
		return true
	}
	if knownBYOVDDrivers[corrBaseName(mod)] {
		return true
	}
	if v, ok := parseCorrHexUint64(e.Extra["callback_address"]); ok && v == 0 {
		return true
	}
	combined := strings.ToLower(e.Extra["symbol"] + " " + e.Extra["detail"])
	for _, kw := range []string{"patched", "zeroed", "unbacked", "unmapped", "unknown", "hooked", "tampered", "removed", "null", "no module"} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func serviceInstallMatchesDriver(svc model.Event, driverBase string, drvTime time.Time) (bool, string) {
	stem := strings.TrimSuffix(driverBase, ".sys")
	fields := []string{
		svc.FilePath,
		svc.ProcessPath,
		svc.CommandLine,
		svc.ProcessName,
		svc.Extra["image_path"],
		svc.Extra["service_file_name"],
		svc.Extra["service_name"],
	}
	directMatch := false
	isSysService := false
	for _, f := range fields {
		low := strings.ToLower(strings.TrimSpace(f))
		if low == "" {
			continue
		}
		if strings.Contains(low, driverBase) || (stem != "" && strings.Contains(low, stem)) {
			directMatch = true
		}
		if strings.Contains(low, ".sys") {
			isSysService = true
		}
	}

	if !drvTime.IsZero() && !svc.Timestamp.IsZero() {
		diff := absDur(svc.Timestamp.Sub(drvTime))
		if diff > memBYOVDServiceWindow {
			return false, ""
		}
		if directMatch {
			return true, fmt.Sprintf("driver name %s matched (delta %s)", driverBase, diff.Round(time.Second))
		}
		if isSysService {
			return true, fmt.Sprintf("kernel .sys service installed within ±%s (delta %s)", memBYOVDServiceWindow, diff.Round(time.Second))
		}
		return false, ""
	}

	// If memory capture is undated, require direct driver basename match to avoid spurious joins.
	if directMatch {
		return true, fmt.Sprintf("driver name %s matched (undated memory capture)", driverBase)
	}
	return false, ""
}

func buildBYOVDEDRBlindingChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	type drvRec struct {
		ev         model.Event
		driverBase string
	}
	var (
		byovdDrivers []drvRec
		svcInstalls  []model.Event
		blindEvs     []model.Event
	)

	for _, e := range events {
		switch e.EventType {
		case corrEventMemoryKernelModule, corrEventMemoryDriverNoModule:
			if base, ok := matchBYOVDDriverBase(e); ok {
				byovdDrivers = append(byovdDrivers, drvRec{ev: e, driverBase: base})
			}
		case model.EventServiceInstall:
			svcInstalls = append(svcInstalls, e)
		case corrEventMemoryKernelCallback:
			if isAnomalousKernelCallbackForChain(e) {
				blindEvs = append(blindEvs, e)
			}
		case corrEventMemoryETWPatch, corrEventMemorySyscallEvasion:
			blindEvs = append(blindEvs, e)
		}
	}
	if len(byovdDrivers) == 0 || (len(svcInstalls) == 0 && len(blindEvs) == 0) {
		return nil
	}

	type byovdBucket struct {
		hostDisp    string
		driverBase  string
		drvEvents   []model.Event
		svcEvents   []model.Event
		svcNotes    map[string]bool
		blindEvents []model.Event
		blindKinds  map[string]bool
	}

	buckets := make(map[string]*byovdBucket)
	for _, d := range byovdDrivers {
		hk := firstNonEmptyStr(canonicalHostKey(d.ev.Host, reg), d.ev.CollectionID, "unknown")
		bk := hk + "|" + d.driverBase
		b := buckets[bk]
		if b == nil {
			b = &byovdBucket{
				hostDisp:   orDashCorr(d.ev.Host),
				driverBase: d.driverBase,
				svcNotes:   make(map[string]bool),
				blindKinds: make(map[string]bool),
			}
			buckets[bk] = b
		}
		b.drvEvents = append(b.drvEvents, d.ev)

		for _, svc := range svcInstalls {
			if !memSameHostName(d.ev.Host, svc.Host, reg) {
				continue
			}
			if ok, note := serviceInstallMatchesDriver(svc, d.driverBase, d.ev.Timestamp); ok {
				b.svcEvents = append(b.svcEvents, svc)
				b.svcNotes[note] = true
			}
		}
		for _, be := range blindEvs {
			sameHost, _ := memSameHostOrAcquisition(d.ev, be, reg)
			if !sameHost {
				continue
			}
			b.blindEvents = append(b.blindEvents, be)
			b.blindKinds[be.EventType] = true
		}
	}

	groups := make(map[string]*memCorrGroup)
	for bk, b := range buckets {
		hasSvc := len(b.svcEvents) > 0
		hasBlind := len(b.blindEvents) > 0
		if !hasSvc && !hasBlind {
			continue
		}

		var title, desc string
		drvState := "loaded"
		if len(b.drvEvents) > 0 && strings.EqualFold(strings.TrimSpace(b.drvEvents[0].Extra["module_state"]), "unloaded") {
			drvState = "unloaded"
		} else if len(b.drvEvents) > 0 && b.drvEvents[0].EventType == corrEventMemoryDriverNoModule {
			drvState = "unbacked/driver-without-module"
		}

		if hasSvc && hasBlind {
			svcNoteList := sortedCorrKeys(b.svcNotes)
			blindList := sortedCorrKeys(b.blindKinds)
			title = fmt.Sprintf("3-way BYOVD EDR blinding chain on %s: %s", b.hostDisp, b.driverBase)
			desc = fmt.Sprintf(
				"3-way BYOVD EDR blinding chain on host %s: (1) vulnerable BYOVD kernel driver %s observed in memory (%s, %s); "+
					"(2) corroborating disk service installation (EVTX 7045/4697: %s); "+
					"(3) in-memory kernel/EDR tampering observed on the same host (%s).",
				b.hostDisp, b.driverBase, drvState, fmtCorrTime(b.drvEvents[0].Timestamp),
				truncateCorr(cmdsem.Redact(strings.Join(svcNoteList, "; ")), 160),
				strings.Join(blindList, ", "))
		} else if hasSvc {
			svcNoteList := sortedCorrKeys(b.svcNotes)
			title = fmt.Sprintf("2-way BYOVD driver chain (RAM + disk service install) on %s: %s", b.hostDisp, b.driverBase)
			desc = fmt.Sprintf(
				"2-way BYOVD chain on host %s: (1) vulnerable BYOVD kernel driver %s observed in memory (%s, %s); "+
					"(2) corroborating disk service installation (EVTX 7045/4697: %s). No memory kernel-callback, ETW, or syscall-evasion tampering leg was present in the imported evidence.",
				b.hostDisp, b.driverBase, drvState, fmtCorrTime(b.drvEvents[0].Timestamp),
				truncateCorr(cmdsem.Redact(strings.Join(svcNoteList, "; ")), 160))
		} else {
			blindList := sortedCorrKeys(b.blindKinds)
			title = fmt.Sprintf("2-way BYOVD EDR blinding chain (RAM driver + kernel/EDR tampering) on %s: %s", b.hostDisp, b.driverBase)
			desc = fmt.Sprintf(
				"2-way BYOVD EDR blinding chain on host %s: (1) vulnerable BYOVD kernel driver %s observed in memory (%s, %s); "+
					"(2) in-memory kernel/EDR tampering observed on the same host (%s). No corroborating disk service installation event (7045/4697) was present in the imported evidence.",
				b.hostDisp, b.driverBase, drvState, fmtCorrTime(b.drvEvents[0].Timestamp),
				strings.Join(blindList, ", "))
		}

		g := &memCorrGroup{key: bk, title: title, desc: desc, seenIDs: make(map[string]bool)}
		g.add(b.drvEvents...)
		g.add(b.svcEvents...)
		g.add(b.blindEvents...)
		groups[bk] = g
	}

	return finalizeMemCorrGroups(caseID, corrBYOVDEDRBlinding, groups)
}

// ---------- Chain 3: lsass_credential_theft_to_lateral_chain ----------

var lsassCorrHolderAllowlist = map[string]bool{
	"csrss.exe":           true,
	"wininit.exe":         true,
	"services.exe":        true,
	"svchost.exe":         true,
	"lsass.exe":           true,
	"lsaiso.exe":          true,
	"wmiprvse.exe":        true,
	"taskmgr.exe":         true,
	"msmpeng.exe":         true,
	"csfalconservice.exe": true,
	"sentinelagent.exe":   true,
	"cb.exe":              true,
	"repux.exe":           true,
	"cyserver.exe":        true,
	"vmtoolsd.exe":        true,
}

func isHighRightsLSASSMask(mask uint64) bool {
	const (
		processVMRead                  = 0x0010
		processQueryInformation        = 0x0400
		processQueryLimitedInformation = 0x1000
		processAllAccess               = 0x1f0fff
	)
	if (mask & processVMRead) == 0 {
		return false
	}
	return (mask&processQueryInformation) != 0 ||
		(mask&processQueryLimitedInformation) != 0 ||
		(mask&processAllAccess) == processAllAccess
}

func isLSASSCredTheftAnchor(e model.Event) (string, bool) {
	switch e.EventType {
	case corrEventMemoryHandle:
		if ht := strings.TrimSpace(e.Extra["handle_type"]); ht != "" && !strings.EqualFold(ht, "Process") {
			return "", false
		}
		target := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["target_process"], e.Extra["handle_name"], e.FilePath)))
		if !strings.Contains(target, "lsass") {
			return "", false
		}
		holder := corrBaseName(firstNonEmptyStr(e.ProcessName, e.Extra["process"], e.ProcessPath))
		if lsassCorrHolderAllowlist[holder] {
			return "", false
		}
		rawMask := strings.TrimSpace(e.Extra["granted_access"])
		if rawMask != "" {
			mask, ok := parseCorrHexUint64(rawMask)
			if !ok || !isHighRightsLSASSMask(mask) {
				return "", false
			}
			return fmt.Sprintf("LSASS handle access by %s (mask 0x%x)", orDashCorr(holder), mask), true
		}
		if strings.Contains(strings.ToLower(e.Extra["target_process"]), "lsass") {
			return fmt.Sprintf("LSASS handle access by %s", orDashCorr(holder)), true
		}
	case corrEventMinidumpSummary:
		if strings.EqualFold(strings.TrimSpace(e.Extra["lsass_signature_match"]), "true") {
			return "LSASS minidump artifact", true
		}
	case corrEventMemorySkeletonKey:
		if strings.EqualFold(strings.TrimSpace(e.Extra["skeleton_key_found"]), "true") {
			return "LSASS Skeleton Key backdoor", true
		}
	}
	return "", false
}

func isLateralAuthEvent(e model.Event) (string, bool) {
	switch e.EventType {
	case model.EventLogonSuccess:
		lt := strings.TrimSpace(e.Extra["logon_type"])
		if lt == "3" || lt == "9" || lt == "10" {
			return fmt.Sprintf("logon_success (type %s)", lt), true
		}
	case model.EventLogonExplicitCreds:
		return "logon_explicit_credentials (4648)", true
	case model.EventSMBShareAccess:
		return "smb_share_access (5140)", true
	}
	return "", false
}

func buildLSASSCredToLateralChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	type credRec struct {
		ev    model.Event
		label string
	}
	type latRec struct {
		ev    model.Event
		label string
	}

	var (
		creds []credRec
		lats  []latRec
	)
	for _, e := range events {
		if label, ok := isLSASSCredTheftAnchor(e); ok {
			creds = append(creds, credRec{ev: e, label: label})
			continue
		}
		if label, ok := isLateralAuthEvent(e); ok {
			lats = append(lats, latRec{ev: e, label: label})
		}
	}
	if len(creds) == 0 || len(lats) == 0 {
		return nil
	}

	groups := make(map[string]*memCorrGroup)
	for _, c := range creds {
		srcHostKey := canonicalHostKey(c.ev.Host, reg)
		if srcHostKey == "" {
			continue
		}
		// Collect known IPs for the compromised source host from hostid.Registry.
		srcHostIPs := make(map[string]string)
		if reg != nil {
			if id := reg.ByName(c.ev.Host); id != nil {
				for ip, basis := range id.IPs {
					srcHostIPs[canonicalIP(ip)] = basis.Describe()
				}
			}
		}

		for _, l := range lats {
			// Time window check: [t_cred - 15m, t_cred + 4h], or undated dump.
			timeNote := "undated credential-theft artifact"
			if !c.ev.Timestamp.IsZero() {
				if l.ev.Timestamp.IsZero() {
					continue
				}
				delta := l.ev.Timestamp.Sub(c.ev.Timestamp)
				if delta < -memLSASSLeadWindow || delta > memLSASSFollowWindow {
					continue
				}
				timeNote = fmt.Sprintf("delta %s from credential-theft observation", delta.Round(time.Second))
			}

			pivotBasis := ""
			sameHost := memSameHostName(c.ev.Host, l.ev.Host, reg)
			if sameHost {
				pivotBasis = fmt.Sprintf("same host %s", orDashCorr(c.ev.Host))
			} else if srcIP := canonicalIP(l.ev.NetworkSource); srcIP != "" {
				if reg != nil {
					if res := reg.ByIP(srcIP); res.Identity != nil && !res.Ambiguous && memSameHostName(res.Identity.Name, c.ev.Host, reg) {
						pivotBasis = fmt.Sprintf("lateral source IP %s attributed to compromised host %s via %s", srcIP, res.Identity.Name, res.Basis.Describe())
					}
				}
				if pivotBasis == "" {
					if basis, ok := srcHostIPs[srcIP]; ok {
						pivotBasis = fmt.Sprintf("lateral source IP %s matches compromised host %s (%s)", srcIP, c.ev.Host, basis)
					}
				}
			}
			if pivotBasis == "" {
				if ws := strings.TrimSpace(l.ev.Extra["workstation_name"]); ws != "" && memSameHostName(ws, c.ev.Host, reg) {
					pivotBasis = fmt.Sprintf("logon workstation_name %s matches compromised host %s", ws, c.ev.Host)
				}
			}
			if pivotBasis == "" {
				continue
			}

			dstHostKey := firstNonEmptyStr(canonicalHostKey(l.ev.Host, reg), "unknown")
			gk := fmt.Sprintf("%s|%s|%s", srcHostKey, dstHostKey, c.ev.EventType)
			g := groups[gk]
			if g == nil {
				targetDisp := orDashCorr(l.ev.Host)
				title := fmt.Sprintf("LSASS credential theft on %s correlated with lateral activity on %s",
					orDashCorr(c.ev.Host), targetDisp)
				if sameHost {
					title = fmt.Sprintf("LSASS credential theft correlated with lateral auth on %s", orDashCorr(c.ev.Host))
				}
				desc := fmt.Sprintf(
					"Credential-theft to lateral-movement correlation: (1) memory/minidump anchor (%s) on host %s (%s); "+
						"(2) lateral authentication/SMB activity (%s, user %s, target host %s) correlated via %s (%s).",
					truncateCorr(cmdsem.Redact(c.label), 120), orDashCorr(c.ev.Host), fmtCorrTime(c.ev.Timestamp),
					l.label, orDashCorr(l.ev.User), targetDisp, pivotBasis, timeNote)
				g = &memCorrGroup{key: gk, title: title, desc: desc, seenIDs: make(map[string]bool)}
				groups[gk] = g
			}
			g.add(c.ev, l.ev)
		}
	}

	return finalizeMemCorrGroups(caseID, corrLSASSCredToLateral, groups)
}

// ---------- Chain 4: linux_fileless_implant_chain ----------

var benignLinuxCorrMemfd = []string{
	"memfd:pulseaudio",
	"memfd:wayland-cursor",
	"memfd:xshmfence",
	"memfd:gdk-wayland",
	"memfd:mozilla-ipc",
}

var benignLinuxCorrEBPFPrefixes = []string{
	"cilium_", "calico_", "falco_", "datadog_", "sysdig_",
	"systemd_", "bpftrace_", "tetragon_", "crowdstrike_", "edr_",
}

var benignLinuxCorrMalfindProcs = map[string]bool{
	"java": true, "node": true, "nodejs": true, "python": true, "python3": true,
	"dotnet": true, "chrome": true, "chromium": true, "firefox": true,
	"beam.smp": true, "ruby": true, "v8": true, "go": true, "code": true, "electron": true,
}

func isLinuxImplantAnchor(e model.Event) (label string, processScoped bool, ok bool) {
	switch e.EventType {
	case corrEventMemoryLinuxProcMap:
		anom := strings.ToLower(strings.TrimSpace(e.Extra["anomaly"]))
		switch anom {
		case "memfd_fileless", "deleted_executable", "temp_shared_object":
		default:
			return "", false, false
		}
		p := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["path"], e.FilePath)))
		for _, m := range benignLinuxCorrMemfd {
			if strings.Contains(p, m) {
				return "", false, false
			}
		}
		return "linux_proc_map:" + anom, true, true
	case corrEventMemoryLinuxEBPF:
		pn := strings.ToLower(strings.TrimSpace(e.Extra["prog_name"]))
		for _, pref := range benignLinuxCorrEBPFPrefixes {
			if strings.HasPrefix(pn, pref) {
				return "", false, false
			}
		}
		return "linux_ebpf:" + firstNonEmptyStr(strings.TrimSpace(e.Extra["prog_type"]), "program"), false, true
	case corrEventMemoryLinuxMalfind:
		procBase := corrBaseName(memProcDisplay(e))
		if benignLinuxCorrMalfindProcs[procBase] || strings.HasPrefix(procBase, "python3.") {
			return "", false, false
		}
		return "linux_malfind:rwx", true, true
	}
	return "", false, false
}

func isLinuxMemorySocket(e model.Event) bool {
	if e.EventType != model.EventNetworkConnection {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(e.Extra["memory_os"]), "linux") {
		return true
	}
	return isMemorySourced(e)
}

func buildLinuxFilelessImplantChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	type impRec struct {
		ev            model.Event
		label         string
		processScoped bool
		pid           int64
	}
	var (
		implants  []impRec
		linSocks  []model.Event
		sensorEvs []model.Event
	)

	for _, e := range events {
		if label, procScoped, ok := isLinuxImplantAnchor(e); ok {
			implants = append(implants, impRec{
				ev:            e,
				label:         label,
				processScoped: procScoped,
				pid:           memEventPID(e),
			})
			continue
		}
		if isLinuxMemorySocket(e) {
			if _, _, ok := isNonLoopbackRemoteIP(e.NetworkDest); ok {
				linSocks = append(linSocks, e)
			}
			continue
		}
		if networkSensorArtifacts[e.ArtifactType] {
			switch e.EventType {
			case model.EventNetworkAlert, model.EventNetworkConnection, model.EventTLSHandshake:
				if _, _, ok := isNonLoopbackRemoteIP(e.NetworkDest); ok {
					sensorEvs = append(sensorEvs, e)
				}
			}
		}
	}
	if len(implants) == 0 || len(linSocks) == 0 || len(sensorEvs) == 0 {
		return nil
	}

	sensorByDst := make(map[string][]model.Event)
	for _, se := range sensorEvs {
		dst := canonicalIP(se.NetworkDest)
		if dst != "" {
			sensorByDst[dst] = append(sensorByDst[dst], se)
		}
	}

	groups := make(map[string]*memCorrGroup)
	for _, imp := range implants {
		for _, sock := range linSocks {
			sameHost, hostBasis := memSameHostOrAcquisition(imp.ev, sock, reg)
			if !sameHost {
				continue
			}
			sockPID := memEventPID(sock)
			pidBasis := "same host (kernel-scoped eBPF)"
			if imp.processScoped {
				if imp.pid <= 0 || sockPID <= 0 || imp.pid != sockPID {
					continue
				}
				pidBasis = fmt.Sprintf("same PID %d", imp.pid)
			} else if imp.pid > 0 && sockPID > 0 && imp.pid != sockPID {
				continue
			} else if sockPID > 0 {
				pidBasis = fmt.Sprintf("same host (socket PID %d)", sockPID)
			}

			dstIP, dstAddr, ok := isNonLoopbackRemoteIP(sock.NetworkDest)
			if !ok {
				continue
			}
			matchedSensors := sensorByDst[dstIP]
			if len(matchedSensors) == 0 {
				continue
			}
			hostDisp := firstNonEmptyStr(imp.ev.Host, sock.Host)
			memRefTime := sock.Timestamp
			if memRefTime.IsZero() {
				memRefTime = imp.ev.Timestamp
			}

			for _, se := range matchedSensors {
				if dstAddr.IsPrivate() && se.EventType != model.EventNetworkAlert {
					continue
				}
				if sensorSourceConflictsHost(se.NetworkSource, hostDisp, reg) {
					continue
				}
				timeOK, timeNote := memSensorTimeMatches(memRefTime, se.Timestamp, memInjectionC2Window)
				if !timeOK {
					continue
				}

				hk := firstNonEmptyStr(canonicalHostKey(hostDisp, reg), imp.ev.CollectionID, "unknown")
				gk := fmt.Sprintf("%s|%d|%s", hk, sockPID, dstIP)
				g := groups[gk]
				if g == nil {
					procDisp := truncateCorr(cmdsem.Redact(orDashCorr(firstNonEmptyStr(memProcDisplay(imp.ev), memProcDisplay(sock)))), 80)
					portStr := ""
					if sock.NetworkDestPort > 0 {
						portStr = fmt.Sprintf(":%d", sock.NetworkDestPort)
					} else if se.NetworkDestPort > 0 {
						portStr = fmt.Sprintf(":%d", se.NetworkDestPort)
					}
					title := fmt.Sprintf("3-way Linux fileless implant chain on %s: %s (%s) -> %s%s",
						orDashCorr(hostDisp), procDisp, imp.label, dstIP, portStr)
					desc := fmt.Sprintf(
						"3-way Linux memory-to-network implant correlation on %s: (1) Linux memory implant anchor (%s, process %s, %s); "+
							"(2) Linux memory outbound socket (%s -> %s%s) correlated by %s and %s; "+
							"(3) network sensor telemetry (%s / %s) corroborating external destination %s (%s).",
						hostBasis, imp.label, procDisp, fmtCorrTime(imp.ev.Timestamp),
						orDashCorr(canonicalIP(sock.NetworkSource)), dstIP, portStr, hostBasis, pidBasis,
						se.ArtifactType, se.EventType, dstIP, timeNote)
					if sig := strings.TrimSpace(firstNonEmptyStr(se.Extra["alert_signature"], se.Extra["tls_server_name"])); sig != "" {
						desc += fmt.Sprintf(" Sensor indicator: %q.", truncateCorr(cmdsem.Redact(sig), 120))
					}
					g = &memCorrGroup{key: gk, title: title, desc: desc, seenIDs: make(map[string]bool)}
					groups[gk] = g
				}
				g.add(imp.ev, sock, se)
			}
		}
	}

	return finalizeMemCorrGroups(caseID, corrLinuxFilelessImplant, groups)
}

// ---------- Chain 5: cloud_control_plane_to_memory_chain (FOR509) ----------

type cloudExecAnchor struct {
	ev         model.Event
	opLabel    string
	targets    []string // lowercased hostnames / instance IDs / pod names / IPs
	cmdTokens  map[string]bool
}

var cloudCmdStopWords = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "cmd": true, "cmd.exe": true,
	"powershell": true, "powershell.exe": true, "pwsh": true, "exec": true, "kubectl": true,
	"aws": true, "ssm": true, "send-command": true, "start-session": true, "azure": true,
	"az": true, "vm": true, "run-command": true, "gcloud": true, "compute": true,
	"instances": true, "oslogin": true, "default": true, "system": true, "linux": true,
	"windows": true, "script": true, "command": true, "commands": true, "document": true,
	"aws-runshellscript": true, "aws-runpowershellscript": true, "runshellscript": true,
	"runpowershellscript": true, "namespace": true, "container": true, "pods": true,
	"https": true, "http": true, "true": true, "false": true,
}

func detectCloudRemoteExecOp(e model.Event) (string, bool) {
	if isMemorySourced(e) {
		return "", false
	}
	haystack := strings.ToLower(strings.Join([]string{
		e.EventType,
		e.Extra["event_name"],
		e.Extra["operation"],
		e.Extra["action"],
		e.Extra["request_uri"],
		e.CommandLine,
	}, " "))

	switch {
	case strings.Contains(haystack, "sendcommand") || strings.Contains(haystack, "send-command"):
		return "AWS SSM SendCommand", true
	case strings.Contains(haystack, "startsession") || strings.Contains(haystack, "start-session"):
		return "AWS SSM StartSession", true
	case strings.Contains(haystack, "runcommand") || strings.Contains(haystack, "run-command"):
		return "Azure VM RunCommand", true
	case strings.Contains(haystack, "kubectl exec") || strings.Contains(haystack, "pods/exec"):
		return "Kubernetes pods/exec", true
	case strings.Contains(haystack, "compute.instances.setmetadata") || strings.Contains(haystack, "oslogin"):
		return "GCP Compute setMetadata/OSLogin", true
	}
	return "", false
}

func extractCloudTargets(e model.Event) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t'
		}) {
			s := strings.ToLower(strings.Trim(strings.TrimSpace(part), `"'[]()`))
			if s == "" || s == "-" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, field := range []string{
		e.Extra["target_host"],
		e.Extra["target_instance"],
		e.Extra["instance_id"],
		e.Extra["pod_name"],
		e.Extra["target_vm"],
		e.Extra["resource_name"],
		e.Host,
	} {
		add(field)
	}
	// Parse target from CLI invocations like `kubectl exec -n prod web-pod-01 -- ...`
	if cmd := strings.TrimSpace(e.CommandLine); cmd != "" {
		fields := strings.Fields(cmd)
		for i := 0; i < len(fields); i++ {
			low := strings.ToLower(fields[i])
			if (low == "--instance-ids" || low == "--target" || low == "--name" || low == "--vm-name") && i+1 < len(fields) {
				add(fields[i+1])
			}
			if low == "exec" && i > 0 && strings.Contains(strings.ToLower(fields[i-1]), "kubectl") {
				for j := i + 1; j < len(fields); j++ {
					f := fields[j]
					if f == "--" {
						break
					}
					if strings.HasPrefix(f, "-") {
						if f == "-n" || f == "--namespace" || f == "-c" || f == "--container" {
							j++
						}
						continue
					}
					add(strings.TrimPrefix(strings.ToLower(f), "pod/"))
					break
				}
			}
		}
	}
	return out
}

func extractDistinctiveCmdTokens(raw ...string) map[string]bool {
	out := make(map[string]bool)
	for _, s := range raw {
		for _, tok := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-')
		}) {
			tok = strings.Trim(tok, ".-_")
			if len(tok) < 5 || cloudCmdStopWords[tok] {
				continue
			}
			// Skip pure numbers to avoid matching PIDs/ports accidentally.
			allDigits := true
			for i := 0; i < len(tok); i++ {
				if tok[i] < '0' || tok[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				continue
			}
			out[tok] = true
		}
	}
	return out
}

func isCloudMemoryTargetEvent(e model.Event) bool {
	if !isMemorySourced(e) {
		return false
	}
	switch e.EventType {
	case model.EventProcessCreate, model.EventMemoryConsole, model.EventMemoryInjection,
		corrEventMemoryFindEvilHit, corrEventMemoryLinuxProcMap:
		return true
	}
	return false
}

func buildCloudControlPlaneToMemoryChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var (
		cloudAnchors []cloudExecAnchor
		memTargets   []model.Event
	)
	for _, e := range events {
		if isCloudMemoryTargetEvent(e) {
			memTargets = append(memTargets, e)
			continue
		}
		if opLabel, ok := detectCloudRemoteExecOp(e); ok {
			targets := extractCloudTargets(e)
			cmdTokens := extractDistinctiveCmdTokens(
				e.CommandLine,
				e.Extra["command"],
				e.Extra["parameters"],
				e.Extra["script"],
			)
			if len(targets) > 0 || len(cmdTokens) > 0 {
				cloudAnchors = append(cloudAnchors, cloudExecAnchor{
					ev:        e,
					opLabel:   opLabel,
					targets:   targets,
					cmdTokens: cmdTokens,
				})
			}
		}
	}
	if len(cloudAnchors) == 0 || len(memTargets) == 0 {
		return nil
	}

	groups := make(map[string]*memCorrGroup)
	for _, ca := range cloudAnchors {
		for _, mem := range memTargets {
			// Time window check: [t_cloud - 5m, t_cloud + 2h] when both dated.
			timeNote := "undated memory artifact"
			if !ca.ev.Timestamp.IsZero() && !mem.Timestamp.IsZero() {
				delta := mem.Timestamp.Sub(ca.ev.Timestamp)
				if delta < -memCloudLeadWindow || delta > memCloudFollowWindow {
					continue
				}
				timeNote = fmt.Sprintf("delta %s after cloud control-plane event", delta.Round(time.Second))
			} else if ca.ev.Timestamp.IsZero() && !mem.Timestamp.IsZero() {
				timeNote = "undated cloud control-plane event"
			}

			// Evaluate host / instance / pod / IP resolution match.
			memIDs := []string{
				strings.ToLower(strings.TrimSpace(mem.Host)),
				strings.ToLower(strings.TrimSpace(mem.Extra["instance_id"])),
				strings.ToLower(strings.TrimSpace(mem.Extra["pod_name"])),
			}
			hostBasis := ""
			for _, tgt := range ca.targets {
				if tgt == "" {
					continue
				}
				// Check IP resolution via hostid.Registry first.
				if ip := canonicalIP(tgt); ip != "" && reg != nil {
					if res := reg.ByIP(ip); res.Identity != nil && !res.Ambiguous && memSameHostName(res.Identity.Name, mem.Host, reg) {
						hostBasis = fmt.Sprintf("target IP %s attributed to %s via %s", ip, res.Identity.Name, res.Basis.Describe())
						break
					}
				}
				// Check host/instance/pod direct or shortHost/registry match.
				for _, mid := range memIDs {
					if mid == "" {
						continue
					}
					if tgt == mid || memSameHostName(tgt, mid, reg) {
						hostBasis = fmt.Sprintf("target %s matched endpoint memory host/instance %s", tgt, mid)
						break
					}
				}
				if hostBasis != "" {
					break
				}
			}

			// Evaluate distinctive command token match (only when hosts do not contradict).
			cmdMatchTok := ""
			if len(ca.cmdTokens) > 0 {
				memCmdHaystack := strings.ToLower(strings.Join([]string{
					mem.CommandLine,
					mem.ProcessName,
					mem.FilePath,
					mem.Extra["description"],
				}, " "))
				// Sort tokens so the chosen token is deterministic.
				toks := sortedCorrKeys(ca.cmdTokens)
				for _, tok := range toks {
					if strings.Contains(memCmdHaystack, tok) {
						cmdMatchTok = tok
						break
					}
				}
			}

			// Do not match on command token alone if both sides declare explicit, non-matching hosts.
			if hostBasis == "" {
				if cmdMatchTok == "" {
					continue
				}
				if len(ca.targets) > 0 && strings.TrimSpace(mem.Host) != "" {
					continue
				}
			}

			pivotBasis := hostBasis
			if pivotBasis != "" && cmdMatchTok != "" {
				pivotBasis += fmt.Sprintf(" and shared command token %q", cmdsem.Redact(cmdMatchTok))
			} else if pivotBasis == "" {
				pivotBasis = fmt.Sprintf("shared command token %q", cmdsem.Redact(cmdMatchTok))
			}

			hostDisp := firstNonEmptyStr(mem.Host, mem.Extra["instance_id"], mem.Extra["pod_name"], ca.ev.Host)
			hk := firstNonEmptyStr(canonicalHostKey(hostDisp, reg), strings.ToLower(strings.TrimSpace(hostDisp)), "unknown")
			gk := fmt.Sprintf("%s|%s", hk, strings.ToLower(ca.opLabel))

			g := groups[gk]
			if g == nil {
				procDisp := truncateCorr(cmdsem.Redact(orDashCorr(firstNonEmptyStr(memProcDisplay(mem), mem.EventType))), 80)
				title := fmt.Sprintf("Cloud control-plane (%s) to endpoint memory chain on %s", ca.opLabel, orDashCorr(hostDisp))
				desc := fmt.Sprintf(
					"FOR509 cloud-to-memory correlation: (1) cloud remote-execution control-plane event (%s, user %s, %s); "+
						"(2) endpoint RAM artifact (%s, process %s, %s) on %s correlated via %s (%s).",
					ca.opLabel, orDashCorr(ca.ev.User), fmtCorrTime(ca.ev.Timestamp),
					mem.EventType, procDisp, fmtCorrTime(mem.Timestamp), orDashCorr(hostDisp), pivotBasis, timeNote)
				if cmd := strings.TrimSpace(firstNonEmptyStr(ca.ev.CommandLine, ca.ev.Extra["command"])); cmd != "" {
					desc += fmt.Sprintf(" Cloud command: %q.", truncateCorr(cmdsem.Redact(cmd), 140))
				}
				g = &memCorrGroup{key: gk, title: title, desc: desc, seenIDs: make(map[string]bool)}
				groups[gk] = g
			}
			g.add(ca.ev, mem)
		}
	}

	return finalizeMemCorrGroups(caseID, corrCloudToMemory, groups)
}

func sortedCorrKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
