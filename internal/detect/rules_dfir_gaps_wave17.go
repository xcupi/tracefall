package detect

// Wave 17 enterprise DFIR detection rules covering:
//   1. USB HID keyboard capture reconstruction & BadUSB keystroke injection (T1200, T1059)
//   2. CVE-2024-4577 PHP-CGI soft-hyphen argument injection RCE (T1190, T1059)
//   3. Havoc C2 Demon HTTP beacon framing (0xDEADBEEF) detection (T1071.001, T1573)

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

func dfirGapWave17Rules() []Rule {
	return []Rule{
		pcapUSBHIDKeystrokeInjectionRule{},
		webPHPCGIArgumentInjectionRule{},
		pcapHavocC2BeaconRule{},
	}
}

// ---------- Rule 1: USB HID Keyboard Capture / BadUSB Keystroke Injection ----------

type pcapUSBHIDKeystrokeInjectionRule struct{}

func (pcapUSBHIDKeystrokeInjectionRule) ID() string { return "pcap-usb-hid-keystroke-injection" }

func (pcapUSBHIDKeystrokeInjectionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventUSBHIDKeyboard}}
}

func (r pcapUSBHIDKeystrokeInjectionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	for _, e := range byType(events, model.EventUSBHIDKeyboard) {
		dev := orDash(e.Extra["usb_device_id"])
		inds := strings.TrimSpace(e.Extra["usb_indicators"])
		ks, _ := strconv.Atoi(e.Extra["keystroke_count"])
		if inds == "" && ks < 12 {
			continue
		}
		key := strings.ToLower(e.FilePath) + "|" + dev
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		title := fmt.Sprintf("USB HID keyboard keystrokes captured on device %s (%d keystrokes)", dev, ks)
		techs := []string{"T1200", "T1056.001"}
		if inds != "" {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			title = fmt.Sprintf("Suspicious USB HID keystroke injection / BadUSB activity on device %s", dev)
			techs = []string{"T1200", "T1059"}
		}

		specials := orDash(e.Extra["special_keys"])
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			title,
			sev, conf,
			fmt.Sprintf("USB packet capture %s recorded %s HID keyboard reports (%d keystrokes) from device %s (special_keys=%s, indicators=%s). Review reconstructed keystrokes for unauthorized HID script injection (BadUSB/Rubber Ducky) or hardware keylogging.",
				orDash(e.FilePath), orDash(e.Extra["report_count"]), ks, dev, specials, orDash(inds)),
			techs,
			[]model.Event{e},
		))
	}
	return out
}

// ---------- Rule 2: CVE-2024-4577 PHP-CGI Argument Injection RCE ----------

type webPHPCGIArgumentInjectionRule struct{}

func (webPHPCGIArgumentInjectionRule) ID() string { return "web-php-cgi-argument-injection" }

func (webPHPCGIArgumentInjectionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

func (r webPHPCGIArgumentInjectionRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		src  string
		dst  string
		port int
	}
	type groupAgg struct {
		evts          []model.Event
		hasPostCode   bool
		hasDecodedOut bool
		sampleURI     string
	}
	groups := map[groupKey]*groupAgg{}

	for _, e := range byType(events, model.EventWebRequest) {
		cve := strings.ToUpper(strings.TrimSpace(e.Extra["cve_hint"]))
		inds := strings.ToLower(strings.TrimSpace(e.Extra["req_body_indicators"]))
		uri := strings.TrimSpace(firstNonEmptyStr(e.Extra["uri"], e.Extra["url"], e.CommandLine))
		uriLow := strings.ToLower(uri)

		isMatch := strings.Contains(cve, "CVE-2024-4577") ||
			strings.Contains(inds, "cve_2024_4577_php_cgi") ||
			((strings.Contains(uriLow, "%add") || strings.Contains(uriLow, "%ad+d") || strings.Contains(uri, "\xadd")) &&
				(strings.Contains(uriLow, "allow_url_include") || strings.Contains(uriLow, "auto_prepend_file")))
		if !isMatch {
			continue
		}
		k := groupKey{src: e.NetworkSource, dst: e.NetworkDest, port: e.NetworkDestPort}
		agg := groups[k]
		if agg == nil {
			agg = &groupAgg{sampleURI: uri}
			groups[k] = agg
		}
		agg.evts = append(agg.evts, e)
		if strings.Contains(inds, "<?php") || strings.Contains(inds, "eval(") || strings.Contains(inds, "system(") || strings.Contains(inds, "shell_exec(") {
			agg.hasPostCode = true
		}
		if strings.TrimSpace(e.Extra["decoded_response_preview"]) != "" {
			agg.hasDecodedOut = true
		}
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].src != keys[j].src {
			return keys[i].src < keys[j].src
		}
		if keys[i].dst != keys[j].dst {
			return keys[i].dst < keys[j].dst
		}
		return keys[i].port < keys[j].port
	})

	var out []model.Finding
	for _, k := range keys {
		agg := groups[k]
		sev := model.SeverityHigh
		conf := model.ConfidenceHigh
		if agg.hasPostCode || agg.hasDecodedOut {
			sev = model.SeverityCritical
		}
		first := agg.evts[0]
		out = append(out, newFinding(
			first.CaseID, r.ID(),
			fmt.Sprintf("PHP-CGI soft-hyphen argument injection (CVE-2024-4577) from %s to %s:%d (%d requests)",
				orDash(k.src), orDash(k.dst), k.port, len(agg.evts)),
			sev, conf,
			fmt.Sprintf("Observed %d HTTP request(s) from %s to %s:%d exploiting Windows PHP-CGI best-fit soft-hyphen argument injection (CVE-2024-4577; php_post_code=%v, decoded_response_output=%v). Attackers inject '-d allow_url_include=1 -d auto_prepend_file=php://input' via %%AD to execute arbitrary PHP payloads (T1190, T1059).",
				len(agg.evts), orDash(k.src), orDash(k.dst), k.port, agg.hasPostCode, agg.hasDecodedOut),
			[]string{"T1190", "T1059"},
			agg.evts,
		))
	}
	return out
}

// ---------- Rule 3: Havoc C2 Demon HTTP Beacon Protocol Framing ----------

type pcapHavocC2BeaconRule struct{}

func (pcapHavocC2BeaconRule) ID() string { return "pcap-havoc-c2-beacon" }

func (pcapHavocC2BeaconRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

func (r pcapHavocC2BeaconRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		src     string
		dst     string
		port    int
		agentID string
	}
	type groupAgg struct {
		evts    []model.Event
		cmdSeen map[string]bool
		cmds    []string
	}
	groups := map[groupKey]*groupAgg{}

	for _, e := range byType(events, model.EventWebRequest) {
		ag := strings.TrimSpace(e.Extra["havoc_agent_id"])
		inds := strings.ToLower(strings.TrimSpace(e.Extra["req_body_indicators"]))
		if ag == "" && !strings.Contains(inds, "havoc_demon_beacon") {
			continue
		}
		if ag == "" {
			ag = "unknown"
		}
		k := groupKey{src: e.NetworkSource, dst: e.NetworkDest, port: e.NetworkDestPort, agentID: ag}
		agg := groups[k]
		if agg == nil {
			agg = &groupAgg{cmdSeen: map[string]bool{}}
			groups[k] = agg
		}
		agg.evts = append(agg.evts, e)
		if cm := strings.TrimSpace(e.Extra["havoc_command_id"]); cm != "" && !agg.cmdSeen[cm] {
			agg.cmdSeen[cm] = true
			agg.cmds = append(agg.cmds, "0x"+cm)
		}
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].src != keys[j].src {
			return keys[i].src < keys[j].src
		}
		if keys[i].dst != keys[j].dst {
			return keys[i].dst < keys[j].dst
		}
		return keys[i].agentID < keys[j].agentID
	})

	var out []model.Finding
	for _, k := range keys {
		agg := groups[k]
		sort.Strings(agg.cmds)
		sev := model.SeverityHigh
		if len(agg.evts) >= 2 {
			sev = model.SeverityCritical
		}
		first := agg.evts[0]
		out = append(out, newFinding(
			first.CaseID, r.ID(),
			fmt.Sprintf("Havoc C2 Demon HTTP beacon traffic (%s -> %s:%d, agent 0x%s, %d frames)",
				orDash(k.src), orDash(k.dst), k.port, k.agentID, len(agg.evts)),
			sev, model.ConfidenceHigh,
			fmt.Sprintf("Observed %d HTTP POST request(s) from %s to %s:%d carrying Havoc C2 Demon binary protocol framing (magic 0xDEADBEEF, agent_id=0x%s, command_ids=%s). This indicates active Havoc post-exploitation C2 beaconing (T1071.001, T1573).",
				len(agg.evts), orDash(k.src), orDash(k.dst), k.port, k.agentID, orDash(strings.Join(agg.cmds, ","))),
			[]string{"T1071.001", "T1573"},
			agg.evts,
		))
	}
	return out
}
