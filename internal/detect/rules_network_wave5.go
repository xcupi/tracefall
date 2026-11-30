package detect

import (
	"fmt"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

func networkWave5Rules() []Rule {
	return []Rule{
		networkWirelessDeauthOrRogueAPRule{},
	}
}

// ---------- Rule: network-wireless-deauth-or-rogue-ap ----------

type networkWirelessDeauthOrRogueAPRule struct{}

func (networkWirelessDeauthOrRogueAPRule) ID() string { return "network-wireless-deauth-or-rogue-ap" }

func (networkWirelessDeauthOrRogueAPRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

func (r networkWirelessDeauthOrRogueAPRule) Evaluate(events []model.Event) []model.Finding {
	wifiEvs := make([]model.Event, 0)
	deauthBSSIDs := make(map[string]bool)

	for _, e := range byType(events, model.EventNetworkConnection) {
		if strings.ToLower(e.Extra["application"]) != "wifi" {
			continue
		}
		wifiEvs = append(wifiEvs, e)
		if e.Extra["wifi_event_kind"] == "deauth_flood" {
			cnt, _ := strconv.ParseUint(e.Extra["wifi_deauth_count"], 10, 64)
			if cnt >= 15 && e.Extra["wifi_bssid"] != "" {
				deauthBSSIDs[strings.ToLower(e.Extra["wifi_bssid"])] = true
			}
		}
	}

	seen := make(map[string]bool)
	var findings []model.Finding

	for _, e := range wifiEvs {
		kind := e.Extra["wifi_event_kind"]
		bssid := strings.ToLower(strings.TrimSpace(e.Extra["wifi_bssid"]))
		ssid := strings.TrimSpace(e.Extra["wifi_ssid"])
		client := strings.ToLower(strings.TrimSpace(e.Extra["wifi_client_mac"]))

		switch kind {
		case "deauth_flood":
			cnt, _ := strconv.ParseUint(e.Extra["wifi_deauth_count"], 10, 64)
			if cnt < 15 {
				continue
			}
			dk := fmt.Sprintf("deauth|%s|%s|%s", e.CaseID, bssid, client)
			if seen[dk] {
				continue
			}
			seen[dk] = true
			title := fmt.Sprintf("IEEE 802.11 Deauthentication flood (%d frames) on BSSID %s", cnt, orDash(bssid))
			desc := fmt.Sprintf(
				"Observed %d IEEE 802.11 Deauthentication/Disassociation frames targeting %s on BSSID %s (reason code %s). "+
					"Deauthentication floods are commonly used for wireless denial-of-service, forced client roaming to an Evil-Twin AP, or triggering WPA 4-way handshake recapture (T1498 / T1557).",
				cnt, orDash(client), orDash(bssid), orDash(e.Extra["wifi_reason_code"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1498", "T1557"}, []model.Event{e}))

		case "beacon_summary":
			if e.Extra["wifi_evil_twin_conflict"] != "true" {
				continue
			}
			dk := fmt.Sprintf("eviltwin|%s|%s", e.CaseID, strings.ToLower(ssid))
			if seen[dk] {
				continue
			}
			seen[dk] = true
			title := fmt.Sprintf("Potential Evil-Twin / Rogue AP security conflict for SSID %q", ssid)
			desc := fmt.Sprintf(
				"Wireless capture observed SSID %q advertised with conflicting Open and encrypted (WPA/RSN) configurations across distinct BSSIDs (including %s, security %s, channel %s). "+
					"An unencrypted AP cloning an enterprise SSID is a strong indicator of an Evil-Twin / Rogue Access Point attack (T1557).",
				ssid, orDash(bssid), orDash(e.Extra["wifi_security"]), orDash(e.Extra["wifi_channel"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1557"}, []model.Event{e}))

		case "eapol_handshake":
			msgs := strings.TrimSpace(e.Extra["wifi_eapol_messages"])
			if msgs == "" {
				continue
			}
			parts := strings.Split(msgs, ",")
			if len(parts) < 2 {
				continue
			}
			dk := fmt.Sprintf("eapol|%s|%s|%s", e.CaseID, bssid, client)
			if seen[dk] {
				continue
			}
			seen[dk] = true
			sev, conf := model.SeverityMedium, model.ConfidenceMedium
			extraNote := ""
			if deauthBSSIDs[bssid] {
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
				extraNote = " A deauthentication flood also targeted the same BSSID, strongly indicating forced WPA handshake harvesting for offline cracking."
			}
			title := fmt.Sprintf("WPA 4-way EAPOL handshake (%s) observed on BSSID %s", msgs, orDash(bssid))
			desc := fmt.Sprintf(
				"Observed 802.1X EAPOL-Key handshake messages (%s) between BSSID %s and station %s.%s (T1110.002).",
				msgs, orDash(bssid), orDash(client), extraNote)
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
				[]string{"T1110.002"}, []model.Event{e}))
		}
	}
	return findings
}
