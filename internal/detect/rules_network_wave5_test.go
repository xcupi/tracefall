package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestNetworkWirelessDeauthOrRogueAPRule(t *testing.T) {
	r := networkWirelessDeauthOrRogueAPRule{}
	events := []model.Event{
		{
			ID:        "wf-1",
			CaseID:    "c1",
			EventType: model.EventNetworkConnection,
			Extra: map[string]string{
				"application":       "wifi",
				"wifi_event_kind":   "deauth_flood",
				"wifi_bssid":        "00:11:22:33:44:55",
				"wifi_client_mac":   "aa:bb:cc:dd:ee:ff",
				"wifi_deauth_count": "25",
				"wifi_reason_code":  "7",
			},
		},
		{
			ID:        "wf-2",
			CaseID:    "c1",
			EventType: model.EventNetworkConnection,
			Extra: map[string]string{
				"application":             "wifi",
				"wifi_event_kind":         "beacon_summary",
				"wifi_ssid":               "CorpWiFi",
				"wifi_bssid":              "de:ad:be:ef:00:01",
				"wifi_security":           "Open",
				"wifi_channel":            "6",
				"wifi_evil_twin_conflict": "true",
			},
		},
		{
			ID:        "wf-3",
			CaseID:    "c1",
			EventType: model.EventNetworkConnection,
			Extra: map[string]string{
				"application":         "wifi",
				"wifi_event_kind":     "eapol_handshake",
				"wifi_bssid":          "00:11:22:33:44:55",
				"wifi_client_mac":     "aa:bb:cc:dd:ee:ff",
				"wifi_eapol_messages": "M1,M2,M3,M4",
			},
		},
	}

	findings := r.Evaluate(events)
	if len(findings) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(findings), findings)
	}
	for i, f := range findings {
		if f.Severity != model.SeverityHigh {
			t.Fatalf("finding %d expected HIGH severity, got %s (%s)", i, f.Severity, f.Title)
		}
	}
}
