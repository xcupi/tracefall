package winevent_test

import (
	"strings"
	"testing"
	"tracefall/internal/evtx/evtxgen"
	"tracefall/internal/model"
	native "tracefall/internal/parsers/evtx"
	"tracefall/internal/parsers/evtxcsv"
	"tracefall/internal/parsers/winevent"
)

func TestMSSQLExplicitMessageOutcome(t *testing.T) {
	var e model.Event
	winevent.Normalize(&e, winevent.Input{Channel: "Application", Provider: "MSSQL$LAB", EventID: 17055, Data: map[string]string{"Message": "Login succeeded for user 'alice'. [CLIENT: 203.0.113.5]"}})
	if e.EventType != model.EventSQLLoginSuccess || e.User != "alice" || e.NetworkSource != "203.0.113.5" {
		t.Fatal("explicit message not normalized", e)
	}
}

func TestMSSQLDescriptionsRedactedNotRawData(t *testing.T) {
	var e model.Event
	text := "net user alice synthetic-only"
	winevent.Normalize(&e, winevent.Input{Channel: "Application", Provider: "MSSQLSERVER", EventID: 17055, Description: text, Data: map[string]string{"Message": text}})
	if e.Extra["rendered_description"] == text {
		t.Fatal("description secret not redacted")
	}
	if e.Extra["sql_data.Message"] != text {
		t.Fatal("raw data mutated")
	}
}

func TestMSSQLAvailableDescriptionPreserved(t *testing.T) {
	var e model.Event
	winevent.Normalize(&e, winevent.Input{Channel: "Application", Provider: "MSSQLSERVER", EventID: 17055, Description: "SQL Server informational message"})
	if e.Extra["rendered_description"] != "SQL Server informational message" {
		t.Fatal("available description lost", e)
	}
	if e.Extra["outcome"] != "" || e.EventType != model.EventSQLMessage {
		t.Fatal("invented outcome", e)
	}
}

func TestMSSQLProviderChannelGateAndParity(t *testing.T) {
	for _, provider := range []string{"MSSQLSERVER", "MSSQL$LAB", "SQLSERVERAGENT", "SQLAgent$LAB"} {
		var e model.Event
		if !winevent.Normalize(&e, winevent.Input{Channel: "Application", Provider: provider, EventID: 18456, Data: map[string]string{"param1": "alice", "param2": "Reason: login rejected", "param3": "[CLIENT: 203.0.113.5]"}}) {
			t.Fatalf("provider %s unmapped", provider)
		}
		if e.Extra["sql_data.param1"] != "alice" || e.Extra["sql_data.param3"] != "[CLIENT: 203.0.113.5]" {
			t.Fatal(e)
		}
		if provider == "MSSQL$LAB" && e.Extra["instance"] != "LAB" {
			t.Fatal(e)
		}
	}
	for _, in := range []winevent.Input{{Channel: "Application", Provider: "Other", EventID: 18456}, {Channel: "Security", Provider: "MSSQLSERVER", EventID: 18456}} {
		var e model.Event
		if winevent.Normalize(&e, in) {
			t.Fatal("claimed unrelated provider/channel", in)
		}
	}
	// Native and CSV share recorded named fields; no rendered-message requirement.
	n, err := native.New().Parse(writeBytes(t, "Application.evtx", evtxgen.Build([]evtxgen.Event{{RecordID: 1, Timestamp: crossTime, Provider: "MSSQL$LAB", Channel: "Application", Computer: "host01", EventID: 18456, Data: map[string]string{"param1": "alice"}}})))
	if err != nil {
		t.Fatal(err)
	}
	c, err := evtxcsv.New().Parse(writeFile(t, "test_EvtxECmd_Output.csv", csvHeader+"2026-01-15T09:15:30Z,18456,MSSQL$LAB,Application,host01,,,,param1: alice,,,,,,1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Events) != 1 || len(c.Events) != 1 {
		t.Fatalf("native=%d CSV=%d", len(n.Events), len(c.Events))
	}
	if n.Events[0].ComputeDedupHash() != c.Events[0].ComputeDedupHash() {
		t.Fatalf("parity failure\n%+v\n%+v", n.Events[0], c.Events[0])
	}
}

func TestMSSQLApplicationEVTX_PositionalData1(t *testing.T) {
	var e18456 model.Event
	ok := winevent.Normalize(&e18456, winevent.Input{
		Channel:  "Application",
		Provider: "MSSQLSERVER",
		EventID:  18456,
		Data: map[string]string{
			"Data1": "sa,  Reason: Password did not match that for the login provided.,  [CLIENT: 203.0.113.84]",
		},
	})
	if !ok {
		t.Fatal("Event 18456 with Data1 was not normalized")
	}
	if e18456.EventType != model.EventSQLLoginFailed {
		t.Errorf("EventType = %q, want %q", e18456.EventType, model.EventSQLLoginFailed)
	}
	if e18456.Extra["login"] != "sa" || e18456.User != "sa" {
		t.Errorf("login/User = %q/%q, want sa", e18456.Extra["login"], e18456.User)
	}
	if e18456.Extra["client"] != "203.0.113.84" || e18456.NetworkSource != "203.0.113.84" {
		t.Errorf("client/NetworkSource = %q/%q, want 203.0.113.84", e18456.Extra["client"], e18456.NetworkSource)
	}

	// Explicit named LoginName/ClientIP must take precedence over Data1.
	var eNamed model.Event
	winevent.Normalize(&eNamed, winevent.Input{
		Channel:  "Application",
		Provider: "MSSQLSERVER",
		EventID:  18456,
		Data: map[string]string{
			"LoginName": "appuser",
			"ClientIP":  "198.51.100.10",
			"Data1":     "sa,  Reason: Password did not match.,  [CLIENT: 203.0.113.84]",
		},
	})
	if eNamed.User != "appuser" || eNamed.NetworkSource != "198.51.100.10" {
		t.Errorf("named values overwritten: user=%q src=%q", eNamed.User, eNamed.NetworkSource)
	}

	// Event 15457 preserves positional Data1 ("xp_cmdshell, 0, 1") cleanly.
	var e15457 model.Event
	ok = winevent.Normalize(&e15457, winevent.Input{
		Channel:  "Application",
		Provider: "MSSQLSERVER",
		EventID:  15457,
		Data: map[string]string{
			"Data1": "xp_cmdshell, 0, 1",
		},
	})
	if !ok {
		t.Fatal("Event 15457 with Data1 was not normalized")
	}
	if e15457.EventType != model.EventSQLMessage || e15457.Extra["sql_data.Data1"] != "xp_cmdshell, 0, 1" {
		t.Errorf("unexpected 15457 normalization: %+v", e15457)
	}
}

func TestMSSQLSecurityAudit33205(t *testing.T) {
	auditText := "Audit event: event_time:2026-04-15 10:15:00.0000000\n" +
		"action_id:LGIF\n" +
		"succeeded:false\n" +
		"server_principal_name:sa\n" +
		"server_instance_name:DB01\\PROD\n" +
		"database_name:master\n" +
		"client_ip:203.0.113.55\n" +
		"application_name:sqlcmd\n" +
		"statement:CREATE LOGIN backdoor WITH PASSWORD = 'TopSecretPassword!'\n"

	var ev model.Event
	ok := winevent.Normalize(&ev, winevent.Input{
		Channel:  "Security",
		Provider: "MSSQLSERVER$AUDIT",
		EventID:  33205,
		Data:     map[string]string{"Data1": auditText},
	})
	if !ok {
		t.Fatal("Event 33205 on Security channel was not normalized")
	}
	if ev.EventType != model.EventMSSQLAudit || ev.User != "sa" || ev.NetworkSource != "203.0.113.55" {
		t.Fatalf("unexpected 33205 event: %+v", ev)
	}
	if ev.Extra["sql_action"] != "LGIF" || ev.Extra["outcome"] != "failed" || ev.Extra["sql_instance"] != `DB01\PROD` {
		t.Fatalf("unexpected 33205 extra: %+v", ev.Extra)
	}
	if strings.Contains(ev.Extra["sql_statement"], "TopSecretPassword!") {
		t.Fatalf("expected password redacted in sql_statement, got %q", ev.Extra["sql_statement"])
	}
}
