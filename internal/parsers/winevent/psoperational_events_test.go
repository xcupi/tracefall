package winevent_test

import (
	"strings"
	"testing"

	"tracefall/internal/evtx/evtxgen"
	nativeevtx "tracefall/internal/parsers/evtx"
	"tracefall/internal/parsers/winevent"
)

func psOpInput(eventID int, data map[string]string) winevent.Input {
	if data == nil {
		data = map[string]string{}
	}
	return winevent.Input{Channel: psOpChannel, Provider: psOpProvider, EventID: eventID, Data: data}
}

// 40961/40962/53504 are console/runspace lifecycle markers. They say a host
// started, became ready, or opened its IPC listener; they carry no command,
// no script text and no proof that anything was executed or by whom.
func TestPowerShellOperational_MapsLifecycleRecords(t *testing.T) {
	cases := []struct {
		name string
		id   int
		data map[string]string
		want map[string]string
	}{
		{"40961 console starting", 40961, nil, map[string]string{"action": "console_starting"}},
		{"40962 console ready", 40962, nil, map[string]string{"action": "console_ready"}},
		{"53504 ipc listener", 53504, map[string]string{"param1": "98188", "param2": "DefaultAppDomain"}, map[string]string{"action": "ipc_listener_started", "process_id": "98188", "app_domain": "DefaultAppDomain"}},
		{"8193 runspace created", 8193, map[string]string{"param1": "11111111-2222-3333-4444-555555555555"}, map[string]string{"action": "runspace_created", "instance_id": "11111111-2222-3333-4444-555555555555"}},
		{"8194 runspace pool", 8194, map[string]string{"InstanceId": "11111111-2222-3333-4444-555555555555", "MinRunspaces": "1", "MaxRunspaces": "4"}, map[string]string{"action": "runspace_pool_created", "instance_id": "11111111-2222-3333-4444-555555555555", "min_runspaces": "1", "max_runspaces": "4"}},
		{"8195 pool opening", 8195, nil, map[string]string{"action": "runspace_pool_opening"}},
		{"8197 state changed", 8197, map[string]string{"param1": "Broken"}, map[string]string{"action": "runspace_state_changed", "runspace_state": "Broken"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := psOpInput(tc.id, tc.data)
			e, ok := g02Direct(in)
			if !ok {
				t.Fatalf("%d from the PowerShell Operational provider/channel was not mapped", tc.id)
			}
			g02Expect(t, e, "powershell_engine_lifecycle", "", "", tc.want)
			if e.CommandLine != "" {
				t.Errorf("lifecycle record populated CommandLine: %q", e.CommandLine)
			}
			if e.User != "" {
				t.Errorf("User = %q; no EventData account name is present", e.User)
			}
			g02Gate(t, in)
		})
	}
}

func TestPowerShellOperational_RunspaceIDsWithoutIdentifiersStayUnmapped(t *testing.T) {
	for _, tc := range []struct {
		id   int
		data map[string]string
	}{
		{53504, map[string]string{}},
		{8193, map[string]string{}},
		{8194, map[string]string{"MinRunspaces": "1"}},
		{8197, map[string]string{}},
	} {
		e, ok := g02Direct(psOpInput(tc.id, tc.data))
		if ok || e.EventType != "" {
			t.Errorf("%d with %v mapped as %q", tc.id, tc.data, e.EventType)
		}
	}
}

// 8196/12039 are ETW transfer bookkeeping ("Modifying activity Id and
// correlating"), emitted as a pair per pipeline; 32784 is a transport error
// with no command content. They remain counted, not mapped: the documented
// meaning is bookkeeping, and mapping them would add tens of thousands of
// rows with no analytic value. 4100 remains the pipeline-error mapper.
func TestPowerShellOperational_BookkeepingIDsStayUnmapped(t *testing.T) {
	for _, in := range []winevent.Input{
		psOpInput(8196, nil),
		psOpInput(12039, nil),
		psOpInput(32784, map[string]string{"ErrorCode": "1", "ErrorMessage": "x", "PipelineId": "p", "SessionId": "s", "StackTrace": "t"}),
	} {
		e, ok := g02Direct(in)
		if ok || e.EventType != "" {
			t.Errorf("PowerShell id %d mapped as %q", in.EventID, e.EventType)
		}
	}
}

// A 4104 block split across records is NOT merged by the normalizer: each
// source record stays one event, and only explicit ScriptBlockId /
// MessageNumber / MessageTotal are retained so the detect layer can reassemble
// by recorded identity. Reassembly never invents a join for records that do
// not carry those fields.
func TestPowerShell4104_MultiPartFragmentsStaySeparate(t *testing.T) {
	recs := []evtxgen.Event{
		{RecordID: 10, Timestamp: crossTime, Computer: "host01", Channel: psOpChannel, Provider: psOpProvider, EventID: 4104,
			Data: map[string]string{"MessageNumber": "1", "MessageTotal": "3", "ScriptBlockId": "d935e781-cc00-4e95-953c-2049f9e0ee38", "ScriptBlockText": "$a = \"C:\\Window", "Path": ""}},
		{RecordID: 11, Timestamp: crossTime, Computer: "host01", Channel: psOpChannel, Provider: psOpProvider, EventID: 4104,
			Data: map[string]string{"MessageNumber": "2", "MessageTotal": "3", "ScriptBlockId": "d935e781-cc00-4e95-953c-2049f9e0ee38", "ScriptBlockText": "s\\x.txt\"", "Path": ""}},
		{RecordID: 12, Timestamp: crossTime, Computer: "host01", Channel: psOpChannel, Provider: psOpProvider, EventID: 4104,
			Data: map[string]string{"MessageNumber": "3", "MessageTotal": "3", "ScriptBlockId": "d935e781-cc00-4e95-953c-2049f9e0ee38", "ScriptBlockText": "; Get-Process", "Path": ""}},
	}
	res, err := nativeevtx.New().Parse(writeBytes(t, "PS.evtx", evtxgen.Build(recs)))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("events=%d, want 3 separate fragments (no cross-record merge in the normalizer)", len(res.Events))
	}
	for i, e := range res.Events {
		if e.Extra["script_block_id"] != "d935e781-cc00-4e95-953c-2049f9e0ee38" || e.Extra["message_total"] != "3" || e.Extra["message_number"] == "" {
			t.Errorf("fragment %d lost explicit block identity: %v", i, e.Extra)
		}
		if e.CommandLine == "" || strings.Contains(e.CommandLine, "Get-Process") && i != 2 {
			t.Errorf("fragment %d carries another fragment's text: %q", i, e.CommandLine)
		}
	}
}

func TestPowerShell4104_NoExplicitFragmentIdentityStaysSingle(t *testing.T) {
	recs := []evtxgen.Event{
		{RecordID: 20, Timestamp: crossTime, Computer: "host01", Channel: psOpChannel, Provider: psOpProvider, EventID: 4104,
			Data: map[string]string{"ScriptBlockText": "Get-Process", "Path": ""}},
		{RecordID: 21, Timestamp: crossTime, Computer: "host01", Channel: psOpChannel, Provider: psOpProvider, EventID: 4104,
			Data: map[string]string{"ScriptBlockText": "Get-Service", "Path": ""}},
	}
	res, err := nativeevtx.New().Parse(writeBytes(t, "PS.evtx", evtxgen.Build(recs)))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("events=%d, want 2", len(res.Events))
	}
	for _, e := range res.Events {
		if e.Extra["script_block_id"] != "" || e.Extra["message_number"] != "" || e.Extra["message_total"] != "" {
			t.Errorf("fragment identity invented without explicit fields: %v", e.Extra)
		}
	}
}

// Script-block and module-logging text is data. Secret-shaped values are
// masked before the text reaches CommandLine; ordinary command text stays.
func TestPowerShellScriptText_SecretsRedacted(t *testing.T) {
	text := strings.Join([]string{
		`$sec = ConvertTo-SecureString -String "FakeSecure456!" -AsPlainText -Force`,
		`$cred = New-Object System.Management.Automation.PSCredential("u", (ConvertTo-SecureString "FakeSecure789!" -AsPlainText -Force))`,
		`net use \\host\share /user:u -Password "FakePass123!"`,
		`Invoke-RestMethod -Headers @{Authorization="Bearer FakeBearerGHI"} -Uri https://example.invalid/`,
		`$t = "-Token FakeTokenABC"`,
		`$k = "-ApiKey 'FakeKeyDEF'"`,
		`Get-Process`,
	}, "\n")
	secrets := []string{"FakeSecure456!", "FakeSecure789!", "FakePass123!", "FakeBearerGHI", "FakeTokenABC", "FakeKeyDEF"}
	for _, id := range []int{4104, 4103} {
		data := map[string]string{"ScriptBlockText": text, "ScriptBlockId": "sb-1", "MessageNumber": "1", "MessageTotal": "1"}
		if id == 4103 {
			data = map[string]string{"Payload": text, "ContextInfo": "HostName=ConsoleHost"}
		}
		e, ok := g02Direct(psOpInput(id, data))
		if !ok {
			t.Fatalf("%d not mapped", id)
		}
		for _, s := range secrets {
			if strings.Contains(e.CommandLine, s) {
				t.Errorf("%d kept secret %q in CommandLine: %q", id, s, e.CommandLine)
			}
		}
		if !strings.Contains(e.CommandLine, "[REDACTED]") {
			t.Errorf("%d did not mark redacted values: %q", id, e.CommandLine)
		}
		if !strings.Contains(e.CommandLine, "Get-Process") {
			t.Errorf("%d lost ordinary command text: %q", id, e.CommandLine)
		}
	}
}

// Redaction is applied to the normalized text only. The raw record keeps the
// original EventData, which is what the evidence file itself contains.
func TestPowerShell4104_RawPreservesOriginalText(t *testing.T) {
	original := `net use \\host\share -Password "FakePass123!"; Get-Process`
	recs := []evtxgen.Event{{RecordID: 30, Timestamp: crossTime, Computer: "host01", Channel: psOpChannel, Provider: psOpProvider, EventID: 4104,
		Data: map[string]string{"ScriptBlockText": original, "ScriptBlockId": "sb-raw", "MessageNumber": "1", "MessageTotal": "1", "Path": ""}}}
	res, err := nativeevtx.New().Parse(writeBytes(t, "PS.evtx", evtxgen.Build(recs)))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("events=%d raw=%d", len(res.Events), len(res.Raw))
	}
	if strings.Contains(res.Events[0].CommandLine, "FakePass123!") {
		t.Error("normalized CommandLine kept the secret")
	}
	if !strings.Contains(res.Raw[0].Raw, "FakePass123!") {
		t.Error("raw record lost the original text")
	}
}

func TestPowerShell4104_FalconNestKeyAnnotatedAndRedacted(t *testing.T) {
	// Synthetic 32-byte test key (base64 of 32 'A' bytes) — never a real key.
	synthKey := "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
	script := "### FALCON NEST ###\n$password = \"" + synthKey + "\"\n$iv = New-Object byte[] 16"

	e, ok := g02Direct(psOpInput(4104, map[string]string{
		"ScriptBlockText": script,
		"ScriptBlockId":   "sb-fn-1",
		"MessageNumber":   "1",
		"MessageTotal":    "1",
	}))
	if !ok {
		t.Fatal("4104 Falcon Nest script block was not mapped")
	}
	if strings.Contains(e.CommandLine, synthKey) {
		t.Errorf("displayed CommandLine leaked base64 key: %q", e.CommandLine)
	}
	if !strings.Contains(e.CommandLine, "$password = [REDACTED]") {
		t.Errorf("expected '$password = [REDACTED]' in CommandLine, got: %q", e.CommandLine)
	}
	if e.Extra["edr_quarantine_key_present"] != "true" || e.Extra["edr_quarantine_format"] != "falcon_nest_aes256_cbc" {
		t.Errorf("missing Falcon Nest key annotation in Extra: %+v", e.Extra)
	}

	// Ordinary 4104 without Falcon Nest marker must NOT carry the annotation.
	ePlain, ok := g02Direct(psOpInput(4104, map[string]string{
		"ScriptBlockText": `$password = "` + synthKey + `"`,
	}))
	if !ok {
		t.Fatal("plain 4104 not mapped")
	}
	if ePlain.Extra["edr_quarantine_key_present"] != "" || ePlain.Extra["edr_quarantine_format"] != "" {
		t.Errorf("plain 4104 falsely annotated: %+v", ePlain.Extra)
	}
}
