package winevent_test

import (
	"testing"

	"tracefall/internal/evtx/evtxgen"
	nativeevtx "tracefall/internal/parsers/evtx"
)

// A 4104 script block split across records carries MessageNumber and
// MessageTotal. Reassembly needs the total to tell a complete block from a
// partial one, so the normalizer must keep it next to message_number.
func TestPowerShell4104_KeepsMessageTotal(t *testing.T) {
	recs := []evtxgen.Event{
		{RecordID: 10, Timestamp: crossTime, Computer: "host01", Channel: "Microsoft-Windows-PowerShell/Operational", Provider: "Microsoft-Windows-PowerShell", EventID: 4104,
			Data: map[string]string{"MessageNumber": "1", "MessageTotal": "2", "ScriptBlockText": "$a = \"C:\\Window", "ScriptBlockId": "sb-1", "Path": ""}},
		{RecordID: 11, Timestamp: crossTime, Computer: "host01", Channel: "Microsoft-Windows-PowerShell/Operational", Provider: "Microsoft-Windows-PowerShell", EventID: 4104,
			Data: map[string]string{"MessageNumber": "2", "MessageTotal": "2", "ScriptBlockText": "s\\x.txt\"", "ScriptBlockId": "sb-1", "Path": ""}},
	}
	res, err := nativeevtx.New().Parse(writeBytes(t, "PS.evtx", evtxgen.Build(recs)))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("events=%d", len(res.Events))
	}
	for i, e := range res.Events {
		if e.Extra["message_total"] != "2" {
			t.Errorf("event %d message_total=%q want 2", i, e.Extra["message_total"])
		}
		if e.Extra["message_number"] == "" || e.Extra["script_block_id"] != "sb-1" {
			t.Errorf("event %d lost fragment identity: %v", i, e.Extra)
		}
	}
}
