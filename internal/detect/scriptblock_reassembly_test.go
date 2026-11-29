package detect

import (
	"strconv"
	"testing"
	"time"

	"tracefall/internal/model"
)

var sbBase = time.Date(2026, 1, 15, 12, 18, 40, 0, time.UTC)

// sbPart builds one redacted 4104 fragment the way the winevent normalizer
// stores it: text in CommandLine, identity in Extra.
func sbPart(host, sbid string, num, total int, record, text string) model.Event {
	extra := map[string]string{
		"log_type":        "script_block",
		"script_block_id": sbid,
		"message_number":  strconv.Itoa(num),
		"evtx_record_id":  record,
	}
	if total > 0 {
		extra["message_total"] = strconv.Itoa(total)
	}
	return model.Event{
		ID:           "ev-" + host + "-" + record,
		Timestamp:    sbBase.Add(time.Duration(num) * time.Millisecond),
		Host:         host,
		EventType:    model.EventPowerShellScript,
		EventID:      4104,
		ArtifactType: model.ArtifactWindowsEventLog,
		CommandLine:  text,
		Extra:        extra,
	}
}

func TestReassemble_OrdersPartsAndKeepsProvenance(t *testing.T) {
	evs := []model.Event{
		sbPart("HOST-A", "sb-1", 2, 3, "102", "B"),
		sbPart("HOST-A", "sb-1", 3, 3, "103", "C"),
		sbPart("HOST-A", "sb-1", 1, 3, "101", "A"),
	}
	got := ReassembleScriptBlocks(evs)
	if len(got) != 1 {
		t.Fatalf("blocks=%d want 1", len(got))
	}
	b := got[0]
	if b.Text != "ABC" || !b.Complete || b.Status != ScriptBlockComplete || b.Total != 3 {
		t.Fatalf("got text=%q complete=%v status=%q total=%d", b.Text, b.Complete, b.Status, b.Total)
	}
	var recs []string
	for _, p := range b.Parts {
		recs = append(recs, p.RecordID)
	}
	if len(recs) != 3 || recs[0] != "101" || recs[1] != "102" || recs[2] != "103" {
		t.Fatalf("part provenance %v", recs)
	}
	if len(b.Events) != 3 || b.Events[0].ID != "ev-HOST-A-101" {
		t.Fatalf("supporting events not ordered: %v", b.Events)
	}
	// The original events must be untouched.
	if evs[0].CommandLine != "B" || evs[2].Extra["message_number"] != "1" {
		t.Fatal("reassembly altered an original event")
	}
}

func TestReassemble_PartialNamesMissingParts(t *testing.T) {
	got := ReassembleScriptBlocks([]model.Event{
		sbPart("HOST-A", "sb-1", 1, 4, "101", "A"),
		sbPart("HOST-A", "sb-1", 3, 4, "103", "C"),
	})
	if len(got) != 1 {
		t.Fatalf("blocks=%d", len(got))
	}
	b := got[0]
	if b.Complete || b.Status != ScriptBlockPartial {
		t.Fatalf("status=%q complete=%v", b.Status, b.Complete)
	}
	if len(b.Missing) != 2 || b.Missing[0] != 2 || b.Missing[1] != 4 {
		t.Fatalf("missing=%v want [2 4]", b.Missing)
	}
	// Only the contiguous prefix is joined: gluing part 3 onto part 1 would
	// fabricate text that was never one string.
	if b.Text != "A" {
		t.Fatalf("text=%q want contiguous prefix A", b.Text)
	}
}

func TestReassemble_TotalNotRecordedIsNotComplete(t *testing.T) {
	got := ReassembleScriptBlocks([]model.Event{
		sbPart("HOST-A", "sb-1", 1, 0, "101", "A"),
		sbPart("HOST-A", "sb-1", 2, 0, "102", "B"),
	})
	if len(got) != 1 || got[0].Status != ScriptBlockTotalUnknown || got[0].Complete || got[0].Text != "AB" {
		t.Fatalf("got %+v", got)
	}
}

func TestReassemble_SeparatesHostsAndIgnoresDuplicateCopies(t *testing.T) {
	a1 := sbPart("HOST-A", "sb-1", 1, 2, "101", "A")
	dup := a1
	dup.ID = "ev-copy"
	got := ReassembleScriptBlocks([]model.Event{
		a1, dup,
		sbPart("HOST-A", "sb-1", 2, 2, "102", "B"),
		sbPart("HOST-B", "sb-1", 1, 1, "900", "Z"),
		{ID: "other", EventType: model.EventProcessCreate, Host: "HOST-A"},
	})
	if len(got) != 2 {
		t.Fatalf("blocks=%d want 2 (one per host)", len(got))
	}
	for _, b := range got {
		switch b.Host {
		case "HOST-A":
			if b.Text != "AB" || !b.Complete || len(b.Parts) != 2 || b.DuplicateParts != 1 {
				t.Fatalf("HOST-A %+v", b)
			}
		case "HOST-B":
			if b.Text != "Z" || !b.Complete {
				t.Fatalf("HOST-B %+v", b)
			}
		default:
			t.Fatalf("unexpected host %q", b.Host)
		}
	}
}
