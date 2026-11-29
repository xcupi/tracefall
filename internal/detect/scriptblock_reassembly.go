package detect

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

// PowerShell writes a long script block as several 4104 records sharing one
// ScriptBlockId, numbered MessageNumber 1..MessageTotal. The parser stores
// each record as its own event and must keep doing so: every record is
// separate evidence with its own record number. Reassembly is a derived,
// read-only view built at analysis time. It never edits the original events,
// and it never joins text across a gap: a missing middle part would make two
// unrelated fragments look like one string.

// Reassembly status values.
const (
	// Every part 1..MessageTotal is present.
	ScriptBlockComplete = "complete"
	// MessageTotal is recorded and at least one numbered part is absent.
	ScriptBlockPartial = "partial"
	// MessageTotal was not recorded (older imports, CSV exports). Parts may
	// be contiguous from 1, but the last part cannot be confirmed.
	ScriptBlockTotalUnknown = "total_not_recorded"
)

// ScriptBlockPart is one source record's place in a reassembled block.
type ScriptBlockPart struct {
	Number    int       `json:"message_number"`
	EventID   string    `json:"event_id"`
	RecordID  string    `json:"evtx_record_id"`
	Timestamp time.Time `json:"timestamp"`
}

// ReassembledScriptBlock is the derived view of one host's script block.
type ReassembledScriptBlock struct {
	Host          string `json:"host"`
	ScriptBlockID string `json:"script_block_id"`
	// Total is MessageTotal as recorded; 0 when not recorded.
	Total    int    `json:"message_total"`
	Status   string `json:"status"`
	Complete bool   `json:"complete"`
	// Missing lists part numbers known to be absent (gaps below the highest
	// part seen, plus numbers up to Total when Total is recorded).
	Missing []int `json:"missing_parts,omitempty"`
	// DuplicateParts counts extra copies of an already-seen part number
	// (the same record imported twice). Only the first copy is used.
	DuplicateParts int               `json:"duplicate_parts,omitempty"`
	Parts          []ScriptBlockPart `json:"parts"`
	// Text joins the contiguous parts starting at 1, in order.
	Text      string        `json:"-"`
	Events    []model.Event `json:"-"`
	FirstSeen time.Time     `json:"first_seen"`
	LastSeen  time.Time     `json:"last_seen"`
}

// ReassembleScriptBlocks groups 4104 fragments by host and ScriptBlockId and
// orders them by MessageNumber. Events that are not script-block records, or
// carry no ScriptBlockId or no valid MessageNumber, are ignored. Output order
// is deterministic: first-seen time, then host, then block id.
func ReassembleScriptBlocks(events []model.Event) []ReassembledScriptBlock {
	type group struct {
		host, sbid string
		total      int
		byNum      map[int]model.Event
		dups       int
	}
	groups := map[string]*group{}
	var order []string
	for _, e := range events {
		if e.EventType != model.EventPowerShellScript || e.Extra["log_type"] != "script_block" {
			continue
		}
		sbid := strings.TrimSpace(e.Extra["script_block_id"])
		num, err := strconv.Atoi(strings.TrimSpace(e.Extra["message_number"]))
		if sbid == "" || err != nil || num < 1 {
			continue
		}
		host := strings.ToUpper(strings.TrimSpace(e.Host))
		k := host + "\x00" + strings.ToLower(sbid)
		g := groups[k]
		if g == nil {
			g = &group{host: e.Host, sbid: sbid, byNum: map[int]model.Event{}}
			groups[k] = g
			order = append(order, k)
		}
		if t, err := strconv.Atoi(strings.TrimSpace(e.Extra["message_total"])); err == nil && t > g.total {
			g.total = t
		}
		if _, seen := g.byNum[num]; seen {
			g.dups++
			continue
		}
		g.byNum[num] = e
	}

	out := make([]ReassembledScriptBlock, 0, len(order))
	for _, k := range order {
		g := groups[k]
		nums := make([]int, 0, len(g.byNum))
		for n := range g.byNum {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		b := ReassembledScriptBlock{Host: g.host, ScriptBlockID: g.sbid, Total: g.total, DuplicateParts: g.dups}
		upper := nums[len(nums)-1]
		if g.total > upper {
			upper = g.total
		}
		var text strings.Builder
		contiguous := true
		for n := 1; n <= upper; n++ {
			e, ok := g.byNum[n]
			if !ok {
				b.Missing = append(b.Missing, n)
				contiguous = false
				continue
			}
			b.Parts = append(b.Parts, ScriptBlockPart{Number: n, EventID: e.ID, RecordID: e.Extra["evtx_record_id"], Timestamp: e.Timestamp})
			b.Events = append(b.Events, e)
			if contiguous {
				text.WriteString(e.CommandLine)
			}
		}
		b.Text = text.String()
		b.FirstSeen, b.LastSeen = timeRange(b.Events)
		switch {
		case len(b.Missing) > 0:
			b.Status = ScriptBlockPartial
		case g.total == 0:
			b.Status = ScriptBlockTotalUnknown
		default:
			b.Status, b.Complete = ScriptBlockComplete, true
		}
		out = append(out, b)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].FirstSeen.Equal(out[j].FirstSeen) {
			return out[i].FirstSeen.Before(out[j].FirstSeen)
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].ScriptBlockID < out[j].ScriptBlockID
	})
	return out
}
