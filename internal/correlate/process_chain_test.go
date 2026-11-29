package correlate

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestBuildProcessChains_CapsRepetitiveSignaturesAndPreservesAttackChains(t *testing.T) {
	base := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	var events []model.Event

	// 100 identical xargs -> md5sum pairs.
	for i := 0; i < 100; i++ {
		pPID := int64(10000 + i*2)
		cPID := int64(10000 + i*2 + 1)
		ts := base.Add(time.Duration(i) * time.Second)
		events = append(events,
			model.Event{
				ID: fmt.Sprintf("xargs-%03d", i), CaseID: "case01", CollectionID: "col01",
				Host: "SRV-LIN01", EventType: model.EventProcessCreate,
				ProcessName: "xargs", PID: pPID, Timestamp: ts,
			},
			model.Event{
				ID: fmt.Sprintf("md5-%03d", i), CaseID: "case01", CollectionID: "col01",
				Host: "SRV-LIN01", EventType: model.EventProcessCreate,
				ProcessName: "md5sum", ParentProcessName: "xargs", PID: cPID, PPID: pPID,
				Timestamp: ts.Add(100 * time.Millisecond),
			},
		)
	}

	// Distinct multi-step attack chain: nginx -> bash -> curl.
	atkBase := base.Add(5 * time.Minute)
	events = append(events,
		model.Event{
			ID: "atk-nginx", CaseID: "case01", CollectionID: "col01",
			Host: "SRV-LIN01", EventType: model.EventProcessCreate,
			ProcessName: "nginx", PID: 500, Timestamp: atkBase,
		},
		model.Event{
			ID: "atk-bash", CaseID: "case01", CollectionID: "col01",
			Host: "SRV-LIN01", EventType: model.EventProcessCreate,
			ProcessName: "bash", ParentProcessName: "nginx", PID: 501, PPID: 500,
			Timestamp: atkBase.Add(time.Second),
		},
		model.Event{
			ID: "atk-curl", CaseID: "case01", CollectionID: "col01",
			Host: "SRV-LIN01", EventType: model.EventProcessCreate,
			ProcessName: "curl", ParentProcessName: "bash", PID: 502, PPID: 501,
			Timestamp: atkBase.Add(2 * time.Second),
		},
	)

	got := BuildProcessChains("case01", events)

	// Expect exactly maxChainsPerSignature (10) xargs->md5sum + 2 attack links = 12.
	if len(got) != maxChainsPerSignature+2 {
		t.Fatalf("got %d chains, want %d", len(got), maxChainsPerSignature+2)
	}

	counts := map[string]int{}
	for _, c := range got {
		counts[c.Title]++
	}
	if counts["xargs -> md5sum"] != maxChainsPerSignature {
		t.Errorf("xargs -> md5sum count = %d, want %d", counts["xargs -> md5sum"], maxChainsPerSignature)
	}
	if counts["nginx -> bash"] != 1 || counts["bash -> curl"] != 1 {
		t.Errorf("attack chain links not preserved: %+v", counts)
	}

	// Verify deterministic order independent of input slice ordering.
	reversed := make([]model.Event, len(events))
	for i := range events {
		reversed[len(events)-1-i] = events[i]
	}
	again := BuildProcessChains("case01", reversed)
	if !reflect.DeepEqual(got, again) {
		t.Fatalf("capped process chains depend on input order")
	}
}

func TestBuildProcessChains_CaseCapPrioritizesDeeperNonSelfChains(t *testing.T) {
	base := time.Date(2026, 3, 15, 11, 0, 0, 0, time.UTC)
	var events []model.Event

	// 550 distinct 1-hop chains (plus 50 self-spawning chains) to exceed maxProcessChainsPerCase (500).
	for i := 0; i < 550; i++ {
		pPID := int64(20000 + i*2)
		cPID := int64(20000 + i*2 + 1)
		ts := base.Add(time.Duration(i) * time.Second)
		pName := fmt.Sprintf("worker_%03d", i)
		cName := fmt.Sprintf("helper_%03d", i)
		if i < 50 {
			cName = pName // self-spawning
		}
		events = append(events,
			model.Event{
				ID: fmt.Sprintf("p-%03d", i), CaseID: "case01", CollectionID: "col01",
				Host: "SRV-LIN01", EventType: model.EventProcessCreate,
				ProcessName: pName, PID: pPID, Timestamp: ts,
			},
			model.Event{
				ID: fmt.Sprintf("c-%03d", i), CaseID: "case01", CollectionID: "col01",
				Host: "SRV-LIN01", EventType: model.EventProcessCreate,
				ProcessName: cName, ParentProcessName: pName, PID: cPID, PPID: pPID,
				Timestamp: ts.Add(50 * time.Millisecond),
			},
		)
	}

	// Late multi-step attack chain: nginx -> bash -> curl must survive the 500-chain cap.
	atkBase := base.Add(20 * time.Minute)
	events = append(events,
		model.Event{
			ID: "late-nginx", CaseID: "case01", CollectionID: "col01",
			Host: "SRV-LIN01", EventType: model.EventProcessCreate,
			ProcessName: "nginx", PID: 9001, Timestamp: atkBase,
		},
		model.Event{
			ID: "late-bash", CaseID: "case01", CollectionID: "col01",
			Host: "SRV-LIN01", EventType: model.EventProcessCreate,
			ProcessName: "bash", ParentProcessName: "nginx", PID: 9002, PPID: 9001,
			Timestamp: atkBase.Add(time.Second),
		},
		model.Event{
			ID: "late-curl", CaseID: "case01", CollectionID: "col01",
			Host: "SRV-LIN01", EventType: model.EventProcessCreate,
			ProcessName: "curl", ParentProcessName: "bash", PID: 9003, PPID: 9002,
			Timestamp: atkBase.Add(2 * time.Second),
		},
	)

	got := BuildProcessChains("case01", events)
	if len(got) != maxProcessChainsPerCase {
		t.Fatalf("got %d chains, want cap %d", len(got), maxProcessChainsPerCase)
	}
	found := map[string]bool{}
	for _, c := range got {
		found[c.Title] = true
	}
	if !found["nginx -> bash"] || !found["bash -> curl"] {
		t.Fatalf("multi-step attack chain was evicted by case cap")
	}
	// Self-spawning chains should have been dropped before non-self-spawning chains.
	if found["worker_000 -> worker_000"] {
		t.Errorf("self-spawning chain should have lower priority than non-self-spawning chains")
	}
}
