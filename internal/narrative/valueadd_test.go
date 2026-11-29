package narrative

import (
	"strings"
	"testing"

	"tracefall/internal/model"
)

func TestEvaluateValueAdd_SentinelReturnsNoAdditionalInsight(t *testing.T) {
	findings := []model.Finding{fi("f-1", "high", "e-1")}
	for _, raw := range []string{
		"NO_ADDITIONAL_INSIGHT",
		"  no_additional_insight  ",
		"NO_ADDITIONAL_INSIGHT.",
		"`NO_ADDITIONAL_INSIGHT`",
		"unclassified | NO_ADDITIONAL_INSIGHT",
	} {
		res := EvaluateValueAdd(raw, nil, findings)
		if !res.NoAdditionalInsight || res.Usable || len(res.Kept) != 0 {
			t.Errorf("%q: got %+v", raw, res)
		}
		if res.Reasons[ReasonNoAdditionalInsight] != 1 {
			t.Errorf("%q: reasons = %+v", raw, res.Reasons)
		}
	}
}

func TestValidate_SentinelIsNotAnError(t *testing.T) {
	pr := mustPrepare(t, basicInput())
	d, err := pr.Validate("NO_ADDITIONAL_INSIGHT")
	if err != nil {
		t.Fatalf("sentinel should not fail validation: %v", err)
	}
	if !d.NoAdditionalInsight || len(d.Sentences) != 0 || d.Reasons[ReasonNoAdditionalInsight] != 1 {
		t.Fatalf("unexpected draft: %+v", d)
	}

	rev, err := PrepareReview(ReviewInput{
		CaseID:   "case-1",
		Findings: []model.Finding{fi("f-1", "high", "e-1")},
		Events:   []model.Event{ev("e-1", nil)},
		Names:    Names{Hosts: []string{"host01"}, Users: []string{"CORP\\alice"}, Domains: []string{"corp.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rd, err := rev.Validate("NO_ADDITIONAL_INSIGHT")
	if err != nil || !rd.NoAdditionalInsight || len(rd.Sentences) != 0 {
		t.Fatalf("review sentinel: draft=%+v err=%v", rd, err)
	}
}

func TestEvaluateValueAdd_DropsRedundantSingleFindingRestatements(t *testing.T) {
	f1 := model.Finding{
		ID:          "f-1",
		Title:       "Office spawned PowerShell on HOST-A",
		Description: "jdoe opened a document on HOST-A that started powershell.exe talking to 203.0.113.9",
	}
	f2 := model.Finding{
		ID:          "f-2",
		Title:       "Encoded PowerShell command",
		Description: "PowerShell ran an encoded command on HOST-A",
	}
	findings := []model.Finding{f1, f2}

	// Pure title repeat and pure description paraphrase of a single finding are dropped.
	redundant := []Sentence{
		{Text: "Office spawned PowerShell on HOST-A.", Cites: []Cite{{Kind: "finding", ID: "f-1"}}},
		{Text: "jdoe opened a document on HOST-A that started powershell.exe talking to 203.0.113.9.", Cites: []Cite{{Kind: "finding", ID: "f-1"}}},
	}
	res := EvaluateValueAdd("raw", redundant, findings)
	if !res.NoAdditionalInsight || res.Usable || len(res.Kept) != 0 || res.Dropped != 2 {
		t.Fatalf("expected all redundant lines dropped: %+v", res)
	}
	if res.Reasons[ReasonRedundantRestatement] != 2 || res.Reasons[ReasonNoAdditionalInsight] != 1 {
		t.Fatalf("unexpected reasons: %+v", res.Reasons)
	}
}

func TestEvaluateValueAdd_KeepsSynthesisGapsHypothesesAndNextSteps(t *testing.T) {
	f1 := model.Finding{
		ID:          "f-1",
		Title:       "Office spawned PowerShell on HOST-A",
		Description: "jdoe opened a document on HOST-A that started powershell.exe talking to 203.0.113.9",
	}
	f2 := model.Finding{
		ID:          "f-2",
		Title:       "Encoded PowerShell command",
		Description: "PowerShell ran an encoded command on HOST-A",
	}
	findings := []model.Finding{f1, f2}

	mixed := []Sentence{
		// Redundant single-finding restatement -> dropped
		{Text: "Office spawned PowerShell on HOST-A.", Cites: []Cite{{Kind: "finding", ID: "f-1"}}},
		// Cross-finding synthesis -> kept
		{Text: "Office spawned PowerShell on HOST-A and executed an encoded payload in the same window.", Cites: []Cite{{Kind: "finding", ID: "f-1"}, {Kind: "finding", ID: "f-2"}}},
		// Single finding + event synthesis -> kept
		{Text: "The document launch on HOST-A aligns with process creation event records.", Cites: []Cite{{Kind: "finding", ID: "f-1"}, {Kind: "event", ID: "e-1"}}},
		// Single finding with analytical hypothesis / next-step cue -> kept
		{Text: "Office spawned PowerShell on HOST-A; verify whether this was an authorized macro or phishing initial access.", Cites: []Cite{{Kind: "finding", ID: "f-1"}}},
		// Review claim kind "gap" -> kept
		{Kind: "gap", Text: "Office spawned PowerShell on HOST-A.", Cites: []Cite{{Kind: "finding", ID: "f-1"}}},
	}

	res := EvaluateValueAdd("raw", mixed, findings)
	if res.NoAdditionalInsight || !res.Usable || res.Dropped != 1 || len(res.Kept) != 4 {
		t.Fatalf("unexpected mixed result: %+v", res)
	}
	if res.Reasons[ReasonRedundantRestatement] != 1 {
		t.Fatalf("unexpected reasons: %+v", res.Reasons)
	}
}

func TestValidate_DropsRedundantRestatementEndToEnd(t *testing.T) {
	pr, host, user, ip := answerFor(t)
	// Exact paraphrase of F1 title/description only
	ans := "Office spawned PowerShell on " + host + ". [F1]\n" +
		user + " opened a document on " + host + " that started powershell.exe talking to " + ip + ". [F1]"
	d, err := pr.Validate(ans)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !d.NoAdditionalInsight || len(d.Sentences) != 0 || d.Rejected != 2 || d.Reasons[ReasonRedundantRestatement] != 2 {
		t.Fatalf("expected no_additional_insight after dropping redundant lines: %+v", d)
	}
}

func TestPrompts_InstructValueAddAndSentinel(t *testing.T) {
	pr := mustPrepare(t, basicInput())
	for _, want := range []string{"Do NOT merely repeat or paraphrase", "NO_ADDITIONAL_INSIGHT", "attack-chain synthesis", "hypotheses"} {
		if !strings.Contains(pr.System, want) {
			t.Errorf("narrative prompt missing %q", want)
		}
	}
	rev, err := PrepareReview(ReviewInput{
		CaseID: "case-1",
		Events: []model.Event{ev("e-1", nil)},
		Names:  Names{Hosts: []string{"host01"}, Users: []string{"CORP\\alice"}, Domains: []string{"corp.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Do NOT merely repeat or paraphrase", "NO_ADDITIONAL_INSIGHT"} {
		if !strings.Contains(rev.System, want) {
			t.Errorf("review prompt missing %q", want)
		}
	}
}
