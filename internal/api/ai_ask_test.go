package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestAIAsk_ValidationEgressAckAndPseudonymization(t *testing.T) {
	mux, svc := newTestRouterWithService(t)
	id := caseWithFindings(t, svc, mux, nil)
	url := "/api/cases/" + id + "/enrich/ask"

	// 1. Empty question rejected with 400.
	if rec := doJSON(t, mux, "POST", url, map[string]any{"question": "   ", "acknowledge": true}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty question: got %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// 2. Unconfigured LLM rejected with 501.
	if rec := doJSON(t, mux, "POST", url, map[string]any{"question": "Summarize the attack chain", "acknowledge": true}, nil); rec.Code != http.StatusNotImplemented {
		t.Fatalf("unconfigured llm: got %d, want 501 (%s)", rec.Code, rec.Body.String())
	}

	// 3. Configure external (non-local) LLM stub.
	stub := newLLMStub(t, svc, false)
	stub.answer = func(user string) (int, string) {
		return 200, chatBody(
			"**Initial Access**: Activity on [HOST_1] by [USER_1] warrants verification against authorized change tickets. [F1, E1]\n" +
				"- Next check: review parent process lineage and network egress for [HOST_1]. [F1]",
		)
	}

	// Default egress is "none" -> 403.
	if rec := doJSON(t, mux, "POST", url, map[string]any{"question": "What happened?", "acknowledge": true}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("egress none: got %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	if stub.count() != 0 {
		t.Fatalf("stub called while egress was none")
	}

	// Raise egress to pseudonymized.
	if rec := doJSON(t, mux, "PUT", "/api/cases/"+id+"/egress", map[string]any{"level": "pseudonymized"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("put egress: %d %s", rec.Code, rec.Body.String())
	}

	// Missing external acknowledgement -> 403.
	if rec := doJSON(t, mux, "POST", url, map[string]any{"question": "What happened?", "acknowledge": false}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("missing ack: got %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	if stub.count() != 0 {
		t.Fatalf("stub called without ack")
	}

	// 4. Ask a question containing real host, user, and public IP from the case.
	// Verify real values are pseudonymized BEFORE leaving the server, and
	// restored in the validated answer returned to the examiner.
	var resp AIAskResponse
	rec := doJSON(t, mux, "POST", url, map[string]any{
		"question":    "What did alice run on host01 talking to 203.0.113.9 and what should I check next?",
		"acknowledge": true,
	}, &resp)
	if rec.Code != http.StatusOK {
		t.Fatalf("ask ok: got %d (%s)", rec.Code, rec.Body.String())
	}
	sent := stub.last()
	if strings.Contains(strings.ToLower(sent.User), "host01") || strings.Contains(strings.ToLower(sent.User), "alice") || strings.Contains(sent.User, "203.0.113.9") {
		t.Fatalf("question leaked real names/IPs to external LLM:\n%s", sent.User)
	}
	if len(resp.Sentences) != 2 {
		t.Fatalf("expected 2 validated sentences, got %d (rejected=%d reasons=%v)", len(resp.Sentences), resp.Rejected, resp.Reasons)
	}
	if !strings.Contains(resp.Sentences[0].Text, "host01") || !strings.Contains(resp.Sentences[0].Text, "alice") {
		t.Fatalf("real names were not restored locally: %q", resp.Sentences[0].Text)
	}
	if strings.Contains(resp.Sentences[0].Text, "**") {
		t.Fatalf("markdown bold was not stripped: %q", resp.Sentences[0].Text)
	}
	if len(resp.Sentences[0].Cites) != 2 {
		t.Fatalf("expected 2 citations on sentence 0, got %+v", resp.Sentences[0].Cites)
	}
	if resp.PayloadSHA256 == "" || resp.Model == "" {
		t.Fatalf("missing metadata in response: %+v", resp)
	}

	// 5. Verify audit entries were recorded.
	audit, err := svc.store.ListAuditLog(id)
	if err != nil {
		t.Fatal(err)
	}
	var sawReq, sawDone bool
	for _, a := range audit {
		if a.Action == "ai_ask_requested" {
			sawReq = true
		}
		if a.Action == "ai_ask_completed" {
			sawDone = true
		}
	}
	if !sawReq || !sawDone {
		t.Fatalf("expected ai_ask_requested & ai_ask_completed audit entries, got req=%v done=%v", sawReq, sawDone)
	}
}

func TestAIAsk_EmptyCaseReturns422(t *testing.T) {
	mux, svc := newTestRouterWithService(t)
	newLLMStub(t, svc, true)
	c, err := svc.CreateCase("Empty Case", "none")
	if err != nil {
		t.Fatal(err)
	}
	rec := doJSON(t, mux, "POST", "/api/cases/"+c.ID+"/enrich/ask", map[string]any{
		"question":    "Anything suspicious?",
		"acknowledge": true,
	}, nil)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty case ask: got %d, want 422 (%s)", rec.Code, rec.Body.String())
	}
}
