package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"tracefall/internal/enrich/llm"
	"tracefall/internal/model"
	"tracefall/internal/narrative"
)

// AIAskResponse is returned by POST /api/cases/{id}/enrich/ask.
// Every sentence has been mechanically checked against the pseudonymized
// case packet and restored to real entity names locally on the server.
type AIAskResponse struct {
	Question         string                   `json:"question"`
	Model            string                   `json:"model"`
	Destination      string                   `json:"destination"`
	Local            bool                     `json:"local"`
	PayloadSHA256    string                   `json:"payload_sha256"`
	PromptTokens     int                      `json:"prompt_tokens"`
	CompletionTokens int                      `json:"completion_tokens"`
	DurationMS       int64                    `json:"duration_ms"`
	Sentences        []narrative.Sentence     `json:"sentences"`
	Rejected         int                      `json:"rejected"`
	Reasons          map[string]int           `json:"reasons,omitempty"`
	Coverage         narrative.ReviewCoverage `json:"coverage"`
	CreatedAt        string                   `json:"created_at"`
}

// AskCaseAI answers an examiner's investigative question against the case's
// bounded parsed-case packet with full pseudonymization, egress gating,
// per-request external acknowledgement, citation validation, and audit logging.
func (s *Service) AskCaseAI(caseID, question string, ack bool) (AIAskResponse, error) {
	q := strings.TrimSpace(question)
	if q == "" {
		return AIAskResponse{}, narrative.ErrEmptyQuestion
	}
	if len([]rune(q)) > narrative.MaxAskQuestionRunes {
		return AIAskResponse{}, narrative.ErrQuestionTooLong
	}

	c, release, err := s.llm.acquire()
	if err != nil {
		return AIAskResponse{}, err
	}
	defer release()

	lvl, err := s.EgressLevel(caseID)
	if err != nil {
		return AIAskResponse{}, err
	}
	configured, allowed, local := narrativeAllowed(c, lvl)
	if !configured {
		return AIAskResponse{}, ErrNarrativeNotConfigured
	}
	if !allowed {
		return AIAskResponse{}, ErrNarrativeEgress
	}
	if !local && !ack {
		return AIAskResponse{}, ErrNarrativeNeedsAck
	}

	pr, err := s.prepareCaseReview(caseID)
	if err != nil {
		return AIAskResponse{}, err
	}
	sysMsg, userMsg, err := pr.PrepareAsk(q)
	if err != nil {
		if errors.Is(err, narrative.ErrLeak) {
			s.audit(caseID, "ai_ask_refused", model.TargetCase, caseID, "Interactive AI Q&A refused by the pseudonymization leak gate. Nothing was sent.")
			return AIAskResponse{}, ErrNarrativeRefused
		}
		return AIAskResponse{}, err
	}

	host, _ := c.Destination()
	sum := payloadHash(sysMsg, userMsg)
	s.audit(caseID, "ai_ask_requested", model.TargetCase, caseID, fmt.Sprintf(
		"Requested interactive AI Q&A to %s, model %s, egress %s, external acknowledgement=%t: %d/%d events, %d findings, %d correlations. Payload SHA-256 %s. Optional analytical draft, not findings/evidence.",
		host, c.ModelName(), lvl, !local && ack,
		pr.Coverage.EventsIncluded, pr.Coverage.EventsTotal, pr.Coverage.FindingsIncluded, pr.Coverage.CorrelationsIncluded, sum,
	))

	reqCtx := s.reqCtx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(reqCtx, 3*time.Minute)
	defer cancel()

	// Re-check egress right before dispatch so a concurrent policy downgrade
	// prevents bytes from leaving.
	curLvl, policyErr := s.EgressLevel(caseID)
	if policyErr != nil {
		return AIAskResponse{}, policyErr
	}
	if _, stillAllowed, _ := narrativeAllowed(c, curLvl); !stillAllowed {
		return AIAskResponse{}, ErrNarrativeEgress
	}

	started := time.Now()
	res, err := c.Chat(ctx, []llm.Message{
		{Role: "system", Content: sysMsg},
		{Role: "user", Content: userMsg},
	})
	durMS := time.Since(started).Milliseconds()
	if err != nil {
		s.audit(caseID, "ai_ask_failed", model.TargetCase, caseID, fmt.Sprintf("Interactive AI Q&A to %s (%s) failed: %v", host, c.ModelName(), err))
		return AIAskResponse{}, fmt.Errorf("AI request failed: %w", err)
	}

	modelUsed := c.ModelName()
	if res.Model != "" {
		modelUsed = res.Model
	}
	draft, valErr := pr.ValidateAsk(res.Content)
	if valErr != nil {
		s.audit(caseID, "ai_ask_failed", model.TargetCase, caseID, fmt.Sprintf("Interactive AI Q&A from %s (%s) had no sentences pass citation validation (%d rejected).", host, modelUsed, draft.Rejected))
		return AIAskResponse{}, fmt.Errorf("AI answer had no sentences that passed citation validation (%d rejected)", draft.Rejected)
	}

	s.audit(caseID, "ai_ask_completed", model.TargetCase, caseID, fmt.Sprintf(
		"Interactive AI Q&A completed via %s (%s): %d cited sentence(s) kept, %d dropped, %d in / %d out tokens, %dms. Payload SHA-256 %s.",
		host, modelUsed, len(draft.Sentences), draft.Rejected, res.PromptTokens, res.CompletionTokens, durMS, sum,
	))

	return AIAskResponse{
		Question:         q,
		Model:            modelUsed,
		Destination:      host,
		Local:            local,
		PayloadSHA256:    sum,
		PromptTokens:     res.PromptTokens,
		CompletionTokens: res.CompletionTokens,
		DurationMS:       durMS,
		Sentences:        draft.Sentences,
		Rejected:         draft.Rejected,
		Reasons:          draft.Reasons,
		Coverage:         pr.Coverage,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
	}, nil
}
