package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestLLMIntegration_SaveUpdateRemoveAndRestartPersistence(t *testing.T) {
	mux, svc := newTestRouterWithService(t)
	dataDir := t.TempDir()
	if err := svc.ConfigureLLMStorage(dataDir, "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}

	var st llmIntegrationInfo
	rec := doJSON(t, mux, "GET", "/api/admin/integrations/llm", nil, &st)
	if rec.Code != 200 || st.Configured || st.Source != "none" || !st.Editable || st.ReasoningEffort != "auto" || st.EffectiveReasoningEffort != "" {
		t.Fatalf("initial GET: %d %+v", rec.Code, st)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("missing Cache-Control: no-store")
	}

	const secretKey = "sk-synthetic-api-key-never-echo-987654321"
	rec = doJSON(t, mux, "PUT", "/api/admin/integrations/llm", map[string]any{
		"base_url": "https://api.deepseek.com/",
		"model":    "deepseek-chat",
		"api_key":  secretKey,
	}, &st)
	if rec.Code != 200 || !st.Configured || st.Source != "saved" || !st.Editable || st.BaseURL != "https://api.deepseek.com" || st.Model != "deepseek-chat" || st.Destination != "api.deepseek.com" || st.Local {
		t.Fatalf("PUT save: %d %+v body=%s", rec.Code, st, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretKey) || strings.Contains(rec.Body.String(), "sk-synthetic") || strings.Contains(rec.Body.String(), "987654321") {
		t.Fatalf("API key or fragment leaked in PUT response: %s", rec.Body.String())
	}

	// Verify 0700 directory and 0600 file permissions.
	root := filepath.Join(dataDir, ".integrations")
	cfgPath := filepath.Join(root, "llm.json")
	for p, perm := range map[string]os.FileMode{root: 0700, cfgPath: 0600} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if info.Mode().Perm() != perm {
			t.Fatalf("%s perm = %o want %o", p, info.Mode().Perm(), perm)
		}
	}

	// GET never exposes api_key or any fragment of it.
	rec = doJSON(t, mux, "GET", "/api/admin/integrations/llm", nil, &st)
	if rec.Code != 200 || !st.Configured || st.Source != "saved" {
		t.Fatalf("GET saved: %d %+v", rec.Code, st)
	}
	if strings.Contains(rec.Body.String(), secretKey) || strings.Contains(rec.Body.String(), "api_key") {
		t.Fatalf("API key exposed in GET response: %s", rec.Body.String())
	}

	// Update base_url and model without re-sending api_key preserves saved key.
	rec = doJSON(t, mux, "PUT", "/api/admin/integrations/llm", map[string]any{
		"base_url": "http://127.0.0.1:11434/v1",
		"model":    "llama3.1",
	}, &st)
	if rec.Code != 200 || !st.Configured || st.BaseURL != "http://127.0.0.1:11434/v1" || st.Model != "llama3.1" || st.Destination != "127.0.0.1" || !st.Local {
		t.Fatalf("PUT partial update: %d %+v body=%s", rec.Code, st, rec.Body.String())
	}

	// Restart persistence: fresh service loads saved credentials.
	mux2, svc2 := newTestRouterWithService(t)
	if err := svc2.ConfigureLLMStorage(dataDir, "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	var st2 llmIntegrationInfo
	rec = doJSON(t, mux2, "GET", "/api/admin/integrations/llm", nil, &st2)
	if rec.Code != 200 || !st2.Configured || st2.Source != "saved" || st2.BaseURL != "http://127.0.0.1:11434/v1" || st2.Model != "llama3.1" || !st2.Local {
		t.Fatalf("restarted GET: %d %+v", rec.Code, st2)
	}

	// DELETE removes saved credentials and file.
	rec = doJSON(t, mux, "DELETE", "/api/admin/integrations/llm", nil, &st)
	if rec.Code != 200 || st.Configured || st.Source != "none" || st.BaseURL != "" || st.Model != "" {
		t.Fatalf("DELETE: %d %+v", rec.Code, st)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("credential file still present after DELETE: %v", err)
	}
}

func TestLLMIntegration_EnvPrecedenceAndRejectsOAuthProviders(t *testing.T) {
	// Reject CLI and OAuth providers cleanly.
	for _, badProvider := range []string{"codex" + "-cli", "device-oauth", "oauth", "openai-oauth"} {
		_, svc := newTestRouterWithService(t)
		err := svc.ConfigureLLMStorage(t.TempDir(), badProvider, "", "synthetic-test-key", "gpt-4o-mini", "")
		if err == nil {
			t.Errorf("provider %q should be rejected", badProvider)
		}
		if svc.llm.snapshot().Configured() {
			t.Errorf("rejected provider %q left client configured", badProvider)
		}
	}

	// TRACEFALL_LLM_PROVIDER=none disables LLM and makes UI read-only.
	muxNone, svcNone := newTestRouterWithService(t)
	if err := svcNone.ConfigureLLMStorage(t.TempDir(), "none", "https://api.deepseek.com", "synthetic-ignored-key", "deepseek-chat", ""); err != nil {
		t.Fatal(err)
	}
	var st llmIntegrationInfo
	doJSON(t, muxNone, "GET", "/api/admin/integrations/llm", nil, &st)
	if st.Configured || st.Source != "environment" || st.Editable {
		t.Fatalf("provider=none status: %+v", st)
	}
	if rec := doJSON(t, muxNone, "PUT", "/api/admin/integrations/llm", map[string]any{"base_url": "https://api.deepseek.com", "model": "m", "api_key": "k"}, nil); rec.Code != 409 {
		t.Fatalf("env none should refuse PUT: %d", rec.Code)
	}

	// Env vars take precedence over saved UI config and make UI read-only.
	dataDir := t.TempDir()
	muxEnv, svcEnv := newTestRouterWithService(t)
	if err := svcEnv.ConfigureLLMStorage(dataDir, "openai-compatible", "", "synthetic-env-key-value", "deepseek-4.1-flash", ""); err != nil {
		t.Fatal(err)
	}
	doJSON(t, muxEnv, "GET", "/api/admin/integrations/llm", nil, &st)
	if !st.Configured || st.Source != "environment" || st.Editable || st.BaseURL != "https://api.deepseek.com" || st.Model != "deepseek-4.1-flash" || st.ReasoningEffort != "auto" || st.EffectiveReasoningEffort != "max" {
		t.Fatalf("env status: %+v", st)
	}
	for _, method := range []string{"PUT", "DELETE"} {
		var body any
		if method == "PUT" {
			body = map[string]any{"base_url": "https://api.deepseek.com", "model": "other", "api_key": "other-key"}
		}
		if rec := doJSON(t, muxEnv, method, "/api/admin/integrations/llm", body, nil); rec.Code != 409 {
			t.Fatalf("env override allowed %s: %d %s", method, rec.Code, rec.Body.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".integrations", "llm.json")); !os.IsNotExist(err) {
		t.Fatal("environment credentials must never be written to disk")
	}
}

func TestLLMIntegration_TestEndpointRequiresAckAndSendsSyntheticOnly(t *testing.T) {
	mux, svc := newTestRouterWithService(t)
	stub := newLLMStub(t, svc, true)
	stub.answer = func(_ string) (int, string) {
		return 200, chatBody("TRACEFALL_TEST_OK")
	}

	// Missing acknowledge -> 403, zero requests sent.
	if rec := doJSON(t, mux, "POST", "/api/admin/integrations/llm/test", map[string]any{"acknowledge": false}, nil); rec.Code != 403 {
		t.Fatalf("expected 403 without acknowledge, got %d %s", rec.Code, rec.Body.String())
	}
	if stub.count() != 0 {
		t.Fatal("unacknowledged test sent a request")
	}

	// Acknowledged -> 200, sends ONLY the exact fixed synthetic prompt.
	var resp map[string]any
	rec := doJSON(t, mux, "POST", "/api/admin/integrations/llm/test", map[string]any{"acknowledge": true}, &resp)
	if rec.Code != 200 || resp["ok"] != true {
		t.Fatalf("test failed: %d %s", rec.Code, rec.Body.String())
	}
	if stub.count() != 1 {
		t.Fatalf("expected 1 test request, got %d", stub.count())
	}
	req := stub.last()
	if req.System != "" || req.User != llmSyntheticTest {
		t.Fatalf("unexpected test payload: system=%q user=%q", req.System, req.User)
	}

	// Auth failure -> 400 without exposing API key.
	stub.answer = func(_ string) (int, string) { return 401, `{"error":{"message":"bad key stub-llm-key"}}` }
	rec = doJSON(t, mux, "POST", "/api/admin/integrations/llm/test", map[string]any{"acknowledge": true}, nil)
	if rec.Code != 400 || strings.Contains(rec.Body.String(), "stub-llm-key") {
		t.Fatalf("auth failure: %d %s", rec.Code, rec.Body.String())
	}
}

func TestLLMIntegration_ValidationSymlinkAndAdminGuards(t *testing.T) {
	mux, svc := newTestRouterWithService(t)
	if err := svc.ConfigureLLMStorage(t.TempDir(), "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []any{
		map[string]any{"base_url": "ftp://api.example/v1", "model": "m", "api_key": "secret-val-123"},
		map[string]any{"base_url": "https://user:pass@api.example/v1", "model": "m", "api_key": "secret-val-123"},
		map[string]any{"base_url": "https://api.example/v1?x=1", "model": "m", "api_key": "secret-val-123"},
		map[string]any{"base_url": "https://api.example/v1", "model": "", "api_key": "secret-val-123"},
		map[string]any{"base_url": "https://api.example/v1", "model": "m", "api_key": ""},
		map[string]any{"base_url": "https://api.example/v1", "model": "m", "api_key": "secret-val-123", "reasoning_effort": "extreme"},
		map[string]any{"base_url": "https://api.example/v1", "model": "m", "api_key": "secret-val-123", "unknown": "x"},
		map[string]any{"base_url": "https://api.example/v1", "model": "m", "api_key": 12345},
	} {
		rec := doJSON(t, mux, "PUT", "/api/admin/integrations/llm", bad, nil)
		if rec.Code != 400 || strings.Contains(rec.Body.String(), "secret-val-123") {
			t.Fatalf("bad input %+v -> %d %s", bad, rec.Code, rec.Body.String())
		}
	}

	// Refuse symlink for .integrations/llm.json.
	d := t.TempDir()
	target := filepath.Join(d, "do-not-touch")
	if err := os.WriteFile(target, []byte("KEEP"), 0600); err != nil {
		t.Fatal(err)
	}
	intDir := filepath.Join(d, "data", ".integrations")
	if err := os.MkdirAll(intDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(intDir, "llm.json")); err == nil {
		_, svcSym := newTestRouterWithService(t)
		if err := svcSym.ConfigureLLMStorage(filepath.Join(d, "data"), "", "", "", "", ""); err == nil {
			t.Fatal("symlinked llm.json was accepted")
		}
		b, _ := os.ReadFile(target)
		if string(b) != "KEEP" {
			t.Fatal("symlink target was modified")
		}
	}

	// Analyst role gets 403 on all /api/admin/integrations/llm routes.
	f := newAuthFixture(t, time.Hour)
	f.mustCreateUser(t, "analyst1", "a-long-test-password", model.RoleAnalyst)
	analyst, _ := f.login(t, "analyst1", "a-long-test-password")
	for _, route := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/admin/integrations/llm", nil},
		{"PUT", "/api/admin/integrations/llm", map[string]any{"base_url": "https://api.deepseek.com", "model": "m", "api_key": "k"}},
		{"DELETE", "/api/admin/integrations/llm", nil},
		{"POST", "/api/admin/integrations/llm/test", map[string]any{"acknowledge": true}},
		{"POST", "/api/admin/integrations/llm/models", map[string]any{}},
	} {
		if rec := analyst.do(route.method, route.path, route.body); rec.Code != 403 {
			t.Fatalf("analyst allowed %s %s: %d", route.method, route.path, rec.Code)
		}
	}

	// Foreign Origin is blocked.
	for _, origin := range []string{"https://foreign.invalid", "null"} {
		req := httptest.NewRequest("PUT", "http://127.0.0.1/api/admin/integrations/llm", strings.NewReader(`{"base_url":"https://api.deepseek.com","model":"m","api_key":"k"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Tracefall-Client", "dashboard")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("foreign origin %q allowed: %d", origin, rec.Code)
		}
	}
}

func TestLLM_MandatoryPseudonymizationBeforeHTTPAndRestoreOnReturn(t *testing.T) {
	mux, svc := newTestRouterWithService(t)
	stub := newLLMStub(t, svc, false)

	c := createTestCase(t, mux, "Pseudonymization E2E")
	col := model.Collection{ID: "22222222-3333-4444-8555-666666666666", CaseID: c.ID, SourceType: model.SourceTypeDiskImage, IngestionStatus: model.CollectionStatusPending}
	sf := model.SourceFile{ID: "sf-p1", CaseID: c.ID, CollectionID: col.ID, OriginalFilename: "Security.evtx", Path: "Windows/System32/winevt/Logs/Security.evtx",
		ImportStatus: model.SourceFileImported, Supported: true, Parser: "evtx@1", ArtifactType: "windows_event_log"}
	if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{sf}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 3, 14, 9, 30, 0, 0, time.UTC)
	ev1 := model.Event{
		ID: "ev-p1", CaseID: c.ID, CollectionID: col.ID, SourceFileID: sf.ID, Timestamp: t0,
		EventType: "process_creation", ArtifactType: "windows_event_log",
		Host: "HOST-A", User: `CORP\jdoe`, DedupHash: "d-ev-p1",
		ProcessName: "powershell.exe", ParentProcessName: "winword.exe", EventID: 4688,
		CommandLine:   `powershell.exe -File C:\Users\jdoe\AppData\Local\Temp\stage.ps1 -Mail jdoe@corp.example -Sid S-1-5-21-3623811015-3361044348-30300820-1013 -Target 203.0.113.42`,
		FilePath:      `C:\Users\jdoe\AppData\Local\Temp\stage.ps1`,
		NetworkSource: "10.20.30.40", NetworkDest: "203.0.113.42", NetworkDestPort: 443,
		Extra: map[string]string{"TargetDomainName": "corp.example"},
	}
	if err := svc.store.SaveEvents([]model.Event{ev1}); err != nil {
		t.Fatal(err)
	}
	f1 := model.Finding{
		ID: "fnd-p1", CaseID: c.ID, RuleID: "office-spawns-powershell",
		Title:    "Office spawned PowerShell on HOST-A",
		Severity: "high", Confidence: "medium",
		Description:      `CORP\jdoe ran C:\Users\jdoe\AppData\Local\Temp\stage.ps1 from 10.20.30.40 to 203.0.113.42 using jdoe@corp.example (S-1-5-21-3623811015-3361044348-30300820-1013).`,
		SupportingEvents: []string{"ev-p1"}, Techniques: []string{"T1059.001"}, FirstSeen: t0, LastSeen: t0, CreatedAt: t0,
	}
	if err := svc.store.SaveFindings([]model.Finding{f1}); err != nil {
		t.Fatal(err)
	}
	setLevel(t, mux, c.ID, "pseudonymized")

	privTokRe := regexp.MustCompile(`\[IP_PRIV_\d+\]`)
	sidTokRe := regexp.MustCompile(`\[SIDDOM_\d+\]`)
	emailTokRe := regexp.MustCompile(`\[EMAIL_\d+\]`)

	stub.answer = func(user string) (int, string) {
		h := hostTokRe.FindString(user)
		u := userTokRe.FindString(user)
		pub := ipTokRe.FindString(user)
		priv := privTokRe.FindString(user)
		sid := sidTokRe.FindString(user)
		em := emailTokRe.FindString(user)
		return 200, chatBody("Verify whether " + u + " on " + h + " (" + priv + ", S-1-5-21-" + sid + "-1013, " + em + ") contacting " + pub + " on port 443 reflects unauthorized initial access or an authorized script. [F1, E1]")
	}

	// 1) Narrative path
	if rec := startNarr(t, mux, c.ID, true); rec.Code != http.StatusAccepted {
		t.Fatalf("start narrative: %d %s", rec.Code, rec.Body.String())
	}
	st := waitNarr(t, svc, c.ID)
	if st.Latest == nil || st.Latest.Status != model.NarrativeOK || len(st.Latest.Sentences) != 1 {
		t.Fatalf("narrative result: %+v", st.Latest)
	}

	rawSent := string(stub.last().Raw)
	for _, secret := range []string{"HOST-A", "jdoe", "corp.example", "10.20.30.40", "203.0.113.42", "3623811015", "3361044348", "30300820"} {
		if strings.Contains(strings.ToLower(rawSent), strings.ToLower(secret)) {
			t.Fatalf("raw identifier %q leaked in HTTP payload to LLM:\n%s", secret, rawSent)
		}
	}
	for _, tok := range []string{"[HOST_", "[USER_", "[DOMAIN_", "[IP_PRIV_", "[IP_PUB_", "S-1-5-21-[SIDDOM_", "[EMAIL_"} {
		if !strings.Contains(rawSent, tok) {
			t.Fatalf("expected pseudonym token %q in HTTP payload:\n%s", tok, rawSent)
		}
	}

	restored := st.Latest.Sentences[0].Text
	for _, want := range []string{"HOST-A", "jdoe", "10.20.30.40", "203.0.113.42", "jdoe@corp.example", "S-1-5-21-3623811015-3361044348-30300820"} {
		if !strings.Contains(restored, want) {
			t.Errorf("expected de-pseudonymized %q in returned draft: %q", want, restored)
		}
	}
	if strings.Contains(restored, "[HOST_") || strings.Contains(restored, "[USER_") || strings.Contains(restored, "[IP_") {
		t.Errorf("unresolved pseudonym token left in returned draft: %q", restored)
	}

	// 2) Case Review path also pseudonymizes before HTTP and restores on return
	pr := reviewPreview(t, mux, c.ID)
	if code := reviewStart(t, mux, c.ID, true, pr.PreviewKey); code != http.StatusAccepted {
		t.Fatalf("start case review: %d", code)
	}
	rv := waitReview(t, svc, c.ID)
	if rv.Latest == nil || rv.Latest.Status != model.NarrativeOK || len(rv.Latest.Sentences) != 1 {
		t.Fatalf("case review result: %+v", rv.Latest)
	}
	reviewSent := string(stub.last().Raw)
	for _, secret := range []string{"HOST-A", "jdoe", "corp.example", "10.20.30.40", "203.0.113.42", "3623811015"} {
		if strings.Contains(strings.ToLower(reviewSent), strings.ToLower(secret)) {
			t.Fatalf("raw identifier %q leaked in Case Review HTTP payload:\n%s", secret, reviewSent)
		}
	}
}

func TestNarrativeAndReview_NoAdditionalInsightOmittedFromReport(t *testing.T) {
	mux, svc := newTestRouterWithService(t)
	stub := newLLMStub(t, svc, true)
	id := caseWithFindings(t, svc, mux, nil)

	// 1. Model explicitly returns NO_ADDITIONAL_INSIGHT sentinel.
	stub.answer = func(_ string) (int, string) {
		return 200, chatBody("NO_ADDITIONAL_INSIGHT")
	}
	if rec := startNarr(t, mux, id, false); rec.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}
	st := waitNarr(t, svc, id)
	if st.Run.State != "finished" || st.Latest == nil || st.Latest.Status != model.NarrativeNoAdditionalInsight || len(st.Latest.Sentences) != 0 {
		t.Fatalf("expected no_additional_insight: run=%+v latest=%+v", st.Run, st.Latest)
	}
	b, err := svc.buildReport(id, time.Date(2026, 3, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	html := string(b.HTML)
	if strings.Contains(html, "<h3>Appendix E") {
		t.Fatal("Appendix E must be omitted when LLM returned NO_ADDITIONAL_INSIGHT")
	}
	if !strings.Contains(html, "added no additional insight beyond deterministic findings") {
		t.Fatal("General limitations must state no additional insight was added")
	}

	// 2. Model returns only a verbatim restatement of Finding 1 -> dropped as redundant -> omitted from report.
	stub.answer = func(user string) (int, string) {
		h := hostTokRe.FindString(user)
		return 200, chatBody("Office spawned PowerShell on " + h + ". [F1]")
	}
	if rec := startNarr(t, mux, id, false); rec.Code != http.StatusAccepted {
		t.Fatalf("start redundant: %d %s", rec.Code, rec.Body.String())
	}
	st = waitNarr(t, svc, id)
	if st.Run.State != "finished" || st.Latest == nil || st.Latest.Status != model.NarrativeNoAdditionalInsight || st.Latest.Reasons["redundant_restatement"] != 1 {
		t.Fatalf("expected redundant_restatement -> no_additional_insight: %+v", st.Latest)
	}
	b, err = svc.buildReport(id, time.Date(2026, 3, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b.HTML), "<h3>Appendix E") {
		t.Fatal("Appendix E must be omitted when all LLM sentences were redundant restatements")
	}

	// 3. Case review returns NO_ADDITIONAL_INSIGHT cleanly.
	stub.answer = func(_ string) (int, string) {
		return 200, chatBody("NO_ADDITIONAL_INSIGHT")
	}
	pr := reviewPreview(t, mux, id)
	if code := reviewStart(t, mux, id, false, pr.PreviewKey); code != http.StatusAccepted {
		t.Fatalf("start review: %d", code)
	}
	rv := waitReview(t, svc, id)
	if rv.Run.State != "finished" || rv.Latest == nil || rv.Latest.Status != model.NarrativeNoAdditionalInsight || len(rv.Latest.Sentences) != 0 {
		raw, _ := json.Marshal(rv)
		t.Fatalf("expected review no_additional_insight: %s", raw)
	}
}

func TestLLMIntegration_ReasoningEffortPersistenceAutoAndManualOverride(t *testing.T) {
	var seenEffort string
	var sawEffortKey bool
	routerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		v, ok := req["reasoning_effort"]
		sawEffortKey = ok
		if s, _ := v.(string); ok {
			seenEffort = s
		} else {
			seenEffort = ""
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"combo/deepseek-4.1-flash","choices":[{"message":{"role":"assistant","content":"TRACEFALL_TEST_OK"},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n"))
	}))
	defer routerSrv.Close()

	mux, svc := newTestRouterWithService(t)
	dataDir := t.TempDir()
	if err := svc.ConfigureLLMStorage(dataDir, "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}

	// 1. Save with auto effort on deepseek-4.1-flash -> effective "max".
	var st llmIntegrationInfo
	rec := doJSON(t, mux, "PUT", "/api/admin/integrations/llm", map[string]any{
		"base_url":         routerSrv.URL,
		"model":            "combo/deepseek-4.1-flash",
		"api_key":          "synthetic-effort-key-1",
		"reasoning_effort": "auto",
	}, &st)
	if rec.Code != 200 || st.ReasoningEffort != "auto" || st.EffectiveReasoningEffort != "max" {
		t.Fatalf("PUT auto: %d %+v %s", rec.Code, st, rec.Body.String())
	}
	if rec := doJSON(t, mux, "POST", "/api/admin/integrations/llm/test", map[string]any{"acknowledge": true}, nil); rec.Code != 200 {
		t.Fatalf("POST test auto: %d %s", rec.Code, rec.Body.String())
	}
	if !sawEffortKey || seenEffort != "max" {
		t.Fatalf("auto effort sent key=%v val=%q, want max", sawEffortKey, seenEffort)
	}

	// 2. Override to "low" without re-sending api_key and verify restart persistence.
	rec = doJSON(t, mux, "PUT", "/api/admin/integrations/llm", map[string]any{
		"base_url":         routerSrv.URL,
		"model":            "combo/deepseek-4.1-flash",
		"reasoning_effort": "low",
	}, &st)
	if rec.Code != 200 || st.ReasoningEffort != "low" || st.EffectiveReasoningEffort != "low" {
		t.Fatalf("PUT low: %d %+v", rec.Code, st)
	}
	mux2, svc2 := newTestRouterWithService(t)
	if err := svc2.ConfigureLLMStorage(dataDir, "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	var st2 llmIntegrationInfo
	rec = doJSON(t, mux2, "GET", "/api/admin/integrations/llm", nil, &st2)
	if rec.Code != 200 || st2.ReasoningEffort != "low" || st2.EffectiveReasoningEffort != "low" {
		t.Fatalf("restarted GET: %d %+v", rec.Code, st2)
	}
	if rec := doJSON(t, mux2, "POST", "/api/admin/integrations/llm/test", map[string]any{"acknowledge": true}, nil); rec.Code != 200 {
		t.Fatalf("POST test low: %d %s", rec.Code, rec.Body.String())
	}
	if !sawEffortKey || seenEffort != "low" {
		t.Fatalf("low effort sent key=%v val=%q, want low", sawEffortKey, seenEffort)
	}

	// 3. Explicit "none" omits reasoning_effort from request body.
	rec = doJSON(t, mux, "PUT", "/api/admin/integrations/llm", map[string]any{
		"base_url":         routerSrv.URL,
		"model":            "combo/deepseek-4.1-flash",
		"reasoning_effort": "none",
	}, &st)
	if rec.Code != 200 || st.ReasoningEffort != "none" || st.EffectiveReasoningEffort != "" {
		t.Fatalf("PUT none: %d %+v", rec.Code, st)
	}
	if rec := doJSON(t, mux, "POST", "/api/admin/integrations/llm/test", map[string]any{"acknowledge": true}, nil); rec.Code != 200 {
		t.Fatalf("POST test none: %d %s", rec.Code, rec.Body.String())
	}
	if sawEffortKey {
		t.Fatalf("reasoning_effort should be omitted for none, got %q", seenEffort)
	}

	// 4. Env var TRACEFALL_LLM_REASONING_EFFORT validation and override.
	_, svcBadEnv := newTestRouterWithService(t)
	if err := svcBadEnv.ConfigureLLMStorage(t.TempDir(), "openai-compatible", routerSrv.URL, "synthetic-env-key", "gpt-6.1-terra", "turbo"); err == nil {
		t.Fatal("invalid TRACEFALL_LLM_REASONING_EFFORT should fail")
	}
	muxEnv, svcEnv := newTestRouterWithService(t)
	if err := svcEnv.ConfigureLLMStorage(t.TempDir(), "openai-compatible", routerSrv.URL, "synthetic-env-key", "gpt-6.1-terra", "medium"); err != nil {
		t.Fatal(err)
	}
	var stEnv llmIntegrationInfo
	doJSON(t, muxEnv, "GET", "/api/admin/integrations/llm", nil, &stEnv)
	if stEnv.ReasoningEffort != "medium" || stEnv.EffectiveReasoningEffort != "medium" {
		t.Fatalf("env effort status: %+v", stEnv)
	}
}

func TestLLMIntegration_ModelsDiscoveryEndpointSavedEnvAndOverrides(t *testing.T) {
	const expectedKey = "synthetic-models-key-never-echo"
	modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/models" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+expectedKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid key ` + expectedKey + `"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"combo/deepseek-4.1-flash"},{"id":"gpt-6.1-terra"},{"id":"claude-sonnet-5.5"},{"id":"plain-model"}]}`))
	}))
	defer modelsSrv.Close()

	mux, svc := newTestRouterWithService(t)
	if err := svc.ConfigureLLMStorage(t.TempDir(), "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}

	// Missing key before configuration -> 400.
	if rec := doJSON(t, mux, "POST", "/api/admin/integrations/llm/models", map[string]any{"base_url": modelsSrv.URL}, nil); rec.Code != 400 {
		t.Fatalf("missing key: got %d %s", rec.Code, rec.Body.String())
	}

	// Bad base_url -> 400, never echoes api_key.
	if rec := doJSON(t, mux, "POST", "/api/admin/integrations/llm/models", map[string]any{"base_url": "ftp://bad.invalid", "api_key": expectedKey}, nil); rec.Code != 400 || strings.Contains(rec.Body.String(), expectedKey) {
		t.Fatalf("bad base_url: got %d %s", rec.Code, rec.Body.String())
	}

	// Explicit override before saving -> 200 with defaults annotated and no key echo.
	var resp struct {
		Models []struct {
			ID                     string `json:"id"`
			DefaultReasoningEffort string `json:"default_reasoning_effort"`
		} `json:"models"`
	}
	rec := doJSON(t, mux, "POST", "/api/admin/integrations/llm/models", map[string]any{
		"base_url": modelsSrv.URL,
		"api_key":  expectedKey,
	}, &resp)
	if rec.Code != 200 || len(resp.Models) != 4 {
		t.Fatalf("POST /models override: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), expectedKey) {
		t.Fatalf("API key leaked in /models response: %s", rec.Body.String())
	}
	if resp.Models[0].ID != "combo/deepseek-4.1-flash" || resp.Models[0].DefaultReasoningEffort != "max" ||
		resp.Models[1].ID != "gpt-6.1-terra" || resp.Models[1].DefaultReasoningEffort != "high" ||
		resp.Models[2].ID != "claude-sonnet-5.5" || resp.Models[2].DefaultReasoningEffort != "medium" ||
		resp.Models[3].ID != "plain-model" || resp.Models[3].DefaultReasoningEffort != "" {
		t.Fatalf("unexpected models payload: %+v", resp.Models)
	}

	// Bad API key -> 400 without echoing key.
	rec = doJSON(t, mux, "POST", "/api/admin/integrations/llm/models", map[string]any{
		"base_url": modelsSrv.URL,
		"api_key":  "wrong-key-value",
	}, nil)
	if rec.Code != 400 || strings.Contains(rec.Body.String(), expectedKey) || strings.Contains(rec.Body.String(), "wrong-key-value") {
		t.Fatalf("bad key: %d %s", rec.Code, rec.Body.String())
	}

	// After saving, empty JSON body falls back to saved BaseURL and saved API key.
	if rec := doJSON(t, mux, "PUT", "/api/admin/integrations/llm", map[string]any{
		"base_url": modelsSrv.URL,
		"model":    "gpt-6.1-terra",
		"api_key":  expectedKey,
	}, nil); rec.Code != 200 {
		t.Fatalf("PUT save: %d %s", rec.Code, rec.Body.String())
	}
	resp.Models = nil
	rec = doJSON(t, mux, "POST", "/api/admin/integrations/llm/models", map[string]any{}, &resp)
	if rec.Code != 200 || len(resp.Models) != 4 {
		t.Fatalf("POST /models saved fallback: %d %s", rec.Code, rec.Body.String())
	}

	// Works when managed by environment variables (empty body uses env BaseURL + env key).
	muxEnv, svcEnv := newTestRouterWithService(t)
	if err := svcEnv.ConfigureLLMStorage(t.TempDir(), "openai-compatible", modelsSrv.URL, expectedKey, "gpt-6.1-terra", "auto"); err != nil {
		t.Fatal(err)
	}
	resp.Models = nil
	rec = doJSON(t, muxEnv, "POST", "/api/admin/integrations/llm/models", nil, &resp)
	if rec.Code != 200 || len(resp.Models) != 4 {
		t.Fatalf("POST /models env fallback: %d %s", rec.Code, rec.Body.String())
	}
	// Refuses sending env API key to a different base_url without an explicit api_key.
	if rec := doJSON(t, muxEnv, "POST", "/api/admin/integrations/llm/models", map[string]any{"base_url": "https://other.invalid/v1"}, nil); rec.Code != 400 {
		t.Fatalf("env key redirect should be rejected: %d %s", rec.Code, rec.Body.String())
	}
}
