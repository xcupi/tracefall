package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/credentials"
	"tracefall/internal/enrich/llm"
)

const (
	llmConfigMaxBytes = 4096
	llmSyntheticTest  = "Reply exactly TRACEFALL_TEST_OK. This is a synthetic Tracefall connection test. No case data is included."
)

// One shared pointer across WithActor/WithRequest copies. A lease pins the
// active API client for an entire narrative, case review, or batch run.
type llmConfiguration struct {
	mu              sync.Mutex
	api             llm.Chatter
	path            string
	environment     bool
	envDisabled     bool
	baseURL         string
	model           string
	reasoningEffort string
	savedKey        string
	testing         bool
	active          int
	revision        uint64
	// Random per-manager generation prevents address reuse across restarts from
	// validating a previous process's planned consent.
	generation string
}

var errLLMConfigurationBusy = errors.New("an LLM integration update or connection test is in progress; wait for it to finish before starting a request")

func newLLMConfiguration() *llmConfiguration {
	return &llmConfiguration{api: llm.None{}, reasoningEffort: "auto", generation: uuid.NewString()}
}

func (m *llmConfiguration) snapshot() llm.Chatter {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.api == nil {
		return llm.None{}
	}
	return m.api
}

func (m *llmConfiguration) batchBinding() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return payloadHash(m.generation, fmt.Sprintf("%d", m.revision))
}

func (m *llmConfiguration) acquire() (llm.Chatter, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.testing {
		return nil, nil, errLLMConfigurationBusy
	}
	m.active++
	c := m.api
	if c == nil {
		c = llm.None{}
	}
	return c, func() {
		m.mu.Lock()
		m.active--
		m.mu.Unlock()
	}, nil
}

type savedLLMConfig struct {
	BaseURL         string `json:"base_url"`
	APIKey          string `json:"api_key"`
	Model           string `json:"model"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
}

func hasControlOrSpace(s string, allowSpace bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
		if !allowSpace && c == ' ' {
			return true
		}
	}
	return false
}

func validateLLMBaseURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return llm.DefaultBaseURL, nil
	}
	if len(s) > 512 || hasControlOrSpace(s, false) {
		return "", errors.New("base_url must be a valid http:// or https:// URL")
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("base_url must be an http:// or https:// URL without embedded credentials, query string, or fragment")
	}
	return strings.TrimRight(s, "/"), nil
}

func validateLLMModel(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 200 || hasControlOrSpace(s, true) {
		return "", errors.New("model name is required and must be a single line")
	}
	return s, nil
}

func validateLLMAPIKey(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 || hasControlOrSpace(s, false) {
		return "", errors.New("api_key is required and must not contain whitespace or control characters")
	}
	return s, nil
}

// ConfigureLLMStorage is called once at startup before serving requests.
// Environment variables take precedence over saved UI credentials and make the
// UI read-only. Only API-key OpenAI-compatible endpoints (or "none") are
// accepted; OAuth/CLI providers are explicitly rejected.
func (s *Service) ConfigureLLMStorage(dataDir, envProvider, envBaseURL, envKey, envModel, envReasoningEffort string) error {
	m := s.llm
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active > 0 || m.testing {
		return errLLMConfigurationBusy
	}
	m.revision++
	m.api = llm.None{}
	m.baseURL = ""
	m.model = ""
	m.reasoningEffort = "auto"
	m.savedKey = ""
	m.environment = false
	m.envDisabled = false
	m.path = ""

	prov := strings.ToLower(strings.TrimSpace(envProvider))
	if prov != "" && prov != "openai-compatible" && prov != "none" {
		m.environment = true
		m.envDisabled = true
		return errors.New("unsupported TRACEFALL_LLM_PROVIDER: only \"openai-compatible\" or \"none\" is supported (OAuth and CLI providers are not supported)")
	}

	if dataDir != "" {
		root, err := filepath.Abs(filepath.Join(dataDir, ".integrations"))
		if err != nil {
			return errors.New("could not resolve integration storage")
		}
		if st, err := os.Lstat(root); err == nil && (st.Mode()&os.ModeSymlink != 0 || !st.IsDir()) {
			return errors.New("integration storage must be a private directory, not a symlink")
		}
		if err := os.MkdirAll(root, 0700); err != nil {
			return errors.New("could not create integration storage")
		}
		if err := os.Chmod(root, 0700); err != nil {
			return errors.New("could not protect integration storage")
		}
		m.path = filepath.Join(root, "llm.json")
	}

	if prov == "none" {
		m.environment = true
		m.envDisabled = true
		return nil
	}

	envKey = strings.TrimSpace(envKey)
	envModel = strings.TrimSpace(envModel)
	envBaseURL = strings.TrimSpace(envBaseURL)
	envReasoningEffort = strings.TrimSpace(envReasoningEffort)
	if envKey != "" || envModel != "" || envBaseURL != "" || envReasoningEffort != "" {
		baseURL, err := validateLLMBaseURL(envBaseURL)
		if err != nil {
			m.environment = true
			return fmt.Errorf("invalid TRACEFALL_LLM_BASE_URL: %w", err)
		}
		effort, err := llm.NormalizeReasoningEffort(envReasoningEffort)
		if err != nil {
			m.environment = true
			return fmt.Errorf("invalid TRACEFALL_LLM_REASONING_EFFORT: %w", err)
		}
		cl := llm.New(baseURL, envKey, envModel)
		cl.ReasoningEffort = effort
		m.environment = true
		m.baseURL = baseURL
		m.model = envModel
		m.reasoningEffort = effort
		m.api = cl
		return nil
	}

	if m.path == "" {
		return nil
	}
	raw, err := credentials.ReadBounded(m.path, llmConfigMaxBytes)
	if err != nil {
		return errors.New("saved LLM credential storage could not be read; repair or remove the server credential file")
	}
	if raw == "" {
		return nil
	}
	var cfg savedLLMConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return errors.New("saved LLM credential file is invalid; repair or remove the server credential file")
	}
	baseURL, err := validateLLMBaseURL(cfg.BaseURL)
	if err != nil {
		return errors.New("saved LLM base_url is invalid; repair or remove the server credential file")
	}
	modelName, err := validateLLMModel(cfg.Model)
	if err != nil {
		return errors.New("saved LLM model is invalid; repair or remove the server credential file")
	}
	key, err := validateLLMAPIKey(cfg.APIKey)
	if err != nil {
		return errors.New("saved LLM credential is invalid; repair or remove the server credential file")
	}
	effort, err := llm.NormalizeReasoningEffort(cfg.ReasoningEffort)
	if err != nil {
		return errors.New("saved LLM reasoning_effort is invalid; repair or remove the server credential file")
	}
	cl := llm.New(baseURL, key, modelName)
	cl.ReasoningEffort = effort
	m.baseURL = baseURL
	m.model = modelName
	m.reasoningEffort = effort
	m.savedKey = key
	m.api = cl
	return nil
}

// llmIntegrationInfo never includes an API key, prefix, suffix, path, or hash.
type llmIntegrationInfo struct {
	Configured               bool   `json:"configured"`
	Source                   string `json:"source"`
	Editable                 bool   `json:"editable"`
	BaseURL                  string `json:"base_url"`
	Model                    string `json:"model"`
	ReasoningEffort          string `json:"reasoning_effort"`
	EffectiveReasoningEffort string `json:"effective_reasoning_effort"`
	Destination              string `json:"destination"`
	Local                    bool   `json:"local"`
}

func (m *llmConfiguration) infoLocked() llmIntegrationInfo {
	c := m.api
	if c == nil {
		c = llm.None{}
	}
	configured := c.Configured()
	source := "none"
	if m.environment {
		source = "environment"
	} else if configured {
		source = "saved"
	}
	dest, local := "", false
	if configured {
		dest, local = c.Destination()
	}
	modelName := m.model
	if modelName == "" && configured {
		modelName = c.ModelName()
	}
	effort := m.reasoningEffort
	if effort == "" {
		effort = "auto"
	}
	effective := ""
	if configured {
		if cl, ok := c.(*llm.Client); ok && cl != nil {
			effective = cl.EffectiveReasoningEffort()
		} else {
			tmp := &llm.Client{Model: modelName, ReasoningEffort: effort}
			effective = tmp.EffectiveReasoningEffort()
		}
	}
	return llmIntegrationInfo{
		Configured:               configured,
		Source:                   source,
		Editable:                 m.path != "" && !m.environment,
		BaseURL:                  m.baseURL,
		Model:                    modelName,
		ReasoningEffort:          effort,
		EffectiveReasoningEffort: effective,
		Destination:              dest,
		Local:                    local,
	}
}

func (h *handlers) getLLMIntegration(w http.ResponseWriter, r *http.Request) {
	m := h.svc.llm
	m.mu.Lock()
	info := m.infoLocked()
	m.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, info)
}

func (h *handlers) saveLLMIntegration(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BaseURL         string `json:"base_url"`
		APIKey          string `json:"api_key"`
		Model           string `json:"model"`
		ReasoningEffort string `json:"reasoning_effort"`
	}
	if !integrationJSON(w, r, &body) {
		return
	}
	m := h.svc.llm
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active > 0 || m.testing {
		writeError(w, 409, "An LLM request or connection test is in flight. Wait for it to finish before changing LLM settings.")
		return
	}
	if m.environment {
		writeError(w, 409, "LLM settings are managed by server environment variables. Change or remove them in the server environment and restart.")
		return
	}
	if m.path == "" {
		writeError(w, 503, "Credential storage is not configured on this server")
		return
	}
	baseURL, err := validateLLMBaseURL(body.BaseURL)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	modelName, err := validateLLMModel(body.Model)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	effort, err := llm.NormalizeReasoningEffort(body.ReasoningEffort)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	key := strings.TrimSpace(body.APIKey)
	if key == "" && m.savedKey != "" {
		key = m.savedKey
	}
	key, err = validateLLMAPIKey(key)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	raw, err := json.Marshal(savedLLMConfig{BaseURL: baseURL, APIKey: key, Model: modelName, ReasoningEffort: effort})
	if err != nil || len(raw) > llmConfigMaxBytes {
		writeError(w, 400, "LLM configuration exceeds the maximum allowed size")
		return
	}
	if err := credentials.WriteBounded(m.path, string(raw), llmConfigMaxBytes); err != nil {
		writeError(w, 500, "Could not update server credential storage; active LLM settings were not changed")
		return
	}
	cl := llm.New(baseURL, key, modelName)
	cl.ReasoningEffort = effort
	m.revision++
	m.baseURL = baseURL
	m.model = modelName
	m.reasoningEffort = effort
	m.savedKey = key
	m.api = cl
	h.svc.auditSecurity("", "integration_llm_saved", "integration", "llm", principalFrom(r).Username, "LLM API configuration saved on the server; no provider request was sent.")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, m.infoLocked())
}

func (h *handlers) removeLLMIntegration(w http.ResponseWriter, r *http.Request) {
	m := h.svc.llm
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active > 0 || m.testing {
		writeError(w, 409, "An LLM request or connection test is in flight. Wait for it to finish before removing LLM settings.")
		return
	}
	if m.environment {
		writeError(w, 409, "LLM settings are managed by server environment variables. Change or remove them in the server environment and restart.")
		return
	}
	if m.path == "" {
		writeError(w, 503, "Credential storage is not configured on this server")
		return
	}
	if err := credentials.RemoveBounded(m.path, llmConfigMaxBytes); err != nil {
		writeError(w, 500, "Could not remove server credential storage; active LLM settings were not changed")
		return
	}
	m.revision++
	m.baseURL = ""
	m.model = ""
	m.reasoningEffort = "auto"
	m.savedKey = ""
	m.api = llm.None{}
	h.svc.auditSecurity("", "integration_llm_removed", "integration", "llm", principalFrom(r).Username, "LLM API credentials removed from active configuration and server file; stored case drafts are unchanged.")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, m.infoLocked())
}

func optionalIntegrationJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeError(w, 415, "application/json is required")
		return false
	}
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, llmConfigMaxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		writeError(w, 400, "invalid integration settings JSON")
		return false
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		writeError(w, 400, "one JSON object is required")
		return false
	}
	return true
}

func (h *handlers) listLLMModels(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BaseURL string `json:"base_url"`
		APIKey  string `json:"api_key"`
	}
	if !optionalIntegrationJSON(w, r, &body) {
		return
	}
	m := h.svc.llm
	m.mu.Lock()
	envManaged := m.environment
	activeBaseURL := m.baseURL
	activeKey := m.savedKey
	if cl, ok := m.api.(*llm.Client); ok && cl != nil {
		if activeBaseURL == "" {
			activeBaseURL = cl.BaseURL
		}
		if activeKey == "" {
			activeKey = cl.Key
		}
	}
	m.mu.Unlock()

	rawBaseURL := strings.TrimSpace(body.BaseURL)
	rawKey := strings.TrimSpace(body.APIKey)
	if rawBaseURL == "" {
		rawBaseURL = activeBaseURL
	}
	baseURL, err := validateLLMBaseURL(rawBaseURL)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if rawKey == "" {
		if envManaged && activeBaseURL != "" && baseURL != activeBaseURL {
			writeError(w, 400, "Provide an API key when querying a different Base URL than the server environment configuration")
			return
		}
		rawKey = activeKey
	}
	if rawKey == "" {
		writeError(w, 400, "Provide an API key or configure an LLM integration before loading models")
		return
	}
	key, err := validateLLMAPIKey(rawKey)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}

	cl := llm.New(baseURL, key, "")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	models, err := cl.ListModels(ctx)
	if err != nil {
		code := 502
		message := "Could not load models from the LLM endpoint. Check the Base URL, API key, and network access, then try again."
		var rl *llm.RateLimitError
		switch {
		case errors.Is(err, llm.ErrAuth):
			code = 400
			message = "The LLM endpoint refused the API key. Check the key and try again."
		case errors.As(err, &rl):
			code = 429
			message = "The LLM endpoint reported a rate limit. Wait before trying again."
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			code = 408
			message = "Loading models was cancelled or timed out."
		}
		writeError(w, code, message)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"models": models})
}

func (h *handlers) testLLMIntegration(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Acknowledge bool `json:"acknowledge"`
	}
	if !integrationJSON(w, r, &body) {
		return
	}
	if !body.Acknowledge {
		writeError(w, 403, "Confirm sending one fixed synthetic test prompt to the configured LLM endpoint; no case data is sent")
		return
	}
	m := h.svc.llm
	m.mu.Lock()
	if m.active > 0 || m.testing {
		m.mu.Unlock()
		writeError(w, 409, "An LLM request or connection test is already in progress")
		return
	}
	client := m.api
	if client == nil || !client.Configured() {
		m.mu.Unlock()
		writeError(w, 409, "Configure an LLM API key and model before testing the connection")
		return
	}
	m.testing = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.testing = false
		m.mu.Unlock()
	}()

	h.svc.auditSecurity("", "integration_test_requested", "integration", "llm", principalFrom(r).Username, "Authorized one fixed synthetic test prompt to the configured LLM endpoint; no case data is included.")
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := client.Chat(ctx, []llm.Message{{Role: "user", Content: llmSyntheticTest}})

	message := "LLM endpoint accepted the synthetic connection test. No case data was sent."
	code := 200
	if err != nil {
		message = "Could not verify the LLM connection. Check the Base URL, model name, and network access, then try again."
		code = 502
		var rl *llm.RateLimitError
		switch {
		case errors.Is(err, llm.ErrAuth):
			code = 400
			message = "The LLM endpoint refused the API key. Check the key and try again."
		case errors.As(err, &rl):
			code = 429
			message = "The LLM endpoint reported a rate limit. Wait before testing again."
		case errors.Is(err, llm.ErrNotConfigured):
			code = 409
			message = "LLM configuration was removed before the test started."
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			code = 408
			message = "The connection test was cancelled or timed out."
		}
	}
	h.svc.auditSecurity("", "integration_test_finished", "integration", "llm", principalFrom(r).Username, message)
	if code != 200 {
		writeError(w, code, message)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": message, "model": res.Model})
}
