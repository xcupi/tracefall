package api

import (
	"os/exec"
	"strings"
	"testing"
)

func TestUI_LLMIntegrationSettingsAreAPIOnySecretSafeAndEscaped(t *testing.T) {
	src := string(appJS(t))
	for _, want := range []string{
		"/admin/integrations/llm",
		"renderLLMIntegrationForm(",
		"renderLLMIntegration(",
		`id="llm-settings-content"`,
		"no_additional_insight",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js missing LLM UI piece: %s", want)
		}
	}
	for _, forbidden := range []string{
		"/admin/integrations/" + "chatgpt",
		"render" + "ChatGPTIntegration",
		"codex" + "-cli",
		"auth.openai.com/" + "codex/device",
	} {
		if strings.Contains(src, forbidden) {
			t.Errorf("removed OAuth UI string still present in app.js: %s", forbidden)
		}
	}

	js := `const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
function renderLLMIntegrationForm(` + functionBody(t, []byte(src), "function renderLLMIntegrationForm(") + `
console.log(renderLLMIntegrationForm({
  configured: true,
  source: 'saved',
  editable: true,
  base_url: 'https://api.deepseek.com/"><script>alert(1)</script>',
  model: 'deepseek-chat<img src=x>',
  destination: 'api.deepseek.com<b>',
  local: false
}));`
	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	html := string(out)
	for _, want := range []string{
		`id="llm-provider-preset"`,
		`id="llm-base-url"`,
		`id="llm-model"`,
		`id="llm-api-key"`,
		`type="password"`,
		`autocomplete="new-password"`,
		`id="llm-save"`,
		`id="llm-remove"`,
		`id="llm-test-ack"`,
		`id="llm-test"`,
		"Custom OpenAI-compatible",
		"DeepSeek",
		"OpenAI",
		"Google Gemini (OpenAI-compat)",
		"OpenRouter",
		"Local Ollama",
		"https://api.deepseek.com",
		"https://api.openai.com/v1",
		"https://generativelanguage.googleapis.com/v1beta/openai",
		"https://openrouter.ai/api/v1",
		"http://127.0.0.1:11434/v1",
		"pseudonymized",
		"not encrypted",
		"No case data",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&lt;img src=x&gt;",
		"&lt;b&gt;",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered LLM integration form missing %q\n%s", want, html)
		}
	}
	for _, bad := range []string{"<script>", "<img src=x>", "<b>", "localStorage"} {
		if strings.Contains(html, bad) {
			t.Errorf("unsafe output %q in rendered LLM integration form", bad)
		}
	}
}

func TestUI_LLMProviderPresetsFillURLSuggestModelAndPreserveAPIKey(t *testing.T) {
	src := appJS(t)
	js := `const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
function renderLLMIntegrationForm(` + functionBody(t, src, "function renderLLMIntegrationForm(") + `
function applyLLMProviderPreset(` + functionBody(t, src, "function applyLLMProviderPreset(") + `

const html = renderLLMIntegrationForm({ configured: false, source: 'none', editable: true, base_url: '', model: '' });
const optRe = /<option value="([^"]*)" data-base-url="([^"]*)" data-model-placeholder="([^"]*)"([^>]*)>([^<]*)<\/option>/g;
const options = [];
let m;
while ((m = optRe.exec(html)) !== null) {
  options.push({
    value: m[1],
    attrs: { 'data-base-url': m[2], 'data-model-placeholder': m[3] },
    selected: m[4].includes('selected'),
    label: m[5],
    getAttribute(k) { return this.attrs[k] || ''; },
  });
}
if (options.length !== 6) {
  throw new Error('expected 6 provider presets, got ' + options.length);
}
const selectEl = { options, selectedIndex: 0 };
const baseInput = { value: '' };
const modelInput = { value: '', placeholder: '' };
const keyInput = { value: 'sk-user-entered-secret-value' };

const expect = [
  ['deepseek', 'https://api.deepseek.com', 'deepseek-chat'],
  ['openai', 'https://api.openai.com/v1', 'gpt-4o-mini'],
  ['gemini', 'https://generativelanguage.googleapis.com/v1beta/openai', 'gemini-2.5-flash'],
  ['openrouter', 'https://openrouter.ai/api/v1', 'anthropic/claude-sonnet-4'],
  ['ollama', 'http://127.0.0.1:11434/v1', 'llama3.1'],
];

// Selecting a preset when model is empty populates base URL and suggests model without touching API key.
for (const [id, wantURL, wantModel] of expect) {
  const idx = options.findIndex(o => o.value === id);
  if (idx < 0) throw new Error('missing preset ' + id);
  selectEl.selectedIndex = idx;
  modelInput.value = '';
  applyLLMProviderPreset(selectEl, baseInput, modelInput);
  if (baseInput.value !== wantURL) throw new Error(id + ': base_url=' + baseInput.value + ' want ' + wantURL);
  if (modelInput.value !== wantModel) throw new Error(id + ': model=' + modelInput.value + ' want ' + wantModel);
  if (modelInput.placeholder !== wantModel) throw new Error(id + ': placeholder=' + modelInput.placeholder);
  if (keyInput.value !== 'sk-user-entered-secret-value') throw new Error(id + ': API key was modified');
}

// Switching from one preset directly to another replaces the previous preset default model cleanly.
selectEl.selectedIndex = options.findIndex(o => o.value === 'deepseek');
modelInput.value = '';
applyLLMProviderPreset(selectEl, baseInput, modelInput);
if (modelInput.value !== 'deepseek-chat') throw new Error('expected deepseek-chat after deepseek preset');
selectEl.selectedIndex = options.findIndex(o => o.value === 'gemini');
applyLLMProviderPreset(selectEl, baseInput, modelInput);
if (baseInput.value !== 'https://generativelanguage.googleapis.com/v1beta/openai') throw new Error('expected gemini URL');
if (modelInput.value !== 'gemini-2.5-flash') throw new Error('stale preset model was not replaced: ' + modelInput.value);
selectEl.selectedIndex = options.findIndex(o => o.value === 'ollama');
applyLLMProviderPreset(selectEl, baseInput, modelInput);
if (modelInput.value !== 'llama3.1') throw new Error('stale gemini preset model was not replaced: ' + modelInput.value);

// When model is already entered by user, switching preset updates base URL & placeholder but preserves user model and API key.
modelInput.value = 'my-custom-model';
selectEl.selectedIndex = options.findIndex(o => o.value === 'openai');
applyLLMProviderPreset(selectEl, baseInput, modelInput);
if (baseInput.value !== 'https://api.openai.com/v1') throw new Error('expected openai URL');
if (modelInput.value !== 'my-custom-model') throw new Error('existing user model was overwritten: ' + modelInput.value);
if (modelInput.placeholder !== 'gpt-4o-mini') throw new Error('placeholder not updated');
if (keyInput.value !== 'sk-user-entered-secret-value') throw new Error('API key was modified');

// Pre-selection matches existing saved base URL (with or without trailing slash).
const savedHTML = renderLLMIntegrationForm({ configured: true, source: 'saved', editable: true, base_url: 'https://openrouter.ai/api/v1/', model: 'anthropic/claude-sonnet-4' });
if (!savedHTML.includes('value="openrouter" data-base-url="https://openrouter.ai/api/v1" data-model-placeholder="anthropic/claude-sonnet-4" selected')) {
  throw new Error('openrouter preset not pre-selected for saved base_url');
}
console.log('PRESETS_OK');`

	out, err := exec.Command(requireNode(t), "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	if !strings.Contains(string(out), "PRESETS_OK") {
		t.Fatalf("unexpected preset test output: %s", out)
	}
}
