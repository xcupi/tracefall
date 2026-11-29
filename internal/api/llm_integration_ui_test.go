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
		`id="llm-base-url"`,
		`id="llm-model"`,
		`id="llm-api-key"`,
		`type="password"`,
		`autocomplete="new-password"`,
		`id="llm-save"`,
		`id="llm-remove"`,
		`id="llm-test-ack"`,
		`id="llm-test"`,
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
