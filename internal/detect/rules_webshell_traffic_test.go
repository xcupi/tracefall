package detect

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func encodeTestWeevely(plain, key, hdr, ftr string) string {
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write([]byte(plain))
	_ = zw.Close()
	raw := zbuf.Bytes()
	xored := make([]byte, len(raw))
	for i, b := range raw {
		xored[i] = b ^ key[i%len(key)]
	}
	return "noisePrefix" + hdr + base64.StdEncoding.EncodeToString(xored) + ftr + "tail"
}

func TestWebshellConfirmedTrafficAndWeevelyDecryption(t *testing.T) {
	ts := time.Date(2026, 7, 1, 14, 0, 0, 0, time.UTC)
	key := "a1b2c3d4"
	hdr := "112233445566"
	ftr := "665544332211"

	ws := model.Event{
		ID:        "ws-1",
		CaseID:    "case-1",
		EventType: model.EventWebShellFile,
		FilePath:  "helper.php",
		Extra: map[string]string{
			"rel_path":        "helper.php",
			"script_kind":     "php_webshell",
			"indicators":      "php_deobfuscated_webshell,php_eval_decode",
			"decoded_preview": `$k="a1b2c3d4";$kh="112233445566";$kf="665544332211";@eval(@gzuncompress(@x(@base64_decode($m[1]),$k)));`,
		},
	}

	req1 := model.Event{
		ID:            "req-1",
		CaseID:        "case-1",
		Timestamp:     ts,
		EventType:     model.EventWebRequest,
		NetworkSource: "203.0.113.77",
		NetworkDest:   "10.0.1.20",
		Extra: map[string]string{
			"method":             "POST",
			"uri":                "/uploads/helper.php",
			"status":             "200",
			"http_request_body":  encodeTestWeevely(`@system('id 2>&1');`, key, hdr, ftr),
			"http_response_body": encodeTestWeevely("uid=33(www-data) gid=33(www-data)\n", key, hdr, ftr),
		},
	}
	benignReq := model.Event{
		ID:            "req-2",
		CaseID:        "case-1",
		Timestamp:     ts.Add(time.Second),
		EventType:     model.EventWebRequest,
		NetworkSource: "198.51.100.10",
		NetworkDest:   "10.0.1.20",
		Extra: map[string]string{
			"method": "GET",
			"uri":    "/index.php",
			"status": "200",
		},
	}

	r := webshellConfirmedTrafficAndC2Rule{}
	findings := r.Evaluate([]model.Event{ws, req1, benignReq})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
		t.Errorf("got severity/confidence %s/%s, want critical/high", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Description, "system('id 2>&1')") {
		t.Errorf("expected decrypted command in description, got: %s", f.Description)
	}
	if !strings.Contains(f.Description, "uid=33(www-data)") {
		t.Errorf("expected decrypted stdout in description, got: %s", f.Description)
	}

	// Ensure unrelated traffic without matching webshell produces zero findings.
	if got := r.Evaluate([]model.Event{ws, benignReq}); len(got) != 0 {
		t.Errorf("expected 0 findings for unrelated traffic, got %+v", got)
	}
}
