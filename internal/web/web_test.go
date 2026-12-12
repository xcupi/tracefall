package web

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStaticHandler_GzipETagAnd304(t *testing.T) {
	h := StaticHandler()

	// 1. Gzipped JS request gets Content-Encoding: gzip, ETag, Cache-Control, and smaller body.
	req := httptest.NewRequest(http.MethodGet, "/static/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", rec.Header().Get("Content-Encoding"))
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag header")
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "must-revalidate") {
		t.Errorf("Cache-Control = %q, want must-revalidate", rec.Header().Get("Cache-Control"))
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Errorf("Vary = %q, want Accept-Encoding", rec.Header().Get("Vary"))
	}
	gzLen := rec.Body.Len()
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("reading gzipped app.js: %v", err)
	}
	if gzLen >= len(raw)/2 {
		t.Errorf("expected >50%% gzip compression, got gz=%d raw=%d", gzLen, len(raw))
	}

	// 2. Conditional If-None-Match returns 304 Not Modified with empty body.
	req304 := httptest.NewRequest(http.MethodGet, "/static/app.js", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("304 check: code=%d bodyLen=%d", rec304.Code, rec304.Body.Len())
	}

	// 3. Uncompressed request returns plain JS matching the decompressed payload.
	reqPlain := httptest.NewRequest(http.MethodGet, "/static/app.js", nil)
	recPlain := httptest.NewRecorder()
	h.ServeHTTP(recPlain, reqPlain)
	if recPlain.Code != http.StatusOK || recPlain.Header().Get("Content-Encoding") != "" {
		t.Fatalf("plain check: code=%d ce=%q", recPlain.Code, recPlain.Header().Get("Content-Encoding"))
	}
	if recPlain.Body.Len() != len(raw) {
		t.Fatalf("plain len=%d != decompressed len=%d", recPlain.Body.Len(), len(raw))
	}
}
