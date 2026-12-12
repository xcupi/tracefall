// Package web embeds and serves Tracefall's minimal dashboard. It is a
// pure JSON consumer of internal/api's HTTP surface (see static/app.js)
// and contains no forensic analysis logic of its own -- the UI must never
// become responsible for detection or correlation decisions.
package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

//go:embed static
var staticFS embed.FS

type cachedAsset struct {
	raw         []byte
	gz          []byte
	etag        string
	contentType string
}

var (
	staticOnce   sync.Once
	staticAssets map[string]cachedAsset
)

func loadStaticAssets() map[string]cachedAsset {
	staticOnce.Do(func() {
		staticAssets = make(map[string]cachedAsset)
		_ = fs.WalkDir(staticFS, "static", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			raw, rerr := staticFS.ReadFile(p)
			if rerr != nil {
				return nil
			}
			sum := sha256.Sum256(raw)
			etag := `"` + hex.EncodeToString(sum[:16]) + `"`
			ct := mime.TypeByExtension(path.Ext(p))
			if ct == "" {
				ct = http.DetectContentType(raw)
			}
			var gz []byte
			if ext := strings.ToLower(path.Ext(p)); ext == ".js" || ext == ".css" || ext == ".html" || ext == ".svg" || ext == ".json" {
				var buf bytes.Buffer
				if zw, zerr := gzip.NewWriterLevel(&buf, gzip.BestCompression); zerr == nil {
					if _, werr := zw.Write(raw); werr == nil && zw.Close() == nil && buf.Len() < len(raw) {
						gz = buf.Bytes()
					}
				}
			}
			staticAssets["/"+p] = cachedAsset{
				raw:         raw,
				gz:          gz,
				etag:        etag,
				contentType: ct,
			}
			return nil
		})
	})
	return staticAssets
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc := strings.TrimSpace(part)
		name, params, _ := strings.Cut(enc, ";")
		if strings.EqualFold(strings.TrimSpace(name), "gzip") {
			if strings.Contains(strings.ToLower(params), "q=0") && !strings.Contains(strings.ToLower(params), "q=0.") {
				return false
			}
			return true
		}
	}
	return false
}

func etagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" {
		return false
	}
	for _, part := range strings.Split(ifNoneMatch, ",") {
		t := strings.TrimSpace(part)
		if t == "*" || t == etag || strings.TrimPrefix(t, "W/") == etag {
			return true
		}
	}
	return false
}

// StaticHandler serves the embedded static/ tree with deterministic SHA-256
// ETags, conditional 304 responses, Cache-Control revalidation, and pre-gzipped
// transfer encoding for JS/CSS assets when supported by the client.
func StaticHandler() http.Handler {
	assets := loadStaticAssets()
	fallback := http.FileServer(http.FS(staticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fallback.ServeHTTP(w, r)
			return
		}
		clean := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
		a, ok := assets[clean]
		if !ok {
			fallback.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", a.contentType)
		h.Set("ETag", a.etag)
		h.Set("Cache-Control", "public, max-age=300, must-revalidate")
		h.Add("Vary", "Accept-Encoding")
		if etagMatches(r.Header.Get("If-None-Match"), a.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		body := a.raw
		if len(a.gz) > 0 && acceptsGzip(r) {
			h.Set("Content-Encoding", "gzip")
			body = a.gz
		}
		h.Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(body)
	})
}

// Index serves the dashboard shell for every non-API route. Tracefall's
// frontend uses hash-based routing (see static/app.js), so every page the
// browser navigates to is the same document -- the server only ever needs
// to hand back index.html itself.
func Index() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := staticFS.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, "index not found", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	}
}
