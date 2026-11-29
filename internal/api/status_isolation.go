package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"tracefall/internal/store"
)

type statusReadKey struct{}

func statusReadRequest(r *http.Request) bool {
	v, _ := r.Context().Value(statusReadKey{}).(bool)
	return v
}
func writeStatusUnavailable(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, "committed status temporarily unavailable; retry (session has not been invalidated)")
}

const statusReadTimeout = 2 * time.Second

// Status failures must not masquerade as an expired session, missing case,
// or a successful empty status. Only definite absence remains a 404.
func (h *handlers) failStatus(w http.ResponseWriter, r *http.Request, err error) bool {
	if err != nil && statusReadRequest(r) {
		if r.Context().Err() != nil || (!errors.Is(err, ErrCaseNotFound) && !errors.Is(err, store.ErrJobNotFound)) {
			writeStatusUnavailable(w)
			return true
		}
	}
	return h.fail(w, err)
}

// Exact read-only allowlist: no mutations, exports, analysis or arbitrary GETs
// can acquire the status pool. Session authentication is included by middleware.
func isolatedStatusRoute(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if r.URL.Path == "/api/auth/session" {
		return true
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(p) < 4 || p[0] != "api" || p[1] != "cases" || p[2] == "" {
		return false
	}
	if len(p) == 4 && p[3] == "sources" {
		return true
	}
	return (len(p) == 5 || len(p) == 6 && p[5] != "") && p[3] == "pipeline" && p[4] == "jobs"
}
func (h *handlers) statusRequest(r *http.Request) (*http.Request, context.CancelFunc) {
	if !h.svc.store.StatusIsolationEnabled() || !isolatedStatusRoute(r) {
		return r, func() {}
	}
	ctx, cancel := context.WithTimeout(r.Context(), statusReadTimeout)
	ctx = context.WithValue(ctx, statusReadKey{}, true)
	return r.WithContext(ctx), cancel
}
