//go:build linux

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/auth"
	"tracefall/internal/casefiles"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

func isolatedStatusService(t *testing.T) (*Service, string) {
	t.Helper()
	s, err := store.OpenStatusIsolated(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	svc := NewService(s, casefiles.NewStore(t.TempDir()))
	now := time.Now().UTC()
	if err := s.CreateCase(model.Case{ID: "case", Name: "Synthetic status only", Status: model.CaseStatusCreated, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateCollectionWithSourceFiles(model.Collection{ID: "collection", CaseID: "case", CreatedAt: now}, []model.SourceFile{{ID: "source", CaseID: "case", CollectionID: "collection", Path: "synthetic.log", OriginalFilename: "synthetic.log", ImportStatus: model.SourceFileDiscovered, DiscoveredAt: now}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePipelineJob(model.PipelineJob{ID: "job", CaseID: "case", Kind: model.JobKindIngest, Status: model.JobRunning, Stage: model.StageImport, Progress: `{"files_imported":0}`, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	const token = "synthetic-session-token"
	if err := s.CreateUser(model.User{ID: "user", Username: "synthetic-analyst", PasswordHash: "not-used-for-authentication", Role: model.RoleAnalyst, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(model.Session{ID: auth.HashSessionToken(token), UserID: "user", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return svc, token
}

func TestStatusIsolationHTTPPoolDeadline(t *testing.T) {
	for _, authOn := range []bool{false, true} {
		t.Run(fmt.Sprint(authOn), func(t *testing.T) {
			svc, token := isolatedStatusService(t)
			pool := svc.store.StatusReadView(context.Background()).DB()
			first, e := pool.Conn(context.Background())
			if e != nil {
				t.Fatal(e)
			}
			defer first.Close()
			second, e := pool.Conn(context.Background())
			if e != nil {
				t.Fatal(e)
			}
			defer second.Close()
			mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{Enabled: authOn})
			for _, path := range []string{"/api/cases/case/pipeline/jobs/job", "/api/cases/case/pipeline/jobs", "/api/cases/case/sources"} {
				ctx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
				req := httptest.NewRequest("GET", "http://localhost"+path, nil).WithContext(ctx)
				req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
				rec := httptest.NewRecorder()
				start := time.Now()
				mux.ServeHTTP(rec, req)
				cancel()
				if rec.Code != 503 || time.Since(start) > 500*time.Millisecond {
					t.Fatalf("%s waited %s: %d %s", path, time.Since(start), rec.Code, rec.Body.String())
				}
				for _, c := range rec.Result().Cookies() {
					if c.Name == sessionCookieName && c.MaxAge < 0 {
						t.Error("pool deadline clears valid session")
					}
				}
			}
		})
	}
}

func TestStatusIsolationRouteAllowlistAndDefaultDeadline(t *testing.T) {
	svc, _ := isolatedStatusService(t)
	h := &handlers{svc: svc}
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/api/auth/session", true}, {"GET", "/api/cases/case/pipeline/jobs", true},
		{"GET", "/api/cases/case/pipeline/jobs/job", true}, {"GET", "/api/cases/case/sources", true},
		{"POST", "/api/cases/case/pipeline/jobs", false}, {"DELETE", "/api/cases/case/sources", false},
		{"GET", "/api/cases/case/pipeline/jobs/job/cancel", false}, {"GET", "/api/cases/case/events", false},
		{"GET", "/api/cases/case/report", false}, {"GET", "/api/cases/case", false},
		{"GET", "/api/cases//sources", false},
	} {
		req := httptest.NewRequest(tc.method, "http://localhost"+tc.path, nil)
		start := time.Now()
		r, cancel := h.statusRequest(req)
		if statusReadRequest(r) != tc.want {
			t.Errorf("allowlist %s %s=%v", tc.method, tc.path, statusReadRequest(r))
		}
		deadline, ok := r.Context().Deadline()
		if tc.want && (!ok || deadline.Before(start.Add(statusReadTimeout-time.Millisecond)) || deadline.After(time.Now().Add(statusReadTimeout))) {
			t.Errorf("missing/bad bounded deadline: %v %v", deadline, ok)
		}
		if !tc.want && ok {
			t.Error("non-status request got status deadline")
		}
		cancel()
	}
}

func TestStatusIsolationSecurityDuringWrite(t *testing.T) {
	svc, token := isolatedStatusService(t)
	mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{Enabled: true})
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- svc.store.WithSourceTransaction(context.Background(), func(*store.Store) error { close(entered); <-release; return errors.New("synthetic rollback") })
	}()
	<-entered
	defer func() { close(release); <-done }()
	for _, tc := range []struct {
		token, path string
		code        int
	}{
		{"", "/api/cases/case/pipeline/jobs/job", 401},
		{"invalid", "/api/cases/case/pipeline/jobs/job", 401},
		{token, "/api/cases/different/pipeline/jobs/job", 404},
		{token, "/api/cases/missing/pipeline/jobs", 404},
	} {
		req := httptest.NewRequest("GET", "http://localhost"+tc.path, nil)
		if tc.token != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tc.token})
		}
		rec := httptest.NewRecorder()
		finished := make(chan struct{})
		go func() { mux.ServeHTTP(rec, req); close(finished) }()
		select {
		case <-finished:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("security gate blocked on writer")
		}
		if rec.Code != tc.code {
			t.Errorf("%s token present=%v: %d want %d", tc.path, tc.token != "", rec.Code, tc.code)
		}
	}
}

func TestStatusIsolationDatabaseFailureIsUnavailable(t *testing.T) {
	for _, authOn := range []bool{false, true} {
		t.Run(fmt.Sprint(authOn), func(t *testing.T) {
			svc, token := isolatedStatusService(t)
			// Close only the synthetic status pool, not the writer. This exercises real
			// database/sql failures that are not context cancellations or missing rows.
			if err := svc.store.StatusReadView(context.Background()).Close(); err != nil {
				t.Fatal(err)
			}
			mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{Enabled: authOn})
			for _, path := range []string{"/api/auth/session", "/api/cases/case/pipeline/jobs/job", "/api/cases/case/pipeline/jobs", "/api/cases/case/sources"} {
				if !authOn && path == "/api/auth/session" {
					continue
				} // static local-mode description; no database dependency
				req := httptest.NewRequest("GET", "http://localhost"+path, nil)
				req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != 503 {
					t.Errorf("%s database failure became %d: %s", path, rec.Code, rec.Body.String())
				}
				for _, c := range rec.Result().Cookies() {
					if c.Name == sessionCookieName && c.MaxAge < 0 {
						t.Error("database failure clears valid session")
					}
				}
			}
		})
	}
}

func TestStatusIsolationNoAuthReadDeadline(t *testing.T) {
	svc, _ := isolatedStatusService(t)
	mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{})
	for _, path := range []string{"/api/cases/case/pipeline/jobs/job", "/api/cases/case/pipeline/jobs", "/api/cases/case/sources"} {
		t.Run(path, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost"+path, nil).WithContext(ctx))
			if rec.Code != 503 {
				t.Fatalf("canceled read %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestStatusIsolationCheckpointSemantics(t *testing.T) {
	svc, token := isolatedStatusService(t)
	mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{Enabled: true})
	req := httptest.NewRequest("GET", "http://localhost/api/cases/case/pipeline/jobs/job", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Tracefall-Status-Semantics") != "last-committed-checkpoint" {
		t.Error("status does not disclose that progress can lag a live source transaction")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("status can be cached")
	}
	if _, err := time.Parse(time.RFC3339Nano, rec.Header().Get("X-Tracefall-Status-Read-Started-At")); err != nil {
		t.Error("missing observation-start timestamp")
	}
	if !strings.Contains(rec.Body.String(), `"updated_at":`) {
		t.Errorf("committed checkpoint has no durable updated_at: %s", rec.Body.String())
	}
}

func TestStatusIsolationCanceledReadIsUnavailableNotExpired(t *testing.T) {
	svc, token := isolatedStatusService(t)
	mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{Enabled: true})
	for _, path := range []string{"/api/auth/session", "/api/cases/case/pipeline/jobs/job", "/api/cases/case/pipeline/jobs", "/api/cases/case/sources"} {
		t.Run(path, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			req := httptest.NewRequest("GET", "http://localhost"+path, nil).WithContext(ctx)
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("canceled database read falsely becomes HTTP %d: %s", rec.Code, rec.Body.String())
			}
			for _, c := range rec.Result().Cookies() {
				if c.Name == sessionCookieName && c.MaxAge < 0 {
					t.Error("temporary read error clears valid session")
				}
			}
		})
	}
}

func TestStatusIsolationSessionEndpoint(t *testing.T) {
	svc, token := isolatedStatusService(t)
	mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{Enabled: true})
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- svc.store.WithSourceTransaction(context.Background(), func(*store.Store) error { close(entered); <-release; return errors.New("synthetic rollback") })
	}()
	<-entered
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://localhost/api/auth/session", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	returned := make(chan struct{})
	go func() { mux.ServeHTTP(rec, req); close(returned) }()
	blocked := false
	select {
	case <-returned:
	case <-time.After(200 * time.Millisecond):
		blocked = true
	}
	close(release)
	<-done
	<-returned
	if blocked {
		t.Error("session status endpoint blocked on writer during source transaction")
	}
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Fatalf("session %d %s", rec.Code, rec.Body.String())
	}
}

func TestStatusIsolationHTTPAuthAndSourceStatus(t *testing.T) {
	for _, authOn := range []bool{false, true} {
		for _, suffix := range []string{"/pipeline/jobs/job", "/pipeline/jobs", "/sources"} {
			t.Run(fmt.Sprintf("auth=%v%s", authOn, suffix), func(t *testing.T) {
				svc, token := isolatedStatusService(t)
				mux := NewRouterWithAuth(svc, slog.Default(), testMaxUploadBytes, false, AuthConfig{Enabled: authOn})
				entered, release := make(chan struct{}), make(chan struct{})
				done := make(chan error, 1)
				go func() {
					done <- svc.store.WithSourceTransaction(context.Background(), func(v *store.Store) error {
						var raw []model.RawEvidence
						for i := 0; i < 256; i++ {
							raw = append(raw, model.RawEvidence{ID: fmt.Sprintf("spill-%d", i), CaseID: "case", SourceFileID: "source", Raw: strings.Repeat("x", 32768)})
						}
						if err := v.SaveRawEvidence(raw); err != nil {
							return err
						}
						if ok, err := v.MarkSourceFileImported("source", 256, time.Now().UTC()); err != nil || !ok {
							return errors.New("synthetic source transition failed")
						}
						close(entered)
						<-release
						return errors.New("synthetic rollback")
					})
				}()
				select {
				case <-entered:
				case err := <-done:
					t.Fatalf("synthetic writer setup: %v", err)
				case <-time.After(10 * time.Second):
					t.Fatal("synthetic writer setup stalled")
				}
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "http://localhost/api/cases/case"+suffix, nil)
				req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
				returned := make(chan struct{})
				start := time.Now()
				go func() { mux.ServeHTTP(rec, req); close(returned) }()
				blocked := false
				select {
				case <-returned:
				case <-time.After(200 * time.Millisecond):
					blocked = true
				}
				close(release)
				<-done
				<-returned
				if blocked {
					t.Error("status route including auth/case/source dependencies blocked behind empty source transaction")
				}
				if rec.Code != http.StatusOK {
					t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
				}
				if suffix != "/sources" && !strings.Contains(rec.Body.String(), `"status":"running"`) {
					t.Fatalf("invented pipeline status: %s", rec.Body.String())
				}
				if suffix == "/sources" && !strings.Contains(rec.Body.String(), `"import_status":"discovered"`) {
					t.Fatalf("invented source status: %s", rec.Body.String())
				}
				t.Logf("status duration=%s body=%s", time.Since(start), rec.Body.String())
			})
		}
	}
}
