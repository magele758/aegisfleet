package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesOnlyEmbeddedAssets(t *testing.T) {
	tests := []struct {
		path, contentType, cache string
	}{
		{"/", "text/html; charset=utf-8", "no-store"},
		{"/assets/styles.css", "text/css; charset=utf-8", "no-cache"},
		{"/assets/app.js", "application/javascript; charset=utf-8", "no-cache"},
	}
	h := Handler()
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				req := httptest.NewRequest(method, tc.path, nil)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s %s: status %d", method, tc.path, rec.Code)
				}
				assertHeader(t, rec, "Content-Type", tc.contentType)
				assertHeader(t, rec, "Cache-Control", tc.cache)
				assertSecurityHeaders(t, rec)
				if method == http.MethodHead && rec.Body.Len() != 0 {
					t.Fatalf("HEAD %s wrote %d body bytes", tc.path, rec.Body.Len())
				}
				if method == http.MethodGet && rec.Body.Len() == 0 {
					t.Fatalf("GET %s returned empty asset", tc.path)
				}
			}
		})
	}
}

func TestHandlerDoesNotFallbackUnknownPaths(t *testing.T) {
	for _, path := range []string{"/missing", "/assets/", "/assets/app.js/", "/api/v1/overview"} {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: expected 404, got %d", path, rec.Code)
		}
		assertSecurityHeaders(t, rec)
		assertHeader(t, rec, "Cache-Control", "no-store")
		if strings.Contains(rec.Body.String(), "<!doctype html>") {
			t.Errorf("GET %s unexpectedly served the app shell", path)
		}
	}
}

func TestHandlerRejectsMethods(t *testing.T) {
	for _, path := range []string{"/", "/assets/app.js", "/not-found"} {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: expected 405, got %d", path, rec.Code)
		}
		assertHeader(t, rec, "Allow", "GET, HEAD")
		assertSecurityHeaders(t, rec)
	}
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assertHeader(t, rec, "Content-Security-Policy", contentSecurityPolicy)
	assertHeader(t, rec, "X-Content-Type-Options", "nosniff")
	assertHeader(t, rec, "X-Frame-Options", "DENY")
	assertHeader(t, rec, "Referrer-Policy", "no-referrer")
}

func assertHeader(t *testing.T, rec *httptest.ResponseRecorder, name, want string) {
	t.Helper()
	if got := rec.Header().Get(name); got != want {
		t.Errorf("header %s: got %q, want %q", name, got, want)
	}
}
