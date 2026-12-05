package logger

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMiddleware_Auth(t *testing.T) {
	const secret = "super-secret-api-key"

	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := Middleware(secret, nextHandler)

	t.Run("rejects missing API key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/send", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got status %d, want %d", rec.Code, http.StatusUnauthorized)
		}
	})

	t.Run("rejects wrong API key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/send", nil)
		req.Header.Set("X-API-Key", "wrong-key")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got status %d, want %d", rec.Code, http.StatusUnauthorized)
		}
	})

	t.Run("allows valid API key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/send", nil)
		req.Header.Set("X-API-Key", secret)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("got status %d, want %d", rec.Code, http.StatusOK)
		}
	})

	t.Run("allows /health without API key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("got status %d, want %d", rec.Code, http.StatusOK)
		}
	})
}

func TestMiddleware_RequestID(t *testing.T) {
	var capturedID string
	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedID, _ = r.Context().Value(RequestIDKey).(string)
		w.WriteHeader(http.StatusOK)
	})

	handler := Middleware("", nextHandler)

	t.Run("generates request ID if missing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		respID := rec.Header().Get("X-Request-ID")
		if len(respID) != 16 {
			t.Fatalf("expected 16-char hex ID, got %q", respID)
		}
		if capturedID != respID {
			t.Fatalf("context ID %q != response header %q", capturedID, respID)
		}
	})

	t.Run("propagates and sanitizes incoming request ID", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set("X-Request-ID", "trace-123\r\nInjected: evil")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		respID := rec.Header().Get("X-Request-ID")
		if strings.ContainsAny(respID, "\r\n") {
			t.Fatalf("request ID was not sanitized: %q", respID)
		}
		if respID != "trace-123Injected: evil" {
			t.Fatalf("unexpected sanitized ID: %q", respID)
		}
	})
}
