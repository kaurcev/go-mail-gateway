package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"mail-service/internal/crypto"
	"mail-service/internal/imapclient"
	"mail-service/internal/smtpclient"
	"mail-service/internal/storage"
)

func setupTestMux(t *testing.T) (*http.ServeMux, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	cipher, _ := crypto.NewCipher("12345678901234567890123456789012")
	store := storage.NewRedisStore(mr.Addr(), cipher)

	imapPool := imapclient.NewPool()
	imapReader := imapclient.NewReader(imapPool)
	smtpPool := smtpclient.NewWorkerPool(store, 0) // 0 воркеров, чтобы очередь не разгребалась в фоне во время теста
	watcher := imapclient.NewWatcherManager(store)

	t.Cleanup(func() {
		watcher.Shutdown()
		smtpPool.Shutdown()
		imapPool.Close()
		_ = store.Close()
	})

	mux := http.NewServeMux()
	h := New(store, imapReader, smtpPool, watcher)
	h.RegisterRoutes(mux)
	return mux, mr
}

func TestHealthEndpoint(t *testing.T) {
	mux, mr := setupTestMux(t)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("got status %d, want 200", rec.Code)
	}

	// Имитируем падение Redis
	mr.Close()
	recDown := httptest.NewRecorder()
	mux.ServeHTTP(recDown, req)

	if recDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("got status %d when Redis is down, want 503", recDown.Code)
	}
}

func TestSendEndpoint_AsyncAndIdempotency(t *testing.T) {
	mux, mr := setupTestMux(t)

	payload := `{
		"auth": {"host": "https://example.com", "port": 465, "username": "bot@example.com", "password": "secret", "use_tls": true},
		"to": ["user@example.com"],
		"subject": "Hello",
		"body": "Test"
	}`

	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/send", bytes.NewBufferString(payload))
	req1.Header.Set("Idempotency-Key", "order-555")
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusAccepted {
		t.Fatalf("first send got status %d, want 202: %s", rec1.Code, rec1.Body.String())
	}

	// Повторный запрос с тем же Idempotency-Key не должен создавать дубль в очереди
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/send", bytes.NewBufferString(payload))
	req2.Header.Set("Idempotency-Key", "order-555")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusAccepted {
		t.Fatalf("duplicate send got status %d, want 202", rec2.Code)
	}

	var resp map[string]string
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp)
	if resp["status"] != "already_queued" {
		t.Fatalf("expected status 'already_queued', got %q", resp["status"])
	}

	queueItems, _ := mr.List("mail:smtp:queue")
	if len(queueItems) != 1 {
		t.Fatalf("expected exactly 1 item in queue, got %d", len(queueItems))
	}
}

func TestValidationAndSSRFRejection(t *testing.T) {
	mux, _ := setupTestMux(t)

	t.Run("rejects unknown JSON fields", func(t *testing.T) {
		body := `{"auth": {"host": "https://example.com", "port": 993, "username": "u", "password": "p"}, "hack_field": 123}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/messages/list", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("got status %d, want 400", rec.Code)
		}
	})

	t.Run("blocks private IP in sync send", func(t *testing.T) {
		body := `{
			"auth": {"host": "127.0.0.1", "port": 25, "username": "bot@example.com", "password": "p"},
			"to": ["u@example.com"],
			"sync": true
		}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/send", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("got status %d, want 400 for private IP", rec.Code)
		}
	})
}
