package smtpclient

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"mail-service/internal/crypto"
	"mail-service/internal/models"
	"mail-service/internal/storage"
)

func TestBuildMessage_SanitizationAndEncoding(t *testing.T) {
	req := models.SendRequest{
		Auth: models.Credentials{
			Username: "support@example.com",
		},
		FromName:    "Поддержка\r\nBcc: attacker@evil.com",
		To:          []string{"Client <client@example.com>"},
		Subject:     "Счёт №105\r\nX-Injected: true",
		Body:        "<p>Привет!</p>",
		ContentType: "text/html",
	}

	from, rcpts, raw, err := buildMessage(req)
	if err != nil {
		t.Fatalf("buildMessage failed: %v", err)
	}

	if from != "support@example.com" {
		t.Errorf("got from %q, want support@example.com", from)
	}
	if len(rcpts) != 1 || rcpts[0] != "client@example.com" {
		t.Errorf("unexpected rcpts: %v", rcpts)
	}

	msgStr := string(raw)

	// Проверяем, что CRLF-инъекция вырезана и не превратилась в отдельные заголовки
	if strings.Contains(msgStr, "\r\nBcc:") || strings.Contains(msgStr, "\r\nX-Injected:") {
		t.Fatalf("header injection detected in raw message:\n%s", msgStr)
	}

	// Кириллица в теме должна быть закодирована по RFC 2047 (=?utf-8?q?...)
	if !strings.Contains(msgStr, "Subject: =?utf-8?q?") {
		t.Errorf("expected RFC 2047 encoded subject, got:\n%s", msgStr)
	}
	if !strings.Contains(msgStr, "Content-Type: text/html; charset=\"utf-8\"") {
		t.Errorf("missing html content-type header")
	}
}

func TestWorkerPool_PermanentErrorGoesStraightToDLQ(t *testing.T) {
	mr := miniredis.RunT(t)
	cipher, _ := crypto.NewCipher("12345678901234567890123456789012")
	store := storage.NewRedisStore(mr.Addr(), cipher)
	defer store.Close()

	wp := NewWorkerPool(store, 1)
	defer wp.Shutdown()

	// Отправляем задачу на localhost — должна быть заблокирована SSRF-фильтром и сразу уйти в DLQ без 3 ретраев
	req := models.SendRequest{
		Auth: models.Credentials{
			Host:     "127.0.0.1",
			Port:     25,
			Username: "bot@example.com",
			Password: "pwd",
		},
		To:      []string{"user@example.com"},
		Subject: "Test",
		Body:    "Body",
	}

	if err := wp.Enqueue(context.Background(), "req-ssrf", req); err != nil {
		t.Fatalf("Enqueue failed: %v", err)
	}

	// Ждём обработки воркером
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		dlq, _ := mr.List("mail:smtp:dlq")
		if len(dlq) == 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}

	t.Fatal("expected blocked job to be moved to DLQ immediately")
}
