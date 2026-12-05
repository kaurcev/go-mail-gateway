package storage

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"mail-service/internal/crypto"
	"mail-service/internal/models"
)

func setupTestStore(t *testing.T) (*RedisStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	cipher, err := crypto.NewCipher("12345678901234567890123456789012")
	if err != nil {
		t.Fatalf("cipher init failed: %v", err)
	}
	store := NewRedisStore(mr.Addr(), cipher)
	t.Cleanup(func() { _ = store.Close() })
	return store, mr
}

func TestCheckIdempotency(t *testing.T) {
	store, _ := setupTestStore(t)
	ctx := context.Background()

	ok1, err := store.CheckIdempotency(ctx, "req-100")
	if err != nil || !ok1 {
		t.Fatalf("first call expected true, got ok=%v, err=%v", ok1, err)
	}

	ok2, err := store.CheckIdempotency(ctx, "req-100")
	if err != nil || ok2 {
		t.Fatalf("duplicate call expected false, got ok=%v, err=%v", ok2, err)
	}

	// Пустой ключ всегда пропускается
	okEmpty, err := store.CheckIdempotency(ctx, "")
	if err != nil || !okEmpty {
		t.Fatalf("empty key expected true, got ok=%v, err=%v", okEmpty, err)
	}
}

func TestQueueLifecycle_EnqueueDequeueAck(t *testing.T) {
	store, mr := setupTestStore(t)
	ctx := context.Background()

	job := SendJob{
		RequestID: "req-1",
		Attempt:   1,
		Payload: models.SendRequest{
			Auth: models.Credentials{
				Host:     "https://example.com",
				Username: "bot@example.com",
				Password: "super-secret-password",
			},
			To:      []string{"user@example.com"},
			Subject: "Hello",
		},
	}

	if err := store.EnqueueSend(ctx, job); err != nil {
		t.Fatalf("EnqueueSend failed: %v", err)
	}

	// Убеждаемся, что в Redis данные лежат в зашифрованном виде (пароль не светится)
	rawItems, _ := mr.List(smtpQueueKey)
	if len(rawItems) != 1 || strings.Contains(rawItems[0], "super-secret-password") {
		t.Fatal("expected job in Redis to be encrypted")
	}

	got, rawEnc, err := store.DequeueSend(ctx, time.Second)
	if err != nil {
		t.Fatalf("DequeueSend failed: %v", err)
	}
	if got.RequestID != job.RequestID || got.Payload.Auth.Password != "super-secret-password" {
		t.Fatalf("unexpected dequeued job: %+v", got)
	}

	// Задача должна находиться в processing
	procItems, _ := mr.List(smtpProcessingKey)
	if len(procItems) != 1 {
		t.Fatalf("expected 1 item in processing, got %d", len(procItems))
	}

	if err := store.AckSend(ctx, rawEnc); err != nil {
		t.Fatalf("AckSend failed: %v", err)
	}

	procItems, _ = mr.List(smtpProcessingKey)
	if len(procItems) != 0 {
		t.Fatalf("expected processing list to be empty after Ack, got %d", len(procItems))
	}
}

func TestRetriesAndRecovery(t *testing.T) {
	store, mr := setupTestStore(t)
	ctx := context.Background()

	job := SendJob{RequestID: "req-retry", Attempt: 1}
	_ = store.EnqueueSend(ctx, job)

	got, rawEnc, _ := store.DequeueSend(ctx, time.Second)

	// Планируем повтор с нулевой задержкой, чтобы он сразу был готов к переносу
	got.Attempt = 2
	if err := store.ScheduleRetry(ctx, *got, rawEnc, 0); err != nil {
		t.Fatalf("ScheduleRetry failed: %v", err)
	}

	promoted, err := store.PromoteDueRetries(ctx, 10)
	if err != nil || promoted != 1 {
		t.Fatalf("expected 1 promoted retry, got %d (err=%v)", promoted, err)
	}

	// Забираем задачу снова и имитируем зависание воркера (не вызываем AckSend)
	_, _, err = store.DequeueSend(ctx, time.Second)
	if err != nil {
		t.Fatalf("second DequeueSend failed: %v", err)
	}

	recovered, err := store.RecoverStuckJobs(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("expected 1 recovered job, got %d (err=%v)", recovered, err)
	}

	// Перемещаем в DLQ
	got3, rawEnc3, _ := store.DequeueSend(ctx, time.Second)
	if err := store.MoveToDLQ(ctx, *got3, rawEnc3); err != nil {
		t.Fatalf("MoveToDLQ failed: %v", err)
	}

	dlqItems, _ := mr.List(smtpDLQKey)
	if len(dlqItems) != 1 {
		t.Fatalf("expected 1 item in DLQ, got %d", len(dlqItems))
	}
}

func TestWatchesPersistence(t *testing.T) {
	store, _ := setupTestStore(t)
	ctx := context.Background()

	sub := models.WatchStartRequest{
		AccountID:     "acc-42",
		WebhookURL:    "https://example.com",
		WebhookSecret: "top-secret",
		Auth:          models.Credentials{Username: "test@example.com", Password: "pwd"},
	}

	if err := store.SaveWatch(ctx, sub); err != nil {
		t.Fatalf("SaveWatch failed: %v", err)
	}

	loaded, err := store.LoadAllWatches(ctx)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("LoadAllWatches failed: len=%d, err=%v", len(loaded), err)
	}
	if loaded[0].WebhookSecret != "top-secret" || loaded[0].Auth.Password != "pwd" {
		t.Fatalf("decrypted watch data mismatch: %+v", loaded[0])
	}

	if err := store.DeleteWatch(ctx, "acc-42"); err != nil {
		t.Fatalf("DeleteWatch failed: %v", err)
	}

	loadedAfter, _ := store.LoadAllWatches(ctx)
	if len(loadedAfter) != 0 {
		t.Fatalf("expected 0 watches after delete, got %d", len(loadedAfter))
	}
}
