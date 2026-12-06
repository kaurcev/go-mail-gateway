package smtpclient

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"mail-service/internal/models"
	"mail-service/internal/security"
	"mail-service/internal/storage"
)

const (
	maxSendRetries  = 3
	jobSendTimeout  = 30 * time.Second
	retryPollPeriod = 1 * time.Second
)

// WorkerPool управляет фоновой отправкой писем из очереди Redis и планированием ретраев.
type WorkerPool struct {
	store  *storage.RedisStore
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewWorkerPool(store *storage.RedisStore, workersCount int) *WorkerPool {
	ctx, cancel := context.WithCancel(context.Background())
	wp := &WorkerPool{
		store:  store,
		ctx:    ctx,
		cancel: cancel,
	}

	// Возвращаем в очередь задачи, оставшиеся в processing после прошлого падения
	recoverCtx, recoverCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if recovered, err := store.RecoverStuckJobs(recoverCtx); err != nil {
		slog.Error("smtp_recover_stuck_failed", slog.String("error", err.Error()))
	} else if recovered > 0 {
		slog.Info("smtp_recovered_stuck_jobs", slog.Int("count", recovered))
	}
	recoverCancel()

	wp.wg.Add(1)
	go wp.retryScheduler()

	for i := 0; i < workersCount; i++ {
		wp.wg.Add(1)
		go wp.worker(i)
	}
	return wp
}

func (wp *WorkerPool) Enqueue(ctx context.Context, requestID string, req models.SendRequest) error {
	return wp.store.EnqueueSend(ctx, storage.SendJob{
		RequestID: requestID,
		Attempt:   1,
		Payload:   req,
	})
}

func (wp *WorkerPool) Shutdown() {
	wp.cancel()
	wp.wg.Wait()
}

func (wp *WorkerPool) retryScheduler() {
	defer wp.wg.Done()
	ticker := time.NewTicker(retryPollPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-wp.ctx.Done():
			return
		case <-ticker.C:
			promCtx, cancel := context.WithTimeout(wp.ctx, 5*time.Second)
			moved, err := wp.store.PromoteDueRetries(promCtx, 100)
			cancel()

			if err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("smtp_retry_promote_error", slog.String("error", err.Error()))
			} else if moved > 0 {
				slog.Debug("smtp_retries_promoted", slog.Int("count", moved))
			}
		}
	}
}

func (wp *WorkerPool) worker(id int) {
	defer wp.wg.Done()

	for {
		select {
		case <-wp.ctx.Done():
			return
		default:
		}

		job, rawEnc, err := wp.store.DequeueSend(wp.ctx, 2*time.Second)
		if err != nil {
			if errors.Is(err, redis.Nil) || errors.Is(err, context.Canceled) {
				continue
			}
			slog.Error("redis_dequeue_error", slog.Int("worker_id", id), slog.String("error", err.Error()))
			select {
			case <-wp.ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}

		wp.processJob(id, *job, rawEnc)
	}
}

func (wp *WorkerPool) processJob(workerID int, job storage.SendJob, rawEnc string) {
	sendCtx, cancel := context.WithTimeout(wp.ctx, jobSendTimeout)
	err := Send(sendCtx, job.Payload)
	cancel()

	ackCtx, ackCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer ackCancel()

	if err == nil {
		for attempt := 1; attempt <= 3; attempt++ {
			ackErr := wp.store.AckSend(ackCtx, rawEnc)
			if ackErr == nil {
				break
			}
			if attempt == 3 {
				slog.Error("smtp_ack_failed", slog.String("request_id", job.RequestID), slog.String("error", ackErr.Error()))
				break
			}
			time.Sleep(200 * time.Millisecond)
		}

		slog.Info("smtp_redis_sent",
			slog.String("request_id", job.RequestID),
			slog.Int("worker_id", workerID),
			slog.String("host", job.Payload.Auth.Host),
			slog.String("user", job.Payload.Auth.Username),
			slog.Int("attempt", job.Attempt),
		)
		return
	}

	job.LastError = err.Error()

	// Попытки отправки на приватные IP не повторяем — сразу отправляем в DLQ
	isPermanent := errors.Is(err, security.ErrPrivateIPBlocked)

	if !isPermanent && job.Attempt < maxSendRetries {
		delay := backoffDuration(job.Attempt)
		slog.Warn("smtp_redis_retry_scheduled",
			slog.String("request_id", job.RequestID),
			slog.Int("attempt", job.Attempt),
			slog.Duration("next_delay", delay),
			slog.String("error", err.Error()),
		)
		job.Attempt++
		if schedErr := wp.store.ScheduleRetry(ackCtx, job, rawEnc, delay); schedErr != nil {
			slog.Error("smtp_schedule_retry_failed", slog.String("request_id", job.RequestID), slog.String("error", schedErr.Error()))
		}
		return
	}

	slog.Error("smtp_redis_moved_to_dlq",
		slog.String("request_id", job.RequestID),
		slog.String("host", job.Payload.Auth.Host),
		slog.String("user", job.Payload.Auth.Username),
		slog.Int("attempts", job.Attempt),
		slog.String("error", err.Error()),
	)
	if dlqErr := wp.store.MoveToDLQ(ackCtx, job, rawEnc); dlqErr != nil {
		slog.Error("smtp_dlq_move_failed", slog.String("request_id", job.RequestID), slog.String("error", dlqErr.Error()))
	}
}

func backoffDuration(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 5 * time.Second
	case 2:
		return 20 * time.Second
	default:
		return 60 * time.Second
	}
}
