package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"mail-service/internal/crypto"
	"mail-service/internal/models"
)

const (
	smtpQueueKey      = "mail:smtp:queue"
	smtpProcessingKey = "mail:smtp:processing"
	smtpRetryZSetKey  = "mail:smtp:retry"
	smtpDLQKey        = "mail:smtp:dlq"
	watchHashKey      = "mail:watch:subscriptions"
	eventsStream      = "mail:events:incoming"
	idempotencyPfx    = "mail:idempotency:"

	maxStreamLen = 10000
	maxDLQLen    = 5000
)

// promoteRetriesScript атомарно переносит созревшие задачи из ZSet отложенных ретраев
// в основную очередь отправки, исключая потерю задач при падении воркера.
var promoteRetriesScript = redis.NewScript(`
local items = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, tonumber(ARGV[2]))
if #items == 0 then
	return 0
end
for _, item in ipairs(items) do
	redis.call('ZREM', KEYS[1], item)
	redis.call('LPUSH', KEYS[2], item)
end
return #items
`)

// SendJob — единица работы в очереди отправки писем.
type SendJob struct {
	RequestID string             `json:"request_id"`
	Attempt   int                `json:"attempt"`
	LastError string             `json:"last_error,omitempty"`
	Payload   models.SendRequest `json:"payload"`
}

// RedisStore управляет шифрованными очередями, подписками и потоком событий в Redis.
type RedisStore struct {
	rdb    *redis.Client
	cipher *crypto.Cipher
}

func NewRedisStore(addr string, cipher *crypto.Cipher) *RedisStore {
	rdb := redis.NewClient(&redis.Options{
		Addr:         addr,
		DialTimeout:  5 * time.Second,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	})
	return &RedisStore{rdb: rdb, cipher: cipher}
}

func (s *RedisStore) Ping(ctx context.Context) error {
	return s.rdb.Ping(ctx).Err()
}

func (s *RedisStore) Close() error {
	return s.rdb.Close()
}

// CheckIdempotency фиксирует ключ операции на 24 часа. Возвращает false при повторном вызове.
func (s *RedisStore) CheckIdempotency(ctx context.Context, key string) (bool, error) {
	if key == "" {
		return true, nil
	}
	return s.rdb.SetNX(ctx, idempotencyPfx+key, "1", 24*time.Hour).Result()
}

// EnqueueSend шифрует задачу и добавляет её в основную очередь отправки.
func (s *RedisStore) EnqueueSend(ctx context.Context, job SendJob) error {
	encrypted, err := s.encryptJob(job)
	if err != nil {
		return err
	}
	return s.rdb.LPush(ctx, smtpQueueKey, encrypted).Err()
}

// DequeueSend атомарно перекладывает задачу из основной очереди в буфер processing
// и возвращает расшифрованный объект вместе с исходным шифротекстом (нужен для AckSend).
func (s *RedisStore) DequeueSend(ctx context.Context, timeout time.Duration) (*SendJob, string, error) {
	rawEnc, err := s.rdb.BLMove(ctx, smtpQueueKey, smtpProcessingKey, "RIGHT", "LEFT", timeout).Result()
	if err != nil {
		return nil, "", err
	}

	decrypted, err := s.cipher.Decrypt(rawEnc)
	if err != nil {
		_ = s.AckSend(ctx, rawEnc)
		return nil, "", fmt.Errorf("decrypt job failed: %w", err)
	}

	var job SendJob
	if err := json.Unmarshal(decrypted, &job); err != nil {
		_ = s.AckSend(ctx, rawEnc)
		return nil, "", fmt.Errorf("unmarshal job failed: %w", err)
	}

	return &job, rawEnc, nil
}

// AckSend удаляет успешно обработанную задачу из буфера processing.
func (s *RedisStore) AckSend(ctx context.Context, rawEnc string) error {
	return s.rdb.LRem(ctx, smtpProcessingKey, 1, rawEnc).Err()
}

// ScheduleRetry ставит обновлённую задачу в ZSet отложенных повторов и убирает старую из processing.
func (s *RedisStore) ScheduleRetry(ctx context.Context, job SendJob, rawEnc string, delay time.Duration) error {
	encrypted, err := s.encryptJob(job)
	if err != nil {
		return err
	}

	executeAt := float64(time.Now().Add(delay).UnixMilli())

	pipe := s.rdb.TxPipeline()
	pipe.ZAdd(ctx, smtpRetryZSetKey, redis.Z{
		Score:  executeAt,
		Member: encrypted,
	})
	pipe.LRem(ctx, smtpProcessingKey, 1, rawEnc)
	_, err = pipe.Exec(ctx)
	return err
}

// MoveToDLQ переносит сбойную задачу в Dead Letter Queue и очищает её из processing.
func (s *RedisStore) MoveToDLQ(ctx context.Context, job SendJob, rawEnc string) error {
	encrypted, err := s.encryptJob(job)
	if err != nil {
		return err
	}

	pipe := s.rdb.TxPipeline()
	pipe.LPush(ctx, smtpDLQKey, encrypted)
	pipe.LTrim(ctx, smtpDLQKey, 0, maxDLQLen-1)
	pipe.LRem(ctx, smtpProcessingKey, 1, rawEnc)
	_, err = pipe.Exec(ctx)
	return err
}

// PromoteDueRetries атомарно возвращает созревшие ретраи обратно в рабочую очередь.
func (s *RedisStore) PromoteDueRetries(ctx context.Context, batchSize int64) (int, error) {
	nowStr := strconv.FormatInt(time.Now().UnixMilli(), 10)
	res, err := promoteRetriesScript.Run(ctx, s.rdb, []string{smtpRetryZSetKey, smtpQueueKey}, nowStr, batchSize).Int()
	if err != nil {
		return 0, err
	}
	return res, nil
}

// RecoverStuckJobs возвращает в основную очередь задачи, зависшие в processing после падения сервиса.
func (s *RedisStore) RecoverStuckJobs(ctx context.Context) (int, error) {
	recovered := 0
	for {
		val, err := s.rdb.RPopLPush(ctx, smtpProcessingKey, smtpQueueKey).Result()
		if err == redis.Nil || val == "" {
			break
		}
		if err != nil {
			return recovered, err
		}
		recovered++
	}
	return recovered, nil
}

func (s *RedisStore) encryptJob(job SendJob) (string, error) {
	raw, err := json.Marshal(job)
	if err != nil {
		return "", err
	}
	return s.cipher.Encrypt(raw)
}

// SaveWatch сохраняет зашифрованные настройки подписки IMAP IDLE.
func (s *RedisStore) SaveWatch(ctx context.Context, sub models.WatchStartRequest) error {
	raw, err := json.Marshal(sub)
	if err != nil {
		return err
	}
	encrypted, err := s.cipher.Encrypt(raw)
	if err != nil {
		return err
	}
	return s.rdb.HSet(ctx, watchHashKey, sub.AccountID, encrypted).Err()
}

func (s *RedisStore) DeleteWatch(ctx context.Context, accountID string) error {
	return s.rdb.HDel(ctx, watchHashKey, accountID).Err()
}

// LoadAllWatches загружает и расшифровывает все активные подписки при старте сервиса.
func (s *RedisStore) LoadAllWatches(ctx context.Context) ([]models.WatchStartRequest, error) {
	all, err := s.rdb.HGetAll(ctx, watchHashKey).Result()
	if err != nil {
		return nil, err
	}
	subs := make([]models.WatchStartRequest, 0, len(all))
	for _, enc := range all {
		dec, err := s.cipher.Decrypt(enc)
		if err != nil {
			continue
		}
		var sub models.WatchStartRequest
		if err := json.Unmarshal(dec, &sub); err == nil {
			subs = append(subs, sub)
		}
	}
	return subs, nil
}

// PublishIncomingEvent добавляет событие о новом письме в Redis Stream с ограничением длины.
func (s *RedisStore) PublishIncomingEvent(ctx context.Context, event models.NewEmailEvent) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return s.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: eventsStream,
		MaxLen: maxStreamLen,
		Approx: true,
		Values: map[string]interface{}{"payload": string(raw)},
	}).Err()
}
