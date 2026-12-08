package imapclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
	idle "github.com/emersion/go-imap-idle"
	"mail-service/internal/models"
	"mail-service/internal/security"
	"mail-service/internal/storage"
)

// WatcherManager управляет фоновыми подписками IMAP IDLE и доставкой событий.
type WatcherManager struct {
	store      *storage.RedisStore
	httpClient *http.Client
	mu         sync.Mutex
	active     map[string]context.CancelFunc
	wg         sync.WaitGroup
}

func NewWatcherManager(store *storage.RedisStore) *WatcherManager {
	return &WatcherManager{
		store:      store,
		httpClient: security.NewSafeHTTPClient(10 * time.Second),
		active:     make(map[string]context.CancelFunc),
	}
}

// RestoreFromStorage восстанавливает активные подписки из Redis после рестарта сервиса.
func (wm *WatcherManager) RestoreFromStorage(ctx context.Context) {
	subs, err := wm.store.LoadAllWatches(ctx)
	if err != nil {
		slog.Error("watch_restore_failed", slog.String("error", err.Error()))
		return
	}
	for _, sub := range subs {
		wm.startWorker(sub)
	}
	slog.Info("watch_subscriptions_restored", slog.Int("count", len(subs)))
}

// Start валидирует подписку, сохраняет её в Redis и запускает фоновый воркер.
func (wm *WatcherManager) Start(ctx context.Context, sub models.WatchStartRequest) error {
	if err := security.ValidateExternalHost(ctx, sub.Auth.Host); err != nil {
		return fmt.Errorf("IMAP host blocked: %w", err)
	}
	if err := security.ValidateWebhookURL(ctx, sub.WebhookURL); err != nil {
		return fmt.Errorf("webhook URL blocked: %w", err)
	}

	if sub.Folder == "" {
		sub.Folder = "INBOX"
	}
	if err := wm.store.SaveWatch(ctx, sub); err != nil {
		return err
	}
	wm.startWorker(sub)
	return nil
}

// Stop останавливает мониторинг ящика и удаляет подписку из Redis.
func (wm *WatcherManager) Stop(ctx context.Context, accountID string) error {
	wm.mu.Lock()
	if cancel, exists := wm.active[accountID]; exists {
		cancel()
		delete(wm.active, accountID)
	}
	wm.mu.Unlock()
	return wm.store.DeleteWatch(ctx, accountID)
}

// Shutdown корректно завершает все активные IDLE-сессии.
func (wm *WatcherManager) Shutdown() {
	wm.mu.Lock()
	for id, cancel := range wm.active {
		cancel()
		delete(wm.active, id)
	}
	wm.mu.Unlock()
	wm.wg.Wait()
}

func (wm *WatcherManager) startWorker(sub models.WatchStartRequest) {
	wm.mu.Lock()
	if oldCancel, exists := wm.active[sub.AccountID]; exists {
		oldCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	wm.active[sub.AccountID] = cancel
	wm.mu.Unlock()

	wm.wg.Add(1)
	go func() {
		defer wm.wg.Done()
		wm.watchLoop(ctx, sub)
	}()
}

func (wm *WatcherManager) watchLoop(ctx context.Context, sub models.WatchStartRequest) {
	lastUID := sub.LastKnownUID

	for {
		if ctx.Err() != nil {
			return
		}

		newLastUID, err := wm.runIdleSession(ctx, sub, lastUID)
		if newLastUID > lastUID {
			lastUID = newLastUID
			sub.LastKnownUID = lastUID
			saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = wm.store.SaveWatch(saveCtx, sub)
			cancel()
		}

		if err != nil && ctx.Err() == nil {
			if errors.Is(err, security.ErrPrivateIPBlocked) {
				slog.Error("imap_idle_stopped_security",
					slog.String("account_id", sub.AccountID),
					slog.String("error", err.Error()),
				)
				return
			}

			slog.Warn("imap_idle_reconnecting",
				slog.String("account_id", sub.AccountID),
				slog.String("user", sub.Auth.Username),
				slog.String("error", err.Error()),
			)
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}
}

func (wm *WatcherManager) runIdleSession(ctx context.Context, sub models.WatchStartRequest, lastUID uint32) (uint32, error) {
	if err := security.ValidateExternalHost(ctx, sub.Auth.Host); err != nil {
		return lastUID, err
	}

	c, rawConn, err := dialIMAPClient(ctx, sub.Auth)
	if err != nil {
		return lastUID, err
	}
	defer func() {
		_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
		_ = c.Logout()
	}()

	mbox, err := c.Select(sub.Folder, true)
	if err != nil {
		return lastUID, err
	}

	// При первом запуске отталкиваемся от UIDNEXT - 1, чтобы не выгружать старые письма
	if lastUID == 0 && mbox.UidNext > 1 {
		lastUID = mbox.UidNext - 1
	}

	lastUID = wm.checkNewMessages(ctx, c, sub, lastUID)

	// Сбрасываем таймаут сокета перед длительным ожиданием IDLE
	_ = rawConn.SetDeadline(time.Time{})

	return wm.awaitIdleEvent(ctx, c, rawConn, sub, lastUID)
}

func (wm *WatcherManager) awaitIdleEvent(ctx context.Context, c *client.Client, rawConn net.Conn, sub models.WatchStartRequest, lastUID uint32) (uint32, error) {
	idleClient := idle.NewClient(c)
	updates := make(chan client.Update, 10)
	c.Updates = updates

	stopIdle := make(chan struct{})
	doneIdle := make(chan error, 1)

	go func() {
		doneIdle <- idleClient.IdleWithFallback(stopIdle, 10*time.Minute)
	}()

	// Переподключаем IDLE каждые 12 минут, чтобы сессию не рвали промежуточные NAT/Firewall
	renewTimer := time.NewTimer(12 * time.Minute)
	defer renewTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			close(stopIdle)
			<-doneIdle
			return lastUID, ctx.Err()

		case <-renewTimer.C:
			close(stopIdle)
			<-doneIdle
			return lastUID, nil

		case err := <-doneIdle:
			return lastUID, err

		case upd := <-updates:
			if _, ok := upd.(*client.MailboxUpdate); ok {
				close(stopIdle)
				<-doneIdle
				_ = rawConn.SetDeadline(time.Now().Add(20 * time.Second))
				lastUID = wm.checkNewMessages(ctx, c, sub, lastUID)
				return lastUID, nil
			}
		}
	}
}

func (wm *WatcherManager) checkNewMessages(ctx context.Context, c *client.Client, sub models.WatchStartRequest, lastUID uint32) uint32 {
	seqSet := new(imap.SeqSet)
	seqSet.AddRange(lastUID+1, 0)

	items := []imap.FetchItem{imap.FetchEnvelope, imap.FetchUid, imap.FetchFlags}
	msgs := make(chan *imap.Message, 20)
	done := make(chan error, 1)

	go func() {
		done <- c.UidFetch(seqSet, items, msgs)
	}()

// В checkNewMessages:
	maxUID := lastUID
	for msg := range msgs {
		if msg == nil || msg.Envelope == nil || msg.Uid <= lastUID {
			continue
		}

		event := models.NewEmailEvent{
			Event:     "new_email",
			AccountID: sub.AccountID,
			Username:  sub.Auth.Username,
			Folder:    sub.Folder,
			Message:   buildMeta(msg),
		}

		pubCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		pubErr := wm.store.PublishIncomingEvent(pubCtx, event)
		cancel()
		if pubErr != nil {
			slog.Error("stream_publish_failed", slog.String("account_id", sub.AccountID), slog.String("error", pubErr.Error()))
			break // Останавливаемся, чтобы не пропустить письмо
		}

		if sub.WebhookURL != "" {
			if err := wm.sendWebhook(ctx, sub.WebhookURL, sub.WebhookSecret, event); err != nil {
				slog.Warn("webhook_delivery_failed", slog.String("account_id", event.AccountID), slog.String("error", err.Error()))
				break // Не сдвигаем maxUID, повторим при следующей итерации
			}
		}

		if msg.Uid > maxUID {
			maxUID = msg.Uid
		}
	}
	<-done
	return maxUID
}

func (wm *WatcherManager) sendWebhook(ctx context.Context, url, secret string, event models.NewEmailEvent) error {
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-Webhook-Secret", secret)
	}

	resp, err := wm.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

