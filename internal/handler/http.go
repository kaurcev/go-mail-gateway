package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"mail-service/internal/imapclient"
	"mail-service/internal/logger"
	"mail-service/internal/models"
	"mail-service/internal/security"
	"mail-service/internal/smtpclient"
	"mail-service/internal/storage"
)

const (
	defaultMaxBodyBytes = 2 * 1024 * 1024
	sendMaxBodyBytes    = 20 * 1024 * 1024
)

// Handler связывает REST API со слоем хранения, SMTP/IMAP клиентами и менеджером подписок.
type Handler struct {
	store      *storage.RedisStore
	imapReader *imapclient.Reader
	smtpPool   *smtpclient.WorkerPool
	watcher    *imapclient.WatcherManager
}

func New(store *storage.RedisStore, imapReader *imapclient.Reader, smtpPool *smtpclient.WorkerPool, watcher *imapclient.WatcherManager) *Handler {
	return &Handler{
		store:      store,
		imapReader: imapReader,
		smtpPool:   smtpPool,
		watcher:    watcher,
	}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.handleHealth)
	mux.HandleFunc("POST /api/v1/send", h.handleSend)
	mux.HandleFunc("POST /api/v1/messages/list", h.handleList)
	mux.HandleFunc("POST /api/v1/messages/detail", h.handleDetail)
	mux.HandleFunc("POST /api/v1/watch/start", h.handleWatchStart)
	mux.HandleFunc("POST /api/v1/watch/stop", h.handleWatchStop)
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := h.store.Ping(r.Context()); err != nil {
		sendJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "degraded", "redis": err.Error()})
		return
	}
	sendJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) handleSend(w http.ResponseWriter, r *http.Request) {
	log := logger.FromContext(r.Context())

	var req models.SendRequest
	if err := decodeJSON(w, r, sendMaxBodyBytes, &req); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateCredentials(req.Auth); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if len(req.To) == 0 {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": "Recipient 'to' list is empty"})
		return
	}

	reqID, _ := r.Context().Value(logger.RequestIDKey).(string)

	// Защита от дублей при сетевых ретраях вызывающего сервиса
	if idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key")); idemKey != "" {
		isNew, err := h.store.CheckIdempotency(r.Context(), idemKey)
		if err != nil {
			log.Error("idempotency_check_failed", slog.String("error", err.Error()))
			sendJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Queue unavailable: " + err.Error()})
			return
		}
		if !isNew {
			log.Info("duplicate_send_prevented", slog.String("idempotency_key", idemKey))
			sendJSON(w, http.StatusAccepted, map[string]string{"status": "already_queued", "request_id": reqID})
			return
		}
	}

	if !req.Sync {
		if err := h.smtpPool.Enqueue(r.Context(), reqID, req); err != nil {
			log.Error("redis_enqueue_failed", slog.String("error", err.Error()))
			sendJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Queue unavailable: " + err.Error()})
			return
		}
		sendJSON(w, http.StatusAccepted, map[string]string{"status": "queued", "request_id": reqID})
		return
	}

	if err := smtpclient.Send(r.Context(), req); err != nil {
		log.Error("smtp_sync_failed", slog.String("host", req.Auth.Host), slog.String("error", err.Error()))
		writeUpstreamError(w, "SMTP error: ", err)
		return
	}
	sendJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	log := logger.FromContext(r.Context())

	var req models.ListRequest
	if err := decodeJSON(w, r, defaultMaxBodyBytes, &req); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateCredentials(req.Auth); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	items, total, err := h.imapReader.FetchList(r.Context(), req)
	if err != nil {
		log.Error("imap_list_failed", slog.String("host", req.Auth.Host), slog.String("error", err.Error()))
		writeUpstreamError(w, "", err)
		return
	}

	sendJSON(w, http.StatusOK, map[string]any{
		"total_in_folder": total,
		"messages":        items,
	})
}

func (h *Handler) handleDetail(w http.ResponseWriter, r *http.Request) {
	log := logger.FromContext(r.Context())

	var req models.DetailRequest
	if err := decodeJSON(w, r, defaultMaxBodyBytes, &req); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateCredentials(req.Auth); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.UID == 0 {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": "Field 'uid' is required"})
		return
	}

	detail, err := h.imapReader.FetchDetail(r.Context(), req)
	if err != nil {
		log.Error("imap_detail_failed", slog.String("host", req.Auth.Host), slog.Uint64("uid", uint64(req.UID)), slog.String("error", err.Error()))
		writeUpstreamError(w, "", err)
		return
	}

	sendJSON(w, http.StatusOK, detail)
}

func (h *Handler) handleWatchStart(w http.ResponseWriter, r *http.Request) {
	var req models.WatchStartRequest
	if err := decodeJSON(w, r, defaultMaxBodyBytes, &req); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.AccountID) == "" {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": "Field 'account_id' is required"})
		return
	}
	if err := validateCredentials(req.Auth); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if err := h.watcher.Start(r.Context(), req); err != nil {
		if errors.Is(err, security.ErrPrivateIPBlocked) || errors.Is(err, security.ErrInvalidURL) {
			sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		sendJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	sendJSON(w, http.StatusOK, map[string]string{"status": "watching", "account_id": req.AccountID})
}

func (h *Handler) handleWatchStop(w http.ResponseWriter, r *http.Request) {
	var req models.WatchStopRequest
	if err := decodeJSON(w, r, defaultMaxBodyBytes, &req); err != nil {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.AccountID) == "" {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": "Field 'account_id' is required"})
		return
	}

	if err := h.watcher.Stop(r.Context(), req.AccountID); err != nil {
		sendJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	sendJSON(w, http.StatusOK, map[string]string{"status": "stopped", "account_id": req.AccountID})
}

func writeUpstreamError(w http.ResponseWriter, prefix string, err error) {
	if errors.Is(err, security.ErrPrivateIPBlocked) {
		sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sendJSON(w, http.StatusBadGateway, map[string]string{"error": prefix + err.Error()})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func validateCredentials(auth models.Credentials) error {
	if strings.TrimSpace(auth.Host) == "" {
		return errors.New("auth.host is required")
	}
	if auth.Port <= 0 || auth.Port > 65535 {
		return errors.New("auth.port must be between 1 and 65535")
	}
	if strings.TrimSpace(auth.Username) == "" {
		return errors.New("auth.username is required")
	}
	if auth.Password == "" {
		return errors.New("auth.password is required")
	}
	return nil
}

func sendJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
