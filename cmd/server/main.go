package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"mail-service/internal/crypto"
	"mail-service/internal/handler"
	"mail-service/internal/imapclient"
	"mail-service/internal/logger"
	"mail-service/internal/smtpclient"
	"mail-service/internal/storage"
)

func main() {
	logger.Init()

	redisAddr := getEnv("REDIS_ADDR", "mail-redis:6379")
	port := getEnv("PORT", "8080")
	workersCount := getEnvInt("SMTP_WORKERS", 20)

	encKey := os.Getenv("ENCRYPTION_KEY")
	if encKey == "" {
		slog.Error("missing_required_env", slog.String("var", "ENCRYPTION_KEY"))
		os.Exit(1)
	}

	apiKey := os.Getenv("API_SECRET_KEY")
	if apiKey == "" && os.Getenv("ALLOW_INSECURE_NO_AUTH") != "true" {
		slog.Error("missing_required_env",
			slog.String("var", "API_SECRET_KEY"),
			slog.String("hint", "set API_SECRET_KEY or ALLOW_INSECURE_NO_AUTH=true for local dev"),
		)
		os.Exit(1)
	}

	cipher, err := crypto.NewCipher(encKey)
	if err != nil {
		slog.Error("invalid_encryption_key", slog.String("error", err.Error()))
		os.Exit(1)
	}

	store := storage.NewRedisStore(redisAddr, cipher)
	defer store.Close()

	initCtx, cancelInit := context.WithTimeout(context.Background(), 10*time.Second)
	if err := store.Ping(initCtx); err != nil {
		slog.Error("redis_connection_failed", slog.String("addr", redisAddr), slog.String("error", err.Error()))
		os.Exit(1)
	}
	cancelInit()

	imapPool := imapclient.NewPool()
	imapReader := imapclient.NewReader(imapPool)
	smtpPool := smtpclient.NewWorkerPool(store, workersCount)
	watcher := imapclient.NewWatcherManager(store)

	// Поднимаем сохранённые подписки IMAP IDLE после рестарта
	watcher.RestoreFromStorage(context.Background())

	mux := http.NewServeMux()
	h := handler.New(store, imapReader, smtpPool, watcher)
	h.RegisterRoutes(mux)

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           logger.Middleware(apiKey, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		slog.Info("enterprise_mail_gateway_started",
			slog.String("addr", server.Addr),
			slog.Int("smtp_workers", workersCount),
		)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server_fatal_error", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	slog.Info("shutting_down_gracefully")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Останавливаем компоненты строго по цепочке зависимостей:
	// HTTP -> подписки IDLE -> воркеры SMTP -> пул свободных IMAP-сессий
	_ = server.Shutdown(ctx)
	watcher.Shutdown()
	smtpPool.Shutdown()
	imapPool.Close()

	slog.Info("mail_gateway_stopped")
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if val := os.Getenv(key); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil && parsed > 0 {
			return parsed
		}
	}
	return fallback
}
