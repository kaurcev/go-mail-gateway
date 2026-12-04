package security

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		ip          string
		wantPrivate bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.1", true},
		{"172.16.5.4", true},
		{"192.168.1.100", true},
		{"169.254.169.254", true}, // Cloud metadata
		{"0.0.0.0", true},
		{"224.0.0.1", true},
		{"fc00::1", true},
		{"fe80::1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
	}

	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if got := IsPrivateIP(ip); got != tt.wantPrivate {
				t.Errorf("IsPrivateIP(%s) = %v, want %v", tt.ip, got, tt.wantPrivate)
			}
		})
	}

	if !IsPrivateIP(nil) {
		t.Error("expected IsPrivateIP(nil) to be true")
	}
}

func TestValidateExternalHost(t *testing.T) {
	ctx := context.Background()

	blocked := []string{"", "localhost", "127.0.0.1", "192.168.0.1", "10.10.10.10", "::1"}
	for _, host := range blocked {
		if err := ValidateExternalHost(ctx, host); err == nil {
			t.Errorf("expected error for blocked host %q, got nil", host)
		}
	}

	if err := ValidateExternalHost(ctx, "8.8.8.8"); err != nil {
		t.Errorf("expected nil error for public IP 8.8.8.8, got %v", err)
	}
}

func TestValidateWebhookURL(t *testing.T) {
	ctx := context.Background()

	invalid := []string{
		"ftp://https://example.com",
		"file:///etc/passwd",
		"http://",
		"http://127.0.0.1",
		"http://localhost/webhook",
		"http://169.254.169.254",
	}
	for _, rawURL := range invalid {
		if err := ValidateWebhookURL(ctx, rawURL); err == nil {
			t.Errorf("expected error for URL %q, got nil", rawURL)
		}
	}

	// Пустой URL разрешён (вебхук опционален)
	if err := ValidateWebhookURL(ctx, ""); err != nil {
		t.Errorf("expected nil for empty URL, got %v", err)
	}

	// Проверка ALLOW_PRIVATE_WEBHOOKS=true
	t.Setenv("ALLOW_PRIVATE_WEBHOOKS", "true")
	if err := ValidateWebhookURL(ctx, "http://127.0.0"); err != nil {
		t.Errorf("expected private webhook to be allowed when env is set, got %v", err)
	}
}

func TestNewSafeDialer_BlocksPrivateConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Клиент по умолчанию должен блокировать подключение к локальному тестовому серверу на уровне сокета
	t.Setenv("ALLOW_PRIVATE_WEBHOOKS", "false")
	client := NewSafeHTTPClient(2 * time.Second)

	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatal("expected SafeHTTPClient to block connection to 127.0.0.1")
	}
	if !errors.Is(err, ErrPrivateIPBlocked) {
		t.Fatalf("expected ErrPrivateIPBlocked, got %v", err)
	}

	// При включенном ALLOW_PRIVATE_WEBHOOKS соединение должно пройти
	t.Setenv("ALLOW_PRIVATE_WEBHOOKS", "true")
	allowedClient := NewSafeHTTPClient(2 * time.Second)

	resp, err := allowedClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected request to succeed when ALLOW_PRIVATE_WEBHOOKS=true, got %v", err)
	}
	_ = resp.Body.Close()
}
