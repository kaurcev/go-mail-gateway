package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

var (
	ErrPrivateIPBlocked = errors.New("access to private, loopback, or link-local IP addresses is forbidden")
	ErrInvalidURL       = errors.New("invalid webhook URL scheme or host")
)

// IsPrivateIP проверяет, относится ли IP к локальным, приватным или зарезервированным сетям.
func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast()
}

// ValidateExternalHost резолвит домен и проверяет, что все его IP-адреса являются публичными.
func ValidateExternalHost(ctx context.Context, host string) error {
	cleanHost := strings.TrimSpace(host)
	if cleanHost == "" {
		return errors.New("empty host")
	}

	if ip := net.ParseIP(cleanHost); ip != nil {
		if IsPrivateIP(ip) {
			return fmt.Errorf("%w: %s", ErrPrivateIPBlocked, cleanHost)
		}
		return nil
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err != nil {
		return fmt.Errorf("DNS lookup failed for %s: %w", cleanHost, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses resolved for %s", cleanHost)
	}

	for _, ipAddr := range ips {
		if IsPrivateIP(ipAddr.IP) {
			return fmt.Errorf("%w: %s resolved to %s", ErrPrivateIPBlocked, cleanHost, ipAddr.IP.String())
		}
	}
	return nil
}

// ValidateWebhookURL проверяет схему (http/https) и публичность хоста вебхука.
func ValidateWebhookURL(ctx context.Context, rawURL string) error {
	if rawURL == "" {
		return nil
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%w: scheme must be http or https", ErrInvalidURL)
	}

	host := parsed.Hostname()
	if host == "" {
		return fmt.Errorf("%w: missing hostname", ErrInvalidURL)
	}

	if os.Getenv("ALLOW_PRIVATE_WEBHOOKS") == "true" {
		return nil
	}

	return ValidateExternalHost(ctx, host)
}

// NewSafeDialer возвращает net.Dialer, который проверяет целевой IP-адрес непосредственно
// перед установкой сокета (защита от DNS Rebinding).
func NewSafeDialer(timeout time.Duration, allowPrivate bool) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if allowPrivate {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if IsPrivateIP(ip) {
				return fmt.Errorf("%w: %s", ErrPrivateIPBlocked, host)
			}
			return nil
		},
	}
}

// NewSafeHTTPClient возвращает HTTP-клиент с защитой от SSRF и DNS Rebinding.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	allowPrivate := os.Getenv("ALLOW_PRIVATE_WEBHOOKS") == "true"
	dialer := NewSafeDialer(10*time.Second, allowPrivate)

	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		MaxIdleConns:          50,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
}
