package imapclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/emersion/go-imap/client"
	"mail-service/internal/models"
	"mail-service/internal/security"
)

const (
	maxConnsPerAccount = 5
	idleConnTTL        = 90 * time.Second
	dialTimeout        = 15 * time.Second
	opTimeout          = 25 * time.Second
)

type pooledConn struct {
	c        *client.Client
	rawConn  net.Conn
	lastUsed time.Time
	passHash string
}

type accountBucket struct {
	sem   chan struct{}
	mu    sync.Mutex
	conns []*pooledConn
}

func (b *accountBucket) popHealthyConn(passHash string) *pooledConn {
	for {
		b.mu.Lock()
		n := len(b.conns)
		if n == 0 {
			b.mu.Unlock()
			return nil
		}
		pc := b.conns[n-1]
		b.conns = b.conns[:n-1]
		b.mu.Unlock()

		if pc.passHash != passHash || time.Since(pc.lastUsed) > idleConnTTL {
			_ = pc.c.Logout()
			continue
		}

		// Проверяем, что сервер не разорвал протухшую сессию
		_ = pc.rawConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := pc.c.Noop(); err != nil {
			_ = pc.c.Logout()
			continue
		}

		return pc
	}
}

func (b *accountBucket) releaseConn(pc *pooledConn, discard bool) {
	if pc != nil {
		if discard || time.Since(pc.lastUsed) > idleConnTTL {
			_ = pc.c.Logout()
		} else {
			pc.lastUsed = time.Now()
			_ = pc.rawConn.SetDeadline(time.Time{})
			b.mu.Lock()
			b.conns = append(b.conns, pc)
			b.mu.Unlock()
		}
	}
	<-b.sem
}

// Pool управляет переиспользованием IMAP-соединений в разрезе "host:port:username".
type Pool struct {
	mu       sync.RWMutex
	accounts map[string]*accountBucket
	stopCh   chan struct{}
}

func NewPool() *Pool {
	p := &Pool{
		accounts: make(map[string]*accountBucket),
		stopCh:   make(chan struct{}),
	}
	go p.cleanupLoop()
	return p
}

// Close останавливает фоновый очиститель и закрывает все свободные сессии в пуле.
func (p *Pool) Close() {
	close(p.stopCh)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.accounts {
		b.mu.Lock()
		for _, pc := range b.conns {
			_ = pc.c.Logout()
		}
		b.conns = nil
		b.mu.Unlock()
	}
}

func (p *Pool) getBucket(key string) *accountBucket {
	p.mu.RLock()
	b, exists := p.accounts[key]
	p.mu.RUnlock()
	if exists {
		return b
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if b, exists = p.accounts[key]; exists {
		return b
	}
	b = &accountBucket{
		sem: make(chan struct{}, maxConnsPerAccount),
	}
	p.accounts[key] = b
	return b
}

// Acquire выделяет свободное или открывает новое соединение для ящика.
// После работы вызывающий код обязан вызвать release(discard).
func (p *Pool) Acquire(ctx context.Context, auth models.Credentials) (*pooledConn, func(discard bool), error) {
	if err := security.ValidateExternalHost(ctx, auth.Host); err != nil {
		return nil, nil, fmt.Errorf("IMAP host blocked: %w", err)
	}

	key := fmt.Sprintf("%s:%d:%s", auth.Host, auth.Port, auth.Username)
	passHash := hashSecret(auth.Password)
	b := p.getBucket(key)

	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("account concurrency queue timeout: %w", ctx.Err())
	}

	if pc := b.popHealthyConn(passHash); pc != nil {
		_ = pc.rawConn.SetDeadline(time.Now().Add(opTimeout))
		return pc, func(discard bool) { b.releaseConn(pc, discard) }, nil
	}

	c, rawConn, err := dialIMAPClient(ctx, auth)
	if err != nil {
		<-b.sem
		return nil, nil, err
	}

	pc := &pooledConn{
		c:        c,
		rawConn:  rawConn,
		lastUsed: time.Now(),
		passHash: passHash,
	}
	_ = pc.rawConn.SetDeadline(time.Now().Add(opTimeout))
	return pc, func(discard bool) { b.releaseConn(pc, discard) }, nil
}

// dialIMAPClient открывает безопасное TCP/TLS соединение и логинится на IMAP-сервере.
func dialIMAPClient(ctx context.Context, auth models.Credentials) (*client.Client, net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	addr := fmt.Sprintf("%s:%d", auth.Host, auth.Port)
	dialer := security.NewSafeDialer(dialTimeout, false)

	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("IMAP tcp dial error: %w", err)
	}

	_ = rawConn.SetDeadline(time.Now().Add(dialTimeout))

	var c *client.Client
	if auth.UseTLS {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: auth.Host,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("IMAP tls handshake error: %w", err)
		}
		rawConn = tlsConn
		c, err = client.New(tlsConn)
	} else {
		c, err = client.New(rawConn)
	}

	if err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("IMAP client init error: %w", err)
	}

	if err := c.Login(auth.Username, auth.Password); err != nil {
		_ = c.Logout()
		return nil, nil, fmt.Errorf("IMAP auth failed: %w", err)
	}

	return c, rawConn, nil
}

func (p *Pool) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.evictIdle()
		}
	}
}

func (p *Pool) evictIdle() {
	p.mu.Lock()
	defer p.mu.Unlock()

	closedCount := 0
	for key, b := range p.accounts {
		b.mu.Lock()
		active := b.conns[:0]
		for _, pc := range b.conns {
			if time.Since(pc.lastUsed) > idleConnTTL {
				_ = pc.c.Logout()
				closedCount++
			} else {
				active = append(active, pc)
			}
		}
		b.conns = active

		// Если активных соединений нет и никто не использует семафор — удаляем бакет
		if len(b.conns) == 0 && len(b.sem) == 0 {
			delete(p.accounts, key)
		}
		b.mu.Unlock()
	}

	if closedCount > 0 {
		slog.Debug("imap_pool_evicted_idle", slog.Int("closed_conns", closedCount))
	}
}


func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
