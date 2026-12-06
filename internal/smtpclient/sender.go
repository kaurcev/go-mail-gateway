package smtpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"mail-service/internal/models"
	"mail-service/internal/security"
)

const smtpTimeout = 20 * time.Second

type smtpSessionParams struct {
	addr   string
	host   string
	useTLS bool
	auth   smtp.Auth
	from   string
	to     []string
	msg    []byte
}

// Send формирует письмо и отправляет его через указанный SMTP-сервер.
func Send(ctx context.Context, req models.SendRequest) error {
	if len(req.To) == 0 {
		return errors.New("recipient list is empty")
	}

	if err := security.ValidateExternalHost(ctx, req.Auth.Host); err != nil {
		return fmt.Errorf("SMTP host blocked: %w", err)
	}

	fromAddr, rcptEmails, rawMsg, err := buildMessage(req)
	if err != nil {
		return err
	}

	session := smtpSessionParams{
		addr:   fmt.Sprintf("%s:%d", req.Auth.Host, req.Auth.Port),
		host:   req.Auth.Host,
		useTLS: req.Auth.UseTLS,
		auth:   smtp.PlainAuth("", req.Auth.Username, req.Auth.Password, req.Auth.Host),
		from:   fromAddr,
		to:     rcptEmails,
		msg:    rawMsg,
	}

	return sendWithDeadline(ctx, session)
}

func buildMessage(req models.SendRequest) (string, []string, []byte, error) {
	fromAddr, err := mail.ParseAddress(strings.TrimSpace(req.Auth.Username))
	if err != nil {
		return "", nil, nil, fmt.Errorf("invalid sender address: %w", err)
	}
	if req.FromName != "" {
		fromAddr.Name = sanitizeHeader(req.FromName)
	}

	toHeaders := make([]string, 0, len(req.To))
	rcptEmails := make([]string, 0, len(req.To))
	for _, rawTo := range req.To {
		parsedTo, err := mail.ParseAddress(strings.TrimSpace(rawTo))
		if err != nil {
			return "", nil, nil, fmt.Errorf("invalid recipient address %q: %w", rawTo, err)
		}
		toHeaders = append(toHeaders, parsedTo.String())
		rcptEmails = append(rcptEmails, parsedTo.Address)
	}

	contentType := sanitizeHeader(req.ContentType)
	if contentType == "" {
		contentType = "text/plain"
	}
	if contentType != "text/plain" && contentType != "text/html" {
		return "", nil, nil, fmt.Errorf("unsupported content_type: %s", contentType)
	}

	encodedSubject := mime.QEncoding.Encode("utf-8", sanitizeHeader(req.Subject))
	msgID := generateMessageID(fromAddr.Address)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", fromAddr.String())
	fmt.Fprintf(&buf, "To: %s\r\n", strings.Join(toHeaders, ", "))
	fmt.Fprintf(&buf, "Subject: %s\r\n", encodedSubject)
	fmt.Fprintf(&buf, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&buf, "Message-ID: %s\r\n", msgID)
	fmt.Fprintf(&buf, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "Content-Type: %s; charset=\"utf-8\"\r\n", contentType)
	fmt.Fprintf(&buf, "Content-Transfer-Encoding: 8bit\r\n\r\n")
	buf.WriteString(req.Body)

	return fromAddr.Address, rcptEmails, buf.Bytes(), nil
}

func dialSMTPClient(ctx context.Context, p smtpSessionParams) (*smtp.Client, error) {
	dialCtx, cancel := context.WithTimeout(ctx, smtpTimeout)
	defer cancel()

	// Используем SafeDialer, чтобы исключить DNS Rebinding при открытии сокета
	dialer := security.NewSafeDialer(smtpTimeout, false)
	conn, err := dialer.DialContext(dialCtx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}

	_ = conn.SetDeadline(time.Now().Add(smtpTimeout))

	if p.useTLS {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	c, err := smtp.NewClient(conn, p.host)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	if !p.useTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12}); err != nil {
				_ = c.Close()
				return nil, err
			}
		}
	}

	return c, nil
}

func sendWithDeadline(ctx context.Context, p smtpSessionParams) error {
	c, err := dialSMTPClient(ctx, p)
	if err != nil {
		return err
	}
	defer c.Quit()

	if err := c.Auth(p.auth); err != nil {
		return err
	}
	if err := c.Mail(p.from); err != nil {
		return err
	}
	for _, recipient := range p.to {
		if err := c.Rcpt(recipient); err != nil {
			return err
		}
	}

	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(p.msg); err != nil {
		return err
	}
	return w.Close()
}

func sanitizeHeader(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return strings.TrimSpace(v)
}

func generateMessageID(senderEmail string) string {
	domain := "localhost"
	if parts := strings.Split(senderEmail, "@"); len(parts) == 2 && parts[1] != "" {
		domain = parts[1]
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("<%d@%s>", time.Now().UnixNano(), domain)
	}
	return fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), hex.EncodeToString(b), domain)
}
