package imapclient

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap"
)

func buildTestMultipartEmail() []byte {
	return []byte(strings.Join([]string{
		"From: sender@example.com",
		"To: user@example.com",
		"Subject: Test Multipart",
		"MIME-Version: 1.0",
		"Content-Type: multipart/mixed; boundary=\"BOUNDARY123\"",
		"",
		"--BOUNDARY123",
		"Content-Type: multipart/alternative; boundary=\"ALT456\"",
		"",
		"--ALT456",
		"Content-Type: text/plain; charset=\"utf-8\"",
		"",
		"Plain text version",
		"--ALT456",
		"Content-Type: text/html; charset=\"utf-8\"",
		"",
		"<p>HTML version</p>",
		"--ALT456--",
		"--BOUNDARY123",
		"Content-Type: text/plain; name=\"note.txt\"",
		"Content-Disposition: attachment; filename=\"note.txt\"",
		"",
		"Attachment file content",
		"--BOUNDARY123--",
	}, "\r\n"))
}

func TestParseMIME_MetadataOnly(t *testing.T) {
	text, html, atts, err := parseMIME(buildTestMultipartEmail(), false)
	if err != nil {
		t.Fatalf("parseMIME failed: %v", err)
	}
	if strings.TrimSpace(text) != "Plain text version" {
		t.Errorf("unexpected text body: %q", text)
	}
	if strings.TrimSpace(html) != "<p>HTML version</p>" {
		t.Errorf("unexpected html body: %q", html)
	}
	if len(atts) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(atts))
	}
	if atts[0].Filename != "note.txt" || atts[0].ContentBase64 != "" {
		t.Errorf("unexpected attachment metadata: %+v", atts[0])
	}
}

func TestParseMIME_WithBase64Content(t *testing.T) {
	_, _, atts, err := parseMIME(buildTestMultipartEmail(), true)
	if err != nil {
		t.Fatalf("parseMIME failed: %v", err)
	}
	if len(atts) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(atts))
	}
	decoded, err := base64.StdEncoding.DecodeString(atts[0].ContentBase64)
	if err != nil {
		t.Fatalf("invalid base64 in attachment: %v", err)
	}
	if string(decoded) != "Attachment file content" {
		t.Errorf("decoded attachment mismatch: %q", string(decoded))
	}
}

func TestBuildMeta(t *testing.T) {
	testDate := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)

	msg := &imap.Message{
		Uid:   42,
		Flags: []string{imap.SeenFlag, imap.RecentFlag},
		Envelope: &imap.Envelope{
			Subject: "Invoice #99",
			Date:    testDate,
			From:    []*imap.Address{{MailboxName: "billing", HostName: "company.com"}},
			To:      []*imap.Address{{MailboxName: "client", HostName: "mail.ru"}},
		},
	}

	meta := buildMeta(msg)
	if meta.UID != 42 {
		t.Errorf("got UID %d, want 42", meta.UID)
	}
	if !meta.IsRead {
		t.Error("expected IsRead=true when \\Seen flag is present")
	}
	if meta.Subject != "Invoice #99" {
		t.Errorf("got subject %q", meta.Subject)
	}
	if len(meta.From) != 1 || meta.From[0] != "billing@company.com" {
		t.Errorf("unexpected From: %v", meta.From)
	}
	if meta.Date != "2026-12-15T10:30:00Z" {
		t.Errorf("unexpected Date: %q", meta.Date)
	}
}
