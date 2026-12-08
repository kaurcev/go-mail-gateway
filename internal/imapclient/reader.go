package imapclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"time"

	"github.com/emersion/go-imap"
	"github.com/jhillyerd/enmime"
	"mail-service/internal/models"
)

const (
	maxBodyBytes = 15 * 1024 * 1024
	maxListLimit = 200
)

// Reader читает заголовки и содержимое писем по IMAP с использованием пула соединений.
type Reader struct {
	pool *Pool
}

func NewReader(pool *Pool) *Reader {
	return &Reader{pool: pool}
}

// FetchList возвращает метаданные последних писем из папки в режиме read-only (не меняет флаг \Seen).
func (r *Reader) FetchList(ctx context.Context, req models.ListRequest) ([]models.MessageMeta, uint32, error) {
	folder := req.Folder
	if folder == "" {
		folder = "INBOX"
	}
	limit := req.Limit
	if limit == 0 {
		limit = 20
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}

	pc, release, err := r.pool.Acquire(ctx, req.Auth)
	if err != nil {
		return nil, 0, err
	}
	discard := false
	defer func() { release(discard) }()

	mbox, err := pc.c.Select(folder, true)
	if err != nil {
		discard = true
		return nil, 0, fmt.Errorf("folder error: %w", err)
	}

	list := make([]models.MessageMeta, 0)
	if mbox.Messages == 0 {
		return list, 0, nil
	}

	fromSeq := uint32(1)
	if mbox.Messages > limit {
		fromSeq = mbox.Messages - limit + 1
	}

	seqSet := new(imap.SeqSet)
	seqSet.AddRange(fromSeq, mbox.Messages)

	items := []imap.FetchItem{imap.FetchEnvelope, imap.FetchUid, imap.FetchFlags}
	msgs := make(chan *imap.Message, limit)
	done := make(chan error, 1)

	go func() {
		done <- pc.c.Fetch(seqSet, items, msgs)
	}()

	for msg := range msgs {
		if msg != nil {
			list = append(list, buildMeta(msg))
		}
	}

	if err := <-done; err != nil {
		discard = true
		return nil, 0, fmt.Errorf("fetch list error: %w", err)
	}

	return list, mbox.Messages, nil
}

// FetchDetail скачивает письмо по UID и разбирает его MIME-структуру.
func (r *Reader) FetchDetail(ctx context.Context, req models.DetailRequest) (*models.MessageDetail, error) {
	folder := req.Folder
	if folder == "" {
		folder = "INBOX"
	}

	readOnly := !req.MarkRead
	pc, release, err := r.pool.Acquire(ctx, req.Auth)
	if err != nil {
		return nil, err
	}
	discard := false
	defer func() { release(discard) }()

	if _, err := pc.c.Select(folder, readOnly); err != nil {
		discard = true
		return nil, fmt.Errorf("folder error: %w", err)
	}

	seqSet := new(imap.SeqSet)
	seqSet.AddNum(req.UID)

	section := &imap.BodySectionName{Peek: readOnly}
	items := []imap.FetchItem{imap.FetchEnvelope, imap.FetchUid, imap.FetchFlags, section.FetchItem()}

	msgs := make(chan *imap.Message, 1)
	done := make(chan error, 1)

	go func() {
		done <- pc.c.UidFetch(seqSet, items, msgs)
	}()

	var msg *imap.Message
	for m := range msgs {
		if m != nil {
			msg = m
		}
	}

	if err := <-done; err != nil {
		discard = true
		return nil, fmt.Errorf("UID fetch error: %w", err)
	}
	if msg == nil {
		return nil, fmt.Errorf("message with UID %d not found", req.UID)
	}

	rawBytes, err := extractRawBody(msg)
	if err != nil {
		discard = true
		return nil, err
	}

	textBody, htmlBody, attachments, err := parseMIME(rawBytes, req.IncludeAttachments)
	if err != nil {
		textBody = string(rawBytes)
	}

	return &models.MessageDetail{
		MessageMeta: buildMeta(msg),
		Text:        textBody,
		HTML:        htmlBody,
		Attachments: attachments,
	}, nil
}

func extractRawBody(msg *imap.Message) ([]byte, error) {
	for _, literal := range msg.Body {
		if literal == nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(literal, maxBodyBytes))
		if err != nil {
			return nil, fmt.Errorf("read body error: %w", err)
		}
		return b, nil
	}
	return nil, nil
}

func parseMIME(raw []byte, includeBase64 bool) (string, string, []models.Attachment, error) {
	env, err := enmime.ReadEnvelope(bytes.NewReader(raw))
	if err != nil {
		return "", "", nil, err
	}

	attachments := make([]models.Attachment, 0, len(env.Attachments))
	for _, att := range env.Attachments {
		item := models.Attachment{
			Filename:    att.FileName,
			ContentType: att.ContentType,
			Size:        len(att.Content),
		}
		if includeBase64 {
			item.ContentBase64 = base64.StdEncoding.EncodeToString(att.Content)
		}
		attachments = append(attachments, item)
	}

	return env.Text, env.HTML, attachments, nil
}

func buildMeta(msg *imap.Message) models.MessageMeta {
	isRead := false
	for _, flag := range msg.Flags {
		if flag == imap.SeenFlag {
			isRead = true
			break
		}
	}

	meta := models.MessageMeta{
		UID:    msg.Uid,
		From:   []string{},
		To:     []string{},
		IsRead: isRead,
	}

	if msg.Envelope != nil {
		meta.From = extractAddresses(msg.Envelope.From)
		meta.To = extractAddresses(msg.Envelope.To)
		meta.Subject = msg.Envelope.Subject
		if !msg.Envelope.Date.IsZero() {
			meta.Date = msg.Envelope.Date.Format(time.RFC3339)
		}
	}

	return meta
}

func extractAddresses(addrs []*imap.Address) []string {
	result := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		if addr != nil {
			result = append(result, addr.Address())
		}
	}
	return result
}
