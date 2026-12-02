package models

// Credentials — параметры подключения к внешнему SMTP или IMAP серверу.
type Credentials struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	// UseTLS: true — неявный TLS сразу при подключении (465/993), false — STARTTLS (587/143).
	UseTLS bool `json:"use_tls"`
}

// SendRequest — запрос на отправку исходящего письма.
type SendRequest struct {
	Auth        Credentials `json:"auth"`
	FromName    string      `json:"from_name"`
	To          []string    `json:"to"`
	Subject     string      `json:"subject"`
	Body        string      `json:"body"`
	ContentType string      `json:"content_type"` // "text/plain" или "text/html"
	// Sync: false — поставить в очередь Redis (202), true — отправить сразу в рамках запроса (200).
	Sync bool `json:"sync"`
}

// ListRequest — запрос списка писем из папки.
type ListRequest struct {
	Auth   Credentials `json:"auth"`
	Folder string      `json:"folder"`
	Limit  uint32      `json:"limit"`
}

// DetailRequest — запрос полного содержимого письма и вложений по UID.
type DetailRequest struct {
	Auth   Credentials `json:"auth"`
	Folder string      `json:"folder"`
	UID    uint32      `json:"uid"`
	// MarkRead: false — читать через BODY.PEEK без установки флага \Seen.
	MarkRead           bool `json:"mark_read"`
	IncludeAttachments bool `json:"include_attachments"`
}

// MessageMeta — заголовки и статус письма без тела.
type MessageMeta struct {
	UID     uint32   `json:"uid"`
	From    []string `json:"from"`
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	Date    string   `json:"date"`
	IsRead  bool     `json:"is_read"`
}

// Attachment — вложенный файл из MIME-структуры письма.
type Attachment struct {
	Filename      string `json:"filename"`
	ContentType   string `json:"content_type"`
	Size          int    `json:"size"`
	ContentBase64 string `json:"content_base64,omitempty"`
}

// MessageDetail — полные данные письма: метаданные, текст, HTML и вложения.
type MessageDetail struct {
	MessageMeta
	Text        string       `json:"text"`
	HTML        string       `json:"html"`
	Attachments []Attachment `json:"attachments"`
}

// WatchStartRequest — параметры подписки на новые письма через IMAP IDLE.
type WatchStartRequest struct {
	AccountID     string      `json:"account_id"`
	Auth          Credentials `json:"auth"`
	Folder        string      `json:"folder"`
	WebhookURL    string      `json:"webhook_url"`
	WebhookSecret string      `json:"webhook_secret"`
	// LastKnownUID — последний обработанный UID; при 0 стартуем от текущего UIDNEXT - 1.
	LastKnownUID uint32 `json:"last_known_uid"`
}

// WatchStopRequest — запрос на остановку мониторинга ящика.
type WatchStopRequest struct {
	AccountID string `json:"account_id"`
}

// NewEmailEvent — событие о новом письме для вебхука и Redis Stream.
type NewEmailEvent struct {
	Event     string      `json:"event"`
	AccountID string      `json:"account_id"`
	Username  string      `json:"username"`
	Folder    string      `json:"folder"`
	Message   MessageMeta `json:"message"`
}
