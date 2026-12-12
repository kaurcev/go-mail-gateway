# Enterprise Mail Gateway API

Высоконагруженный почтовый микросервис на Go для отправки, чтения, MIME-парсинга и реалтайм-мониторинга электронной почты по протоколам **SMTP** (RFC 5321) и **IMAP4rev1 / IMAP IDLE** (RFC 3501, RFC 2177).

## Ключевые возможности и стандарты безопасности

- **Гарантированная доставка исходящих (`At-Least-Once`):** персистентная очередь на базе Redis (`BLMove`) с атомарным подтверждением (`Ack`), восстановлением зависших задач при рестарте, неблокирующими отложенными ретраями (`ZSet` с Exponential Backoff) и изоляцией сбоев в Dead Letter Queue (`DLQ`).
- **Пул IMAP-соединений с семафорами:** переиспользование открытых TLS 1.2+ сессий, проверка жизнеспособности через `NOOP` и ограничение одновременных подключений на один ящик (`maxConnsPerAccount = 5`, защита от CWE-770).
- **Полноценный MIME-парсинг (`enmime`):** разбор структуры писем (RFC 2045) на текстовую часть (`text`), HTML-разметку (`html`) и вложения (`attachments`) с безопасным чтением без изменения флага `\Seen` (`BODY.PEEK`).
- **Реалтайм-мониторинг (`IMAP IDLE`):** мгновенное получение новых писем (RFC 2177) с отправкой **Webhook** и публикацией событий в **Redis Streams**. Подписки сохраняются в Redis в зашифрованном виде и восстанавливаются при перезапуске контейнера.
- **Эшелонированная безопасность:**
  - Шифрование учётных данных в покое (AES-256-GCM, NIST SP 800-38D, защита от CWE-312).
  - Защита от SSRF и DNS Rebinding при подключении к почтовым серверам и вебхукам (CWE-918, CWE-350).
  - Защита от SMTP/CRLF Header Injection (CWE-93) и кодирование UTF-8 заголовков по RFC 2047.
  - Сравнение `X-API-Key` за константное время (`crypto/subtle`, защита от CWE-208) и ограничение размера тела запроса (`http.MaxBytesReader`, защита от CWE-400).

## Архитектура очередей Redis

| Ключ Redis | Тип | Назначение |
| :--- | :--- | :--- |
| `mail:smtp:queue` | `List` | Основная очередь исходящих писем (зашифровано AES-256-GCM) |
| `mail:smtp:processing` | `List` | Буфер задач, находящихся в процессе отправки воркерами |
| `mail:smtp:retry` | `ZSet` | Отложенные повторные попытки (`score` = время следующего запуска в мс) |
| `mail:smtp:dlq` | `List` | Dead Letter Queue для писем, исчерпавших лимит попыток (до 5000 записей) |
| `mail:watch:subscriptions` | `Hash` | Зашифрованные параметры активных подписок `IMAP IDLE` (`account_id` -> payload) |
| `mail:events:incoming` | `Stream` | Поток событий о входящих письмах (до 10000 записей) |
| `mail:idempotency:<key>` | `String` | Ключи дедупликации HTTP-запросов отправки (TTL 24 часа) |

## Подключение и конфигурация

- **Base URL:** `http://localhost:8080` (или `http://mail-gateway:8080` внутри сети Docker)
- **Формат данных:** `application/json`
- **Авторизация:** все запросы (кроме `GET /health`) требуют заголовок `X-API-Key: <API_SECRET_KEY>`.

### Переменные окружения

| Переменная | Обязательно | По умолчанию | Описание |
| :--- | :--- | :--- | :--- |
| `ENCRYPTION_KEY` | Да | — | Ключ ровно из **32 байт** (символов) для AES-256-GCM шифрования данных в Redis |
| `API_SECRET_KEY` | Да* | — | Секретный ключ для проверки заголовка `X-API-Key` (*не требуется только при `ALLOW_INSECURE_NO_AUTH=true`) |
| `REDIS_ADDR` | Нет | `mail-redis:6379` | Адрес и порт сервера Redis |
| `PORT` | Нет | `8080` | HTTP-порт, на котором запускается шлюз |
| `SMTP_WORKERS` | Нет | `20` | Количество фоновых воркеров отправки писем |
| `ALLOW_PRIVATE_WEBHOOKS` | Нет | `false` | Разрешить отправку вебхуков на внутренние IP-адреса (например, внутри Docker-сети) |
| `ALLOW_INSECURE_NO_AUTH` | Нет | `false` | Разрешить запуск без `API_SECRET_KEY` (только для локальной разработки) |

### Пример `docker-compose.yml`

```yaml
services:
  mail-redis:
    image: redis:7-alpine
    command: ["redis-server", "--appendonly", "yes"]
    volumes:
      - mail_redis_data:/data
    restart: unless-stopped

  mail-gateway:
    build: .
    ports:
      - "8080:8080"
    environment:
      REDIS_ADDR: "mail-redis:6379"
      ENCRYPTION_KEY: "replace-with-32-byte-secret-key!"
      API_SECRET_KEY: "replace-with-strong-api-token"
      ALLOW_PRIVATE_WEBHOOKS: "true"
      SMTP_WORKERS: "20"
    depends_on:
      - mail-redis
    restart: unless-stopped

volumes:
  mail_redis_data:
```

### Объект подключения к почте (`auth`)

| Поле | Тип | Обязательно | Описание |
| :--- | :--- | :--- | :--- |
| `host` | `string` | Да | Публичный хост почтового сервера (`imap.yandex.ru`, `smtp.yandex.ru` и др.) |
| `port` | `integer` | Да | Порт сервера (`465` / `587` для SMTP, `993` / `143` для IMAP) |
| `username` | `string` | Да | Полный email-адрес или логин учётной записи |
| `password` | `string` | Да | Пароль или пароль приложения (App Password) |
| `use_tls` | `boolean` | Нет | `true` для неявного TLS (`465`, `993`), `false` для `STARTTLS` (`587`, `143`) |

## Эндпоинты API

### 1. Проверка состояния сервиса (`GET /health`)

Проверяет работоспособность HTTP-сервера и соединение с Redis. Заголовок `X-API-Key` не требуется.

#### Ответ `200 OK`

```json
{
  "status": "ok"
}
```

### 2. Отправка письма (`POST /api/v1/send`)

Поддерживает два режима работы:

- **Асинхронный (`"sync": false`, по умолчанию):** шифрует задачу, ставит в очередь Redis и возвращает `202 Accepted`. Воркеры выполняют до 3 попыток доставки.
- **Синхронный (`"sync": true`):** выполняет отправку в рамках текущего HTTP-запроса и возвращает `200 OK`.

Для защиты от дублей при сетевых ретраях передавайте заголовок `Idempotency-Key: <уникальный-ключ>`.

#### Тело запроса (`POST /api/v1/send`)

```json
{
  "auth": {
    "host": "smtp.yandex.ru",
    "port": 465,
    "username": "user@yandex.ru",
    "password": "app_password",
    "use_tls": true
  },
  "from_name": "Служба поддержки",
  "to": ["client@example.com"],
  "subject": "Уведомление по заявке #104",
  "body": "<h1>Здравствуйте!</h1><p>Статус вашей заявки обновлён.</p>",
  "content_type": "text/html",
  "sync": false
}
```

#### Ответ `202 Accepted` (асинхронный режим)

```json
{
  "status": "queued",
  "request_id": "a8f91c2b4e7d019a"
}
```

#### Ответ `200 OK` (синхронный режим)

```json
{
  "status": "sent"
}
```

### 3. Получение списка писем (`POST /api/v1/messages/list`)

Загружает метаданные последних писем из указанной папки в режиме только для чтения (без скачивания тела и без изменения статуса прочтения). Для просмотра отправленных писем укажите `"folder": "Sent"` (или `"[Gmail]/Sent Mail"` для Gmail).

#### Тело запроса (`POST /api/v1/messages/list`)

```json
{
  "auth": {
    "host": "imap.yandex.ru",
    "port": 993,
    "username": "user@yandex.ru",
    "password": "app_password",
    "use_tls": true
  },
  "folder": "INBOX",
  "limit": 20
}
```

#### Ответ `200 OK` (`POST /api/v1/messages/list`)

```json
{
  "total_in_folder": 142,
  "messages": [
    {
      "uid": 56586,
      "from": ["partner@company.ru"],
      "to": ["user@yandex.ru"],
      "subject": "Счёт на оплату №45",
      "date": "2026-12-15T14:35:12+06:00",
      "is_read": false
    }
  ]
}
```

### 4. Получение деталей письма и вложений (`POST /api/v1/messages/detail`)

Загружает письмо по его `uid` и разбирает MIME-структуру на чистый текст, HTML и список вложений.

| Поле | Тип | По умолчанию | Описание |
| :--- | :--- | :--- | :--- |
| `auth` | `object` | — | Учётные данные IMAP |
| `folder` | `string` | `"INBOX"` | Папка почтового ящика |
| `uid` | `integer` | — | Уникальный `uid` письма (обязательно) |
| `mark_read` | `boolean` | `false` | `true` — установить флаг `\Seen`; `false` — читать через `BODY.PEEK` |
| `include_attachments` | `boolean` | `false` | `true` — вернуть содержимое файлов в `content_base64` |

#### Тело запроса (`POST /api/v1/messages/detail`)

```json
{
  "auth": {
    "host": "imap.yandex.ru",
    "port": 993,
    "username": "user@yandex.ru",
    "password": "app_password",
    "use_tls": true
  },
  "folder": "INBOX",
  "uid": 56586,
  "mark_read": true,
  "include_attachments": true
}
```

#### Ответ `200 OK` (`POST /api/v1/messages/detail`)

```json
{
  "uid": 56586,
  "from": ["partner@company.ru"],
  "to": ["user@yandex.ru"],
  "subject": "Счёт на оплату №45",
  "date": "2026-12-15T14:35:12+06:00",
  "is_read": true,
  "text": "Добрый день! Счёт во вложении.",
  "html": "<p>Добрый день! <b>Счёт</b> во вложении.</p>",
  "attachments": [
    {
      "filename": "invoice_45.pdf",
      "content_type": "application/pdf",
      "size": 14820,
      "content_base64": "JVBERi0xLjQKJ..."
    }
  ]
}
```

### 5. Запуск реалтайм-мониторинга (`POST /api/v1/watch/start`)

Регистрирует подписку `IMAP IDLE`. При получении нового письма шлюз отправляет `POST`-запрос на `webhook_url` (с заголовком `X-Webhook-Secret`) и публикует событие в Redis Stream `mail:events:incoming`.

#### Тело запроса (`POST /api/v1/watch/start`)

```json
{
  "account_id": "user-42-yandex",
  "auth": {
    "host": "imap.yandex.ru",
    "port": 993,
    "username": "user@yandex.ru",
    "password": "app_password",
    "use_tls": true
  },
  "folder": "INBOX",
  "webhook_url": "http://main-backend:3000/api/webhooks/mail",
  "webhook_secret": "my-webhook-verification-token",
  "last_known_uid": 56586
}
```

#### Ответ `200 OK` (`POST /api/v1/watch/start`)

```json
{
  "status": "watching",
  "account_id": "user-42-yandex"
}
```

### 6. Остановка реалтайм-мониторинга (`POST /api/v1/watch/stop`)

Закрывает активную `IMAP IDLE` сессию и удаляет подписку из Redis.

#### Тело запроса (`POST /api/v1/watch/stop`)

```json
{
  "account_id": "user-42-yandex"
}
```

#### Ответ `200 OK` (`POST /api/v1/watch/stop`)

```json
{
  "status": "stopped",
  "account_id": "user-42-yandex"
}
```

## Формат входящих событий (Webhook и Redis Stream)

```json
{
  "event": "new_email",
  "account_id": "user-42-yandex",
  "username": "user@yandex.ru",
  "folder": "INBOX",
  "message": {
    "uid": 56587,
    "from": ["client@example.com"],
    "to": ["user@yandex.ru"],
    "subject": "Новый вопрос по заказу",
    "date": "2026-12-15T15:02:44+06:00",
    "is_read": false
  }
}
```

## Коды ошибок HTTP

| Код | Описание | Пример ответа |
| :--- | :--- | :--- |
| `400 Bad Request` | Ошибка валидации JSON, неизвестные поля или блокировка приватного IP (SSRF) | `{"error": "Field 'uid' is required"}` |
| `401 Unauthorized` | Неверный или отсутствующий заголовок `X-API-Key` | `{"error": "unauthorized: invalid X-API-Key"}` |
| `405 Method Not Allowed` | Неподдерживаемый HTTP-метод | `{"error": "Method not allowed"}` |
| `502 Bad Gateway` | Ошибка сети или авторизации на стороне внешнего SMTP/IMAP-сервера | `{"error": "IMAP auth failed: LOGIN invalid credentials"}` |
| `503 Service Unavailable` | Недоступен Redis (очередь или healthcheck) | `{"error": "Queue unavailable: connection refused"}` |
