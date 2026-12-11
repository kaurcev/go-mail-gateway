FROM golang:1.23-bookworm AS builder

WORKDIR /app

# Копируем исходный код и go.mod
COPY . .

# Генерируем go.sum и собираем статический бинарник
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o mail-gateway ./cmd/server

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /bin/false appuser

WORKDIR /app
COPY --from=builder /app/mail-gateway .
RUN chown appuser:appuser /app/mail-gateway

USER appuser
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

CMD ["./mail-gateway"]
