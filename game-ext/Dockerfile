FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/homm3-platform ./cmd/platform

FROM alpine:3.20
RUN adduser -D -u 10001 appuser && mkdir -p /app/data && chown -R appuser:appuser /app
WORKDIR /app
COPY --from=builder /out/homm3-platform /app/homm3-platform
USER appuser
EXPOSE 8080
ENTRYPOINT ["/app/homm3-platform"]
