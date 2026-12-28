# Stage 1: Build the React + Vite + Tailwind Web Console
FROM node:22-alpine AS web-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Build static Go binaries with embedded UI assets
FROM golang:1.25-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY assets.go ./
COPY .agents/skills/action-firewall/ ./.agents/skills/action-firewall/
COPY policies/ ./policies/
COPY blueprints/ ./blueprints/
COPY examples/refund-demo/action-definition.yaml ./examples/refund-demo/
COPY examples/refund-demo/cases.jsonl ./examples/refund-demo/
COPY --from=web-builder /web/dist/ ./internal/webui/dist/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/action-firewall ./cmd/action-firewall
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/demo-backend ./cmd/demo-backend

# Stage 3: Minimal non-root runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
    && addgroup -S app && adduser -S -G app app \
    && mkdir -p /app/data && chown -R app:app /app
WORKDIR /app

COPY --from=go-builder /out/action-firewall /app/action-firewall
COPY --from=go-builder /out/demo-backend /app/demo-backend
COPY policies/ ./policies/
COPY blueprints/ ./blueprints/
COPY migrations/ ./migrations/
COPY examples/refund-demo/action-definition.yaml ./examples/refund-demo/action-definition.yaml
COPY examples/refund-demo/cases.jsonl ./examples/refund-demo/cases.jsonl
# Bundles to start from. Mount your own directory and name it with --actions-dir.
COPY examples/actions/ ./examples/actions/

USER app
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/app/action-firewall"]
CMD ["serve"]
